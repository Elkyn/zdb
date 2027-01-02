import Foundation
import CZDB

public enum ZdbStatusCode: UInt16, Sendable, Equatable, Codable, CaseIterable {
    case ok = 0
    case generationMismatch = 1
    case recordDeleted = 2
    case casConflict = 3
    case txConflict = 4
    case crossPartitionTxNotSupported = 5
    case typeMismatch = 6
    case numericOverflow = 7
    case receiptExpired = 8
    case batchLimitExceeded = 9
    case indexRequired = 10
    case queryTooExpensive = 11
    case tooManyPartitions = 12
    case permissionDenied = 13
    case cursorExpired = 14
    case forceResync = 15
    case recordTooLarge = 16
    case schemaValidationFailed = 17
    case arrayIndexLimitExceeded = 18
    case invalidPath = 19
    case invalidArgument = 20
    case notFound = 21
    case notLeader = 22
    case partitionMoved = 23
    case partitionSplit = 24
    case outcomeUnknown = 25
    case writeBusy = 26
    case internalError = 255

    public init(rawStatus: UInt16) {
        self = ZdbStatusCode(rawValue: rawStatus) ?? .internalError
    }

    public init(cStatus: ZdbStatus) {
        self = ZdbStatusCode(rawValue: UInt16(cStatus.rawValue)) ?? .internalError
    }
}

public struct SuggestedIndexField: Sendable, Equatable, Codable {
    public let name: String
    public let direction: String

    public init(name: String, direction: String) {
        self.name = name
        self.direction = direction
    }
}

public struct SuggestedIndex: Sendable, Equatable, Codable {
    public let name: String
    public let collection_pattern: String
    public let fields: [SuggestedIndexField]

    public init(name: String, collection_pattern: String, fields: [SuggestedIndexField]) {
        self.name = name
        self.collection_pattern = collection_pattern
        self.fields = fields
    }
}

public struct ZdbError: Error, Sendable, Equatable, LocalizedError {
    public let code: ZdbStatusCode
    public let message: String
    public let detail: String
    public let suggestedIndex: SuggestedIndex?

    public init(code: ZdbStatusCode, message: String, detail: String = "") {
        self.code = code
        self.message = message
        self.detail = detail
        if code == .indexRequired, detail.hasPrefix("{"), let data = detail.data(using: .utf8) {
            self.suggestedIndex = try? JSONDecoder().decode(SuggestedIndex.self, from: data)
        } else {
            self.suggestedIndex = nil
        }
    }

    public var errorDescription: String? {
        if detail.isEmpty {
            return "ZdbError(\(code)): \(message)"
        }
        return "ZdbError(\(code)): \(message) [\(detail)]"
    }
}

public enum ZdbPath {
    public static let maxDepth = 32
    public static let maxSegmentBytes = 512

    public static func isValid(_ raw: String) -> Bool {
        let bytes = Array(raw.utf8)
        guard let first = bytes.first, first == UInt8(ascii: "/") else { return false }
        if bytes.count == 1 { return true }
        if bytes.last == UInt8(ascii: "/") { return false }

        var segCount = 0
        var start = 1
        for i in 1...bytes.count {
            if i == bytes.count || bytes[i] == UInt8(ascii: "/") {
                let len = i - start
                if len == 0 || len > maxSegmentBytes { return false }
                if len == 1 && bytes[start] == UInt8(ascii: ".") { return false }
                if len == 2 && bytes[start] == UInt8(ascii: ".") && bytes[start + 1] == UInt8(ascii: ".") { return false }
                segCount += 1
                if segCount > maxDepth { return false }
                start = i + 1
            } else if bytes[i] == 0 {
                return false
            }
        }
        return true
    }

    public static func validate(_ raw: String) throws {
        if !isValid(raw) {
            throw ZdbError(code: .invalidPath, message: "Invalid ZDB path: \(raw)")
        }
    }
}

public enum ZdbValueTag: UInt8, Sendable {
    case absent = 0
    case null = 1
    case bool = 2
    case int64 = 3
    case float64 = 4
    case timestamp = 5
    case string = 6
    case bytes = 7
    case reference = 8
    case array = 9
    case object = 10
}

public enum ZdbValue: Sendable, Comparable, Hashable {
    case absent
    case null
    case bool(Bool)
    case int64(Int64)
    case float64(Double)
    case timestamp(Int64) // UTC microseconds since 1970-01-01T00:00:00Z
    case string(String)
    case bytes(Data)
    case reference(String)
    case array([ZdbValue])
    case object([String: ZdbValue])

    public var tag: ZdbValueTag {
        switch self {
        case .absent: return .absent
        case .null: return .null
        case .bool: return .bool
        case .int64: return .int64
        case .float64: return .float64
        case .timestamp: return .timestamp
        case .string: return .string
        case .bytes: return .bytes
        case .reference: return .reference
        case .array: return .array
        case .object: return .object
        }
    }

    public var typeRank: UInt8 {
        switch self {
        case .absent: return 0
        case .null: return 1
        case .bool: return 2
        case .int64, .float64: return 3
        case .timestamp: return 4
        case .string: return 5
        case .bytes: return 6
        case .reference: return 7
        case .array: return 8
        case .object: return 9
        }
    }

    public var isAbsent: Bool {
        if case .absent = self { return true }
        return false
    }

    public var isNull: Bool {
        if case .null = self { return true }
        return false
    }

    public var objectValue: [String: ZdbValue]? {
        if case .object(let m) = self { return m }
        return nil
    }

    public var arrayValue: [ZdbValue]? {
        if case .array(let a) = self { return a }
        return nil
    }

    public var stringValue: String? {
        if case .string(let s) = self { return s }
        return nil
    }

    public var int64Value: Int64? {
        if case .int64(let v) = self { return v }
        return nil
    }

    public var float64Value: Double? {
        if case .float64(let v) = self { return v }
        return nil
    }

    public var boolValue: Bool? {
        if case .bool(let v) = self { return v }
        return nil
    }

    /// Canonical strict total ordering matching `core/model/value.zig` (`Value.compare`).
    public static func compare(_ a: ZdbValue, _ b: ZdbValue) -> ComparisonResult {
        let ra = a.typeRank
        let rb = b.typeRank
        if ra != rb {
            return ra < rb ? .orderedAscending : .orderedDescending
        }

        switch (a, b) {
        case (.absent, .absent), (.null, .null):
            return .orderedSame
        case (.bool(let ba), .bool(let bb)):
            if ba == bb { return .orderedSame }
            return !ba && bb ? .orderedAscending : .orderedDescending
        case (.int64(let ia), .int64(let ib)):
            if ia == ib { return .orderedSame }
            return ia < ib ? .orderedAscending : .orderedDescending
        case (.int64(let ia), .float64(let fb)):
            return compareIntFloat(ia, fb)
        case (.float64(let fa), .int64(let ib)):
            return invertComparison(compareIntFloat(ib, fa))
        case (.float64(let fa), .float64(let fb)):
            return compareFloatFloat(fa, fb)
        case (.timestamp(let ta), .timestamp(let tb)):
            if ta == tb { return .orderedSame }
            return ta < tb ? .orderedAscending : .orderedDescending
        case (.string(let sa), .string(let sb)):
            return compareBytes(sa.utf8, sb.utf8)
        case (.bytes(let ba), .bytes(let bb)):
            return compareBytes(ba, bb)
        case (.reference(let pa), .reference(let pb)):
            return compareBytes(pa.utf8, pb.utf8)
        case (.array(let aa), .array(let ab)):
            let n = min(aa.count, ab.count)
            for i in 0..<n {
                let c = compare(aa[i], ab[i])
                if c != .orderedSame { return c }
            }
            if aa.count == ab.count { return .orderedSame }
            return aa.count < ab.count ? .orderedAscending : .orderedDescending
        case (.object(let oa), .object(let ob)):
            let sa = canonicalSortedFields(oa)
            let sb = canonicalSortedFields(ob)
            let n = min(sa.count, sb.count)
            for i in 0..<n {
                let kc = compareBytes(sa[i].keyBytes, sb[i].keyBytes)
                if kc != .orderedSame { return kc }
                let vc = compare(sa[i].value, sb[i].value)
                if vc != .orderedSame { return vc }
            }
            if sa.count == sb.count { return .orderedSame }
            return sa.count < sb.count ? .orderedAscending : .orderedDescending
        default:
            return .orderedSame
        }
    }

    public static func < (lhs: ZdbValue, rhs: ZdbValue) -> Bool {
        compare(lhs, rhs) == .orderedAscending
    }

    public static func == (lhs: ZdbValue, rhs: ZdbValue) -> Bool {
        compare(lhs, rhs) == .orderedSame
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(typeRank)
        switch self {
        case .absent, .null:
            break
        case .bool(let b):
            hasher.combine(b)
        case .int64(let i):
            hasher.combine(UInt8(1))
            hasher.combine(i)
        case .float64(let f):
            if f.isNaN {
                hasher.combine(UInt8(2))
            } else if f.isInfinite {
                hasher.combine(f < 0 ? UInt8(3) : UInt8(4))
            } else if f >= -9223372036854775808.0 && f < 9223372036854775808.0 && trunc(f) == f {
                hasher.combine(UInt8(1))
                hasher.combine(Int64(f))
            } else {
                hasher.combine(UInt8(5))
                hasher.combine(f == 0.0 ? 0.0 : f)
            }
        case .timestamp(let t):
            hasher.combine(t)
        case .string(let s):
            hasher.combine(s)
        case .bytes(let d):
            hasher.combine(d)
        case .reference(let p):
            hasher.combine(p)
        case .array(let items):
            hasher.combine(items.count)
            for item in items { hasher.combine(item) }
        case .object(let map):
            let sorted = ZdbValue.canonicalSortedFields(map)
            hasher.combine(sorted.count)
            for entry in sorted {
                hasher.combine(entry.key)
                hasher.combine(entry.value)
            }
        }
    }

    internal static func canonicalSortedFields(_ map: [String: ZdbValue]) -> [(key: String, keyBytes: [UInt8], value: ZdbValue)] {
        var out: [(key: String, keyBytes: [UInt8], value: ZdbValue)] = []
        out.reserveCapacity(map.count)
        for (k, v) in map {
            if case .absent = v { continue }
            out.append((k, Array(k.utf8), v))
        }
        out.sort { compareBytes($0.keyBytes, $1.keyBytes) == .orderedAscending }
        return out
    }

    private static func compareBytes<S1: Sequence, S2: Sequence>(_ a: S1, _ b: S2) -> ComparisonResult
    where S1.Element == UInt8, S2.Element == UInt8 {
        var it1 = a.makeIterator()
        var it2 = b.makeIterator()
        while true {
            switch (it1.next(), it2.next()) {
            case (.none, .none): return .orderedSame
            case (.none, .some): return .orderedAscending
            case (.some, .none): return .orderedDescending
            case (.some(let x), .some(let y)):
                if x < y { return .orderedAscending }
                if x > y { return .orderedDescending }
            }
        }
    }

    private static func invertComparison(_ ord: ComparisonResult) -> ComparisonResult {
        switch ord {
        case .orderedAscending: return .orderedDescending
        case .orderedDescending: return .orderedAscending
        case .orderedSame: return .orderedSame
        }
    }

    private static func floatClassRank(_ f: Double) -> UInt8 {
        if f.isNaN { return 3 }
        if f.isInfinite { return f < 0 ? 0 : 2 }
        return 1
    }

    private static func compareFloatFloat(_ a: Double, _ b: Double) -> ComparisonResult {
        let ca = floatClassRank(a)
        let cb = floatClassRank(b)
        if ca != cb { return ca < cb ? .orderedAscending : .orderedDescending }
        if ca != 1 { return .orderedSame }
        if a == 0.0 && b == 0.0 { return .orderedSame }
        if a < b { return .orderedAscending }
        if a > b { return .orderedDescending }
        return .orderedSame
    }

    private static func compareIntFloat(_ i: Int64, _ f: Double) -> ComparisonResult {
        let cf = floatClassRank(f)
        if cf == 0 { return .orderedDescending } // i > -Inf
        if cf >= 2 { return .orderedAscending } // i < +Inf < NaN
        if f < -9223372036854775808.0 { return .orderedDescending }
        if f >= 9223372036854775808.0 { return .orderedAscending }
        let truncF = trunc(f)
        let ti = Int64(truncF)
        let frac = f - truncF
        if i < ti { return .orderedAscending }
        if i > ti { return .orderedDescending }
        if frac > 0.0 { return .orderedAscending }
        if frac < 0.0 { return .orderedDescending }
        return .orderedSame
    }

    /// Deterministic 64-bit FNV-1a hash matching Zig, TypeScript, and Kotlin.
    public static func fnv1a64(_ bytes: Data) -> UInt64 {
        var h: UInt64 = 0xcbf29ce484222325
        let prime: UInt64 = 0x100000001b3
        for b in bytes {
            h ^= UInt64(b)
            h = h &* prime
        }
        return h
    }

    public static func fnv1a64(_ id: String) -> UInt64 {
        fnv1a64(Data(id.utf8))
    }

    /// Deterministic FNV-1a bucket hash modulo `n`.
    public static func bucket(_ id: String, n: UInt32) -> UInt32 {
        if n <= 1 { return 0 }
        return UInt32(fnv1a64(id) % UInt64(n))
    }

    public static func bucket(_ bytes: Data, n: UInt32) -> UInt32 {
        if n <= 1 { return 0 }
        return UInt32(fnv1a64(bytes) % UInt64(n))
    }
}

// MARK: - Codable support for persistent offline storage

extension ZdbValue: Codable {
    private enum CodingKeys: String, CodingKey {
        case t, v
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let tagStr = try container.decode(String.self, forKey: .t)
        switch tagStr {
        case "absent": self = .absent
        case "null": self = .null
        case "bool": self = .bool(try container.decode(Bool.self, forKey: .v))
        case "int64":
            let s = try container.decode(String.self, forKey: .v)
            guard let i = Int64(s) else {
                throw DecodingError.dataCorruptedError(forKey: .v, in: container, debugDescription: "Invalid int64")
            }
            self = .int64(i)
        case "float64":
            let bitsStr = try container.decode(String.self, forKey: .v)
            guard let bits = UInt64(bitsStr) else {
                throw DecodingError.dataCorruptedError(forKey: .v, in: container, debugDescription: "Invalid float64 bits")
            }
            self = .float64(Double(bitPattern: bits))
        case "timestamp":
            let s = try container.decode(String.self, forKey: .v)
            guard let i = Int64(s) else {
                throw DecodingError.dataCorruptedError(forKey: .v, in: container, debugDescription: "Invalid timestamp")
            }
            self = .timestamp(i)
        case "string":
            self = .string(try container.decode(String.self, forKey: .v))
        case "bytes":
            let b64 = try container.decode(String.self, forKey: .v)
            guard let data = Data(base64Encoded: b64) else {
                throw DecodingError.dataCorruptedError(forKey: .v, in: container, debugDescription: "Invalid base64")
            }
            self = .bytes(data)
        case "reference":
            self = .reference(try container.decode(String.self, forKey: .v))
        case "array":
            self = .array(try container.decode([ZdbValue].self, forKey: .v))
        case "object":
            self = .object(try container.decode([String: ZdbValue].self, forKey: .v))
        default:
            throw DecodingError.dataCorruptedError(forKey: .t, in: container, debugDescription: "Unknown ZdbValue tag \(tagStr)")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .absent:
            try container.encode("absent", forKey: .t)
        case .null:
            try container.encode("null", forKey: .t)
        case .bool(let b):
            try container.encode("bool", forKey: .t)
            try container.encode(b, forKey: .v)
        case .int64(let i):
            try container.encode("int64", forKey: .t)
            try container.encode(String(i), forKey: .v)
        case .float64(let d):
            try container.encode("float64", forKey: .t)
            try container.encode(String(d.bitPattern), forKey: .v)
        case .timestamp(let ts):
            try container.encode("timestamp", forKey: .t)
            try container.encode(String(ts), forKey: .v)
        case .string(let s):
            try container.encode("string", forKey: .t)
            try container.encode(s, forKey: .v)
        case .bytes(let data):
            try container.encode("bytes", forKey: .t)
            try container.encode(data.base64EncodedString(), forKey: .v)
        case .reference(let p):
            try container.encode("reference", forKey: .t)
            try container.encode(p, forKey: .v)
        case .array(let items):
            try container.encode("array", forKey: .t)
            try container.encode(items, forKey: .v)
        case .object(let fields):
            try container.encode("object", forKey: .t)
            let filtered = fields.filter { !$0.value.isAbsent }
            try container.encode(filtered, forKey: .v)
        }
    }
}
