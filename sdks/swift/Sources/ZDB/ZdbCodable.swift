import Foundation

/// Codable wrapper for a ZDB document reference (`.reference(path)`).
public struct ZdbRef: Codable, Sendable, Equatable, Hashable {
    public let path: String

    public init(_ path: String) throws {
        try ZdbPath.validate(path)
        self.path = path
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        try ZdbPath.validate(raw)
        self.path = raw
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(path)
    }
}

/// Lossless `Codable` <-> `ZdbValue` encoder & decoder preserving native ZDB types
/// (`Date` <-> `.timestamp`, `Data` <-> `.bytes`, `ZdbRef` <-> `.reference`, `Int64` <-> `.int64`, `Double` <-> `.float64`).
public enum ZdbCodable {
    public static func encode<T: Encodable>(_ value: T) throws -> ZdbValue {
        if let direct = value as? ZdbValue {
            return direct
        }
        if let date = value as? Date {
            return .timestamp(dateToMicros(date))
        }
        if let data = value as? Data {
            return .bytes(data)
        }
        if let ref = value as? ZdbRef {
            return .reference(ref.path)
        }
        if let url = value as? URL {
            return .string(url.absoluteString)
        }
        let encoder = ZdbValueEncoderImpl(codingPath: [])
        try value.encode(to: encoder)
        return encoder.storage.materialize()
    }

    public static func decode<T: Decodable>(_ type: T.Type, from value: ZdbValue) throws -> T {
        if type == ZdbValue.self {
            return value as! T
        }
        if type == Date.self {
            return try decodeDate(from: value, codingPath: []) as! T
        }
        if type == Data.self {
            return try decodeData(from: value, codingPath: []) as! T
        }
        if type == ZdbRef.self {
            return try decodeRef(from: value, codingPath: []) as! T
        }
        if type == URL.self {
            return try decodeURL(from: value, codingPath: []) as! T
        }
        let decoder = ZdbValueDecoderImpl(value: value, codingPath: [])
        return try T(from: decoder)
    }

    internal static func dateToMicros(_ date: Date) -> Int64 {
        Int64((date.timeIntervalSince1970 * 1_000_000.0).rounded())
    }

    internal static func decodeDate(from value: ZdbValue, codingPath: [CodingKey]) throws -> Date {
        switch value {
        case .timestamp(let micros), .int64(let micros):
            return Date(timeIntervalSince1970: Double(micros) / 1_000_000.0)
        case .float64(let seconds):
            return Date(timeIntervalSince1970: seconds)
        default:
            throw DecodingError.typeMismatch(
                Date.self,
                DecodingError.Context(codingPath: codingPath, debugDescription: "Expected timestamp/int64/float64 for Date, got \(value)")
            )
        }
    }

    internal static func decodeData(from value: ZdbValue, codingPath: [CodingKey]) throws -> Data {
        switch value {
        case .bytes(let data):
            return data
        case .string(let b64):
            if let data = Data(base64Encoded: b64) {
                return data
            }
            throw DecodingError.dataCorrupted(
                DecodingError.Context(codingPath: codingPath, debugDescription: "Invalid base64 string for Data")
            )
        default:
            throw DecodingError.typeMismatch(
                Data.self,
                DecodingError.Context(codingPath: codingPath, debugDescription: "Expected bytes for Data, got \(value)")
            )
        }
    }

    internal static func decodeRef(from value: ZdbValue, codingPath: [CodingKey]) throws -> ZdbRef {
        switch value {
        case .reference(let path), .string(let path):
            do {
                return try ZdbRef(path)
            } catch {
                throw DecodingError.dataCorrupted(
                    DecodingError.Context(codingPath: codingPath, debugDescription: "Invalid ZDB reference path: \(path)")
                )
            }
        default:
            throw DecodingError.typeMismatch(
                ZdbRef.self,
                DecodingError.Context(codingPath: codingPath, debugDescription: "Expected reference for ZdbRef, got \(value)")
            )
        }
    }

    internal static func decodeURL(from value: ZdbValue, codingPath: [CodingKey]) throws -> URL {
        switch value {
        case .string(let s):
            guard let url = URL(string: s) else {
                throw DecodingError.dataCorrupted(
                    DecodingError.Context(codingPath: codingPath, debugDescription: "Invalid URL string: \(s)")
                )
            }
            return url
        default:
            let decoder = ZdbValueDecoderImpl(value: value, codingPath: codingPath)
            return try URL(from: decoder)
        }
    }
}

// MARK: - Reference-backed Encoder Storage

private final class ZdbEncodingNode {
    enum Kind {
        case empty
        case value(ZdbValue)
        case object([String: ZdbEncodingNode])
        case array([ZdbEncodingNode])
    }

    var kind: Kind = .empty

    func setValue(_ value: ZdbValue) {
        kind = .value(value)
    }

    func ensureObject() {
        if case .object = kind { return }
        kind = .object([:])
    }

    func setObjectChild(_ node: ZdbEncodingNode, forKey key: String) {
        if case .object(var dict) = kind {
            dict[key] = node
            kind = .object(dict)
        } else {
            kind = .object([key: node])
        }
    }

    func ensureArray() {
        if case .array = kind { return }
        kind = .array([])
    }

    func appendArrayChild(_ node: ZdbEncodingNode) -> Int {
        if case .array(var arr) = kind {
            arr.append(node)
            kind = .array(arr)
            return arr.count
        } else {
            kind = .array([node])
            return 1
        }
    }

    var arrayCount: Int {
        if case .array(let arr) = kind { return arr.count }
        return 0
    }

    func materialize() -> ZdbValue {
        switch kind {
        case .empty:
            return .null
        case .value(let v):
            return v
        case .object(let dict):
            var out: [String: ZdbValue] = [:]
            out.reserveCapacity(dict.count)
            for (k, child) in dict {
                out[k] = child.materialize()
            }
            return .object(out)
        case .array(let arr):
            return .array(arr.map { $0.materialize() })
        }
    }
}

private struct AnyCodingKey: CodingKey {
    var stringValue: String
    var intValue: Int?

    init(stringValue: String) {
        self.stringValue = stringValue
        self.intValue = Int(stringValue)
    }

    init(intValue: Int) {
        self.intValue = intValue
        self.stringValue = String(intValue)
    }

    static let `super` = AnyCodingKey(stringValue: "super")
}

private final class ZdbValueEncoderImpl: Encoder {
    let codingPath: [CodingKey]
    let userInfo: [CodingUserInfoKey: Any] = [:]
    let storage: ZdbEncodingNode

    init(codingPath: [CodingKey], storage: ZdbEncodingNode = ZdbEncodingNode()) {
        self.codingPath = codingPath
        self.storage = storage
    }

    func container<Key: CodingKey>(keyedBy type: Key.Type) -> KeyedEncodingContainer<Key> {
        storage.ensureObject()
        let container = ZdbKeyedEncodingContainer<Key>(encoder: self, node: storage, codingPath: codingPath)
        return KeyedEncodingContainer(container)
    }

    func unkeyedContainer() -> UnkeyedEncodingContainer {
        storage.ensureArray()
        return ZdbUnkeyedEncodingContainer(encoder: self, node: storage, codingPath: codingPath)
    }

    func singleValueContainer() -> SingleValueEncodingContainer {
        ZdbSingleValueEncodingContainer(encoder: self, node: storage, codingPath: codingPath)
    }

    func encodeBoxed<T: Encodable>(_ value: T, at path: [CodingKey]) throws -> ZdbEncodingNode {
        let child = ZdbEncodingNode()
        if let direct = value as? ZdbValue {
            child.setValue(direct)
            return child
        }
        if let date = value as? Date {
            child.setValue(.timestamp(ZdbCodable.dateToMicros(date)))
            return child
        }
        if let data = value as? Data {
            child.setValue(.bytes(data))
            return child
        }
        if let ref = value as? ZdbRef {
            child.setValue(.reference(ref.path))
            return child
        }
        if let url = value as? URL {
            child.setValue(.string(url.absoluteString))
            return child
        }
        let nested = ZdbValueEncoderImpl(codingPath: path, storage: child)
        try value.encode(to: nested)
        return child
    }
}

private struct ZdbKeyedEncodingContainer<Key: CodingKey>: KeyedEncodingContainerProtocol {
    let encoder: ZdbValueEncoderImpl
    let node: ZdbEncodingNode
    let codingPath: [CodingKey]

    private func set(_ value: ZdbValue, forKey key: Key) {
        let child = ZdbEncodingNode()
        child.setValue(value)
        node.setObjectChild(child, forKey: key.stringValue)
    }

    mutating func encodeNil(forKey key: Key) throws {
        set(.null, forKey: key)
    }

    mutating func encode(_ value: Bool, forKey key: Key) throws {
        set(.bool(value), forKey: key)
    }

    mutating func encode(_ value: String, forKey key: Key) throws {
        set(.string(value), forKey: key)
    }

    mutating func encode(_ value: Double, forKey key: Key) throws {
        set(.float64(value), forKey: key)
    }

    mutating func encode(_ value: Float, forKey key: Key) throws {
        set(.float64(Double(value)), forKey: key)
    }

    mutating func encode(_ value: Int, forKey key: Key) throws {
        set(.int64(Int64(value)), forKey: key)
    }

    mutating func encode(_ value: Int8, forKey key: Key) throws {
        set(.int64(Int64(value)), forKey: key)
    }

    mutating func encode(_ value: Int16, forKey key: Key) throws {
        set(.int64(Int64(value)), forKey: key)
    }

    mutating func encode(_ value: Int32, forKey key: Key) throws {
        set(.int64(Int64(value)), forKey: key)
    }

    mutating func encode(_ value: Int64, forKey key: Key) throws {
        set(.int64(value), forKey: key)
    }

    mutating func encode(_ value: UInt, forKey key: Key) throws {
        guard let i = Int64(exactly: value) else {
            throw EncodingError.invalidValue(
                value,
                EncodingError.Context(codingPath: codingPath + [key], debugDescription: "UInt overflows Int64")
            )
        }
        set(.int64(i), forKey: key)
    }

    mutating func encode(_ value: UInt8, forKey key: Key) throws {
        set(.int64(Int64(value)), forKey: key)
    }

    mutating func encode(_ value: UInt16, forKey key: Key) throws {
        set(.int64(Int64(value)), forKey: key)
    }

    mutating func encode(_ value: UInt32, forKey key: Key) throws {
        set(.int64(Int64(value)), forKey: key)
    }

    mutating func encode(_ value: UInt64, forKey key: Key) throws {
        guard let i = Int64(exactly: value) else {
            throw EncodingError.invalidValue(
                value,
                EncodingError.Context(codingPath: codingPath + [key], debugDescription: "UInt64 overflows Int64")
            )
        }
        set(.int64(i), forKey: key)
    }

    mutating func encode<T: Encodable>(_ value: T, forKey key: Key) throws {
        let child = try encoder.encodeBoxed(value, at: codingPath + [key])
        node.setObjectChild(child, forKey: key.stringValue)
    }

    mutating func nestedContainer<NestedKey: CodingKey>(
        keyedBy keyType: NestedKey.Type,
        forKey key: Key
    ) -> KeyedEncodingContainer<NestedKey> {
        let child = ZdbEncodingNode()
        child.ensureObject()
        node.setObjectChild(child, forKey: key.stringValue)
        let container = ZdbKeyedEncodingContainer<NestedKey>(encoder: encoder, node: child, codingPath: codingPath + [key])
        return KeyedEncodingContainer(container)
    }

    mutating func nestedUnkeyedContainer(forKey key: Key) -> UnkeyedEncodingContainer {
        let child = ZdbEncodingNode()
        child.ensureArray()
        node.setObjectChild(child, forKey: key.stringValue)
        return ZdbUnkeyedEncodingContainer(encoder: encoder, node: child, codingPath: codingPath + [key])
    }

    mutating func superEncoder() -> Encoder {
        let child = ZdbEncodingNode()
        node.setObjectChild(child, forKey: AnyCodingKey.super.stringValue)
        return ZdbValueEncoderImpl(codingPath: codingPath + [AnyCodingKey.super], storage: child)
    }

    mutating func superEncoder(forKey key: Key) -> Encoder {
        let child = ZdbEncodingNode()
        node.setObjectChild(child, forKey: key.stringValue)
        return ZdbValueEncoderImpl(codingPath: codingPath + [key], storage: child)
    }
}

private struct ZdbUnkeyedEncodingContainer: UnkeyedEncodingContainer {
    let encoder: ZdbValueEncoderImpl
    let node: ZdbEncodingNode
    let codingPath: [CodingKey]

    var count: Int { node.arrayCount }

    private func append(_ value: ZdbValue) {
        let child = ZdbEncodingNode()
        child.setValue(value)
        _ = node.appendArrayChild(child)
    }

    mutating func encodeNil() throws {
        append(.null)
    }

    mutating func encode(_ value: Bool) throws {
        append(.bool(value))
    }

    mutating func encode(_ value: String) throws {
        append(.string(value))
    }

    mutating func encode(_ value: Double) throws {
        append(.float64(value))
    }

    mutating func encode(_ value: Float) throws {
        append(.float64(Double(value)))
    }

    mutating func encode(_ value: Int) throws {
        append(.int64(Int64(value)))
    }

    mutating func encode(_ value: Int8) throws {
        append(.int64(Int64(value)))
    }

    mutating func encode(_ value: Int16) throws {
        append(.int64(Int64(value)))
    }

    mutating func encode(_ value: Int32) throws {
        append(.int64(Int64(value)))
    }

    mutating func encode(_ value: Int64) throws {
        append(.int64(value))
    }

    mutating func encode(_ value: UInt) throws {
        guard let i = Int64(exactly: value) else {
            throw EncodingError.invalidValue(
                value,
                EncodingError.Context(codingPath: codingPath + [AnyCodingKey(intValue: count)], debugDescription: "UInt overflows Int64")
            )
        }
        append(.int64(i))
    }

    mutating func encode(_ value: UInt8) throws {
        append(.int64(Int64(value)))
    }

    mutating func encode(_ value: UInt16) throws {
        append(.int64(Int64(value)))
    }

    mutating func encode(_ value: UInt32) throws {
        append(.int64(Int64(value)))
    }

    mutating func encode(_ value: UInt64) throws {
        guard let i = Int64(exactly: value) else {
            throw EncodingError.invalidValue(
                value,
                EncodingError.Context(codingPath: codingPath + [AnyCodingKey(intValue: count)], debugDescription: "UInt64 overflows Int64")
            )
        }
        append(.int64(i))
    }

    mutating func encode<T: Encodable>(_ value: T) throws {
        let key = AnyCodingKey(intValue: count)
        let child = try encoder.encodeBoxed(value, at: codingPath + [key])
        _ = node.appendArrayChild(child)
    }

    mutating func nestedContainer<NestedKey: CodingKey>(
        keyedBy keyType: NestedKey.Type
    ) -> KeyedEncodingContainer<NestedKey> {
        let key = AnyCodingKey(intValue: count)
        let child = ZdbEncodingNode()
        child.ensureObject()
        _ = node.appendArrayChild(child)
        let container = ZdbKeyedEncodingContainer<NestedKey>(encoder: encoder, node: child, codingPath: codingPath + [key])
        return KeyedEncodingContainer(container)
    }

    mutating func nestedUnkeyedContainer() -> UnkeyedEncodingContainer {
        let key = AnyCodingKey(intValue: count)
        let child = ZdbEncodingNode()
        child.ensureArray()
        _ = node.appendArrayChild(child)
        return ZdbUnkeyedEncodingContainer(encoder: encoder, node: child, codingPath: codingPath + [key])
    }

    mutating func superEncoder() -> Encoder {
        let key = AnyCodingKey(intValue: count)
        let child = ZdbEncodingNode()
        _ = node.appendArrayChild(child)
        return ZdbValueEncoderImpl(codingPath: codingPath + [key], storage: child)
    }
}

private struct ZdbSingleValueEncodingContainer: SingleValueEncodingContainer {
    let encoder: ZdbValueEncoderImpl
    let node: ZdbEncodingNode
    let codingPath: [CodingKey]

    mutating func encodeNil() throws {
        node.setValue(.null)
    }

    mutating func encode(_ value: Bool) throws {
        node.setValue(.bool(value))
    }

    mutating func encode(_ value: String) throws {
        node.setValue(.string(value))
    }

    mutating func encode(_ value: Double) throws {
        node.setValue(.float64(value))
    }

    mutating func encode(_ value: Float) throws {
        node.setValue(.float64(Double(value)))
    }

    mutating func encode(_ value: Int) throws {
        node.setValue(.int64(Int64(value)))
    }

    mutating func encode(_ value: Int8) throws {
        node.setValue(.int64(Int64(value)))
    }

    mutating func encode(_ value: Int16) throws {
        node.setValue(.int64(Int64(value)))
    }

    mutating func encode(_ value: Int32) throws {
        node.setValue(.int64(Int64(value)))
    }

    mutating func encode(_ value: Int64) throws {
        node.setValue(.int64(value))
    }

    mutating func encode(_ value: UInt) throws {
        guard let i = Int64(exactly: value) else {
            throw EncodingError.invalidValue(
                value,
                EncodingError.Context(codingPath: codingPath, debugDescription: "UInt overflows Int64")
            )
        }
        node.setValue(.int64(i))
    }

    mutating func encode(_ value: UInt8) throws {
        node.setValue(.int64(Int64(value)))
    }

    mutating func encode(_ value: UInt16) throws {
        node.setValue(.int64(Int64(value)))
    }

    mutating func encode(_ value: UInt32) throws {
        node.setValue(.int64(Int64(value)))
    }

    mutating func encode(_ value: UInt64) throws {
        guard let i = Int64(exactly: value) else {
            throw EncodingError.invalidValue(
                value,
                EncodingError.Context(codingPath: codingPath, debugDescription: "UInt64 overflows Int64")
            )
        }
        node.setValue(.int64(i))
    }

    mutating func encode<T: Encodable>(_ value: T) throws {
        let boxed = try encoder.encodeBoxed(value, at: codingPath)
        node.kind = boxed.kind
    }
}

// MARK: - Decoder Implementation

private final class ZdbValueDecoderImpl: Decoder {
    let value: ZdbValue
    let codingPath: [CodingKey]
    let userInfo: [CodingUserInfoKey: Any] = [:]

    init(value: ZdbValue, codingPath: [CodingKey]) {
        self.value = value
        self.codingPath = codingPath
    }

    func container<Key: CodingKey>(keyedBy type: Key.Type) throws -> KeyedDecodingContainer<Key> {
        guard case .object(let map) = value else {
            throw DecodingError.typeMismatch(
                [String: ZdbValue].self,
                DecodingError.Context(codingPath: codingPath, debugDescription: "Expected ZdbValue.object, got \(value)")
            )
        }
        let container = ZdbKeyedDecodingContainer<Key>(map: map, codingPath: codingPath)
        return KeyedDecodingContainer(container)
    }

    func unkeyedContainer() throws -> UnkeyedDecodingContainer {
        guard case .array(let items) = value else {
            throw DecodingError.typeMismatch(
                [ZdbValue].self,
                DecodingError.Context(codingPath: codingPath, debugDescription: "Expected ZdbValue.array, got \(value)")
            )
        }
        return ZdbUnkeyedDecodingContainer(items: items, codingPath: codingPath)
    }

    func singleValueContainer() throws -> SingleValueDecodingContainer {
        ZdbSingleValueDecodingContainer(value: value, codingPath: codingPath)
    }

    static func decodeNested<T: Decodable>(_ type: T.Type, from val: ZdbValue, codingPath: [CodingKey]) throws -> T {
        if type == ZdbValue.self {
            return val as! T
        }
        if type == Date.self {
            return try ZdbCodable.decodeDate(from: val, codingPath: codingPath) as! T
        }
        if type == Data.self {
            return try ZdbCodable.decodeData(from: val, codingPath: codingPath) as! T
        }
        if type == ZdbRef.self {
            return try ZdbCodable.decodeRef(from: val, codingPath: codingPath) as! T
        }
        if type == URL.self {
            return try ZdbCodable.decodeURL(from: val, codingPath: codingPath) as! T
        }
        return try T(from: ZdbValueDecoderImpl(value: val, codingPath: codingPath))
    }

    static func decodeInt<I: FixedWidthInteger>(_ type: I.Type, from val: ZdbValue, codingPath: [CodingKey]) throws -> I {
        switch val {
        case .int64(let i):
            guard let exact = I(exactly: i) else {
                throw DecodingError.dataCorrupted(
                    DecodingError.Context(codingPath: codingPath, debugDescription: "Int64 \(i) does not fit in \(type)")
                )
            }
            return exact
        case .float64(let f):
            guard let exact = I(exactly: f) else {
                throw DecodingError.dataCorrupted(
                    DecodingError.Context(codingPath: codingPath, debugDescription: "Double \(f) does not fit in \(type)")
                )
            }
            return exact
        default:
            throw DecodingError.typeMismatch(
                type,
                DecodingError.Context(codingPath: codingPath, debugDescription: "Expected numeric ZdbValue for \(type), got \(val)")
            )
        }
    }

    static func decodeDouble(from val: ZdbValue, codingPath: [CodingKey]) throws -> Double {
        switch val {
        case .float64(let d): return d
        case .int64(let i): return Double(i)
        default:
            throw DecodingError.typeMismatch(
                Double.self,
                DecodingError.Context(codingPath: codingPath, debugDescription: "Expected numeric ZdbValue for Double, got \(val)")
            )
        }
    }
}

private struct ZdbKeyedDecodingContainer<Key: CodingKey>: KeyedDecodingContainerProtocol {
    let map: [String: ZdbValue]
    let codingPath: [CodingKey]

    var allKeys: [Key] {
        map.keys.compactMap { Key(stringValue: $0) }
    }

    func contains(_ key: Key) -> Bool {
        guard let v = map[key.stringValue] else { return false }
        return !v.isAbsent
    }

    private func require(_ key: Key) throws -> ZdbValue {
        guard let v = map[key.stringValue], !v.isAbsent else {
            throw DecodingError.keyNotFound(
                key,
                DecodingError.Context(codingPath: codingPath, debugDescription: "Missing key '\(key.stringValue)'")
            )
        }
        return v
    }

    func decodeNil(forKey key: Key) throws -> Bool {
        guard let v = map[key.stringValue] else { return true }
        return v.isNull || v.isAbsent
    }

    func decode(_ type: Bool.Type, forKey key: Key) throws -> Bool {
        let v = try require(key)
        guard case .bool(let b) = v else {
            throw DecodingError.typeMismatch(
                Bool.self,
                DecodingError.Context(codingPath: codingPath + [key], debugDescription: "Expected bool, got \(v)")
            )
        }
        return b
    }

    func decode(_ type: String.Type, forKey key: Key) throws -> String {
        let v = try require(key)
        switch v {
        case .string(let s): return s
        case .reference(let p): return p
        default:
            throw DecodingError.typeMismatch(
                String.self,
                DecodingError.Context(codingPath: codingPath + [key], debugDescription: "Expected string, got \(v)")
            )
        }
    }

    func decode(_ type: Double.Type, forKey key: Key) throws -> Double {
        try ZdbValueDecoderImpl.decodeDouble(from: try require(key), codingPath: codingPath + [key])
    }

    func decode(_ type: Float.Type, forKey key: Key) throws -> Float {
        Float(try decode(Double.self, forKey: key))
    }

    func decode(_ type: Int.Type, forKey key: Key) throws -> Int {
        try ZdbValueDecoderImpl.decodeInt(Int.self, from: try require(key), codingPath: codingPath + [key])
    }

    func decode(_ type: Int8.Type, forKey key: Key) throws -> Int8 {
        try ZdbValueDecoderImpl.decodeInt(Int8.self, from: try require(key), codingPath: codingPath + [key])
    }

    func decode(_ type: Int16.Type, forKey key: Key) throws -> Int16 {
        try ZdbValueDecoderImpl.decodeInt(Int16.self, from: try require(key), codingPath: codingPath + [key])
    }

    func decode(_ type: Int32.Type, forKey key: Key) throws -> Int32 {
        try ZdbValueDecoderImpl.decodeInt(Int32.self, from: try require(key), codingPath: codingPath + [key])
    }

    func decode(_ type: Int64.Type, forKey key: Key) throws -> Int64 {
        try ZdbValueDecoderImpl.decodeInt(Int64.self, from: try require(key), codingPath: codingPath + [key])
    }

    func decode(_ type: UInt.Type, forKey key: Key) throws -> UInt {
        try ZdbValueDecoderImpl.decodeInt(UInt.self, from: try require(key), codingPath: codingPath + [key])
    }

    func decode(_ type: UInt8.Type, forKey key: Key) throws -> UInt8 {
        try ZdbValueDecoderImpl.decodeInt(UInt8.self, from: try require(key), codingPath: codingPath + [key])
    }

    func decode(_ type: UInt16.Type, forKey key: Key) throws -> UInt16 {
        try ZdbValueDecoderImpl.decodeInt(UInt16.self, from: try require(key), codingPath: codingPath + [key])
    }

    func decode(_ type: UInt32.Type, forKey key: Key) throws -> UInt32 {
        try ZdbValueDecoderImpl.decodeInt(UInt32.self, from: try require(key), codingPath: codingPath + [key])
    }

    func decode(_ type: UInt64.Type, forKey key: Key) throws -> UInt64 {
        try ZdbValueDecoderImpl.decodeInt(UInt64.self, from: try require(key), codingPath: codingPath + [key])
    }

    func decode<T: Decodable>(_ type: T.Type, forKey key: Key) throws -> T {
        let v = try require(key)
        return try ZdbValueDecoderImpl.decodeNested(type, from: v, codingPath: codingPath + [key])
    }

    func nestedContainer<NestedKey: CodingKey>(
        keyedBy type: NestedKey.Type,
        forKey key: Key
    ) throws -> KeyedDecodingContainer<NestedKey> {
        let v = try require(key)
        return try ZdbValueDecoderImpl(value: v, codingPath: codingPath + [key]).container(keyedBy: type)
    }

    func nestedUnkeyedContainer(forKey key: Key) throws -> UnkeyedDecodingContainer {
        let v = try require(key)
        return try ZdbValueDecoderImpl(value: v, codingPath: codingPath + [key]).unkeyedContainer()
    }

    func superDecoder() throws -> Decoder {
        let v = map[AnyCodingKey.super.stringValue] ?? .null
        return ZdbValueDecoderImpl(value: v, codingPath: codingPath + [AnyCodingKey.super])
    }

    func superDecoder(forKey key: Key) throws -> Decoder {
        let v = map[key.stringValue] ?? .null
        return ZdbValueDecoderImpl(value: v, codingPath: codingPath + [key])
    }
}

private struct ZdbUnkeyedDecodingContainer: UnkeyedDecodingContainer {
    let items: [ZdbValue]
    let codingPath: [CodingKey]
    var currentIndex: Int = 0

    var count: Int? { items.count }
    var isAtEnd: Bool { currentIndex >= items.count }

    private mutating func nextValue() throws -> (ZdbValue, [CodingKey]) {
        guard !isAtEnd else {
            throw DecodingError.valueNotFound(
                ZdbValue.self,
                DecodingError.Context(codingPath: codingPath, debugDescription: "Unkeyed container is at end")
            )
        }
        let idx = currentIndex
        currentIndex += 1
        return (items[idx], codingPath + [AnyCodingKey(intValue: idx)])
    }

    mutating func decodeNil() throws -> Bool {
        guard !isAtEnd else { return true }
        let v = items[currentIndex]
        if v.isNull || v.isAbsent {
            currentIndex += 1
            return true
        }
        return false
    }

    mutating func decode(_ type: Bool.Type) throws -> Bool {
        let (v, path) = try nextValue()
        guard case .bool(let b) = v else {
            throw DecodingError.typeMismatch(Bool.self, DecodingError.Context(codingPath: path, debugDescription: "Expected bool, got \(v)"))
        }
        return b
    }

    mutating func decode(_ type: String.Type) throws -> String {
        let (v, path) = try nextValue()
        switch v {
        case .string(let s): return s
        case .reference(let p): return p
        default:
            throw DecodingError.typeMismatch(String.self, DecodingError.Context(codingPath: path, debugDescription: "Expected string, got \(v)"))
        }
    }

    mutating func decode(_ type: Double.Type) throws -> Double {
        let (v, path) = try nextValue()
        return try ZdbValueDecoderImpl.decodeDouble(from: v, codingPath: path)
    }

    mutating func decode(_ type: Float.Type) throws -> Float {
        Float(try decode(Double.self))
    }

    mutating func decode(_ type: Int.Type) throws -> Int {
        let (v, path) = try nextValue()
        return try ZdbValueDecoderImpl.decodeInt(Int.self, from: v, codingPath: path)
    }

    mutating func decode(_ type: Int8.Type) throws -> Int8 {
        let (v, path) = try nextValue()
        return try ZdbValueDecoderImpl.decodeInt(Int8.self, from: v, codingPath: path)
    }

    mutating func decode(_ type: Int16.Type) throws -> Int16 {
        let (v, path) = try nextValue()
        return try ZdbValueDecoderImpl.decodeInt(Int16.self, from: v, codingPath: path)
    }

    mutating func decode(_ type: Int32.Type) throws -> Int32 {
        let (v, path) = try nextValue()
        return try ZdbValueDecoderImpl.decodeInt(Int32.self, from: v, codingPath: path)
    }

    mutating func decode(_ type: Int64.Type) throws -> Int64 {
        let (v, path) = try nextValue()
        return try ZdbValueDecoderImpl.decodeInt(Int64.self, from: v, codingPath: path)
    }

    mutating func decode(_ type: UInt.Type) throws -> UInt {
        let (v, path) = try nextValue()
        return try ZdbValueDecoderImpl.decodeInt(UInt.self, from: v, codingPath: path)
    }

    mutating func decode(_ type: UInt8.Type) throws -> UInt8 {
        let (v, path) = try nextValue()
        return try ZdbValueDecoderImpl.decodeInt(UInt8.self, from: v, codingPath: path)
    }

    mutating func decode(_ type: UInt16.Type) throws -> UInt16 {
        let (v, path) = try nextValue()
        return try ZdbValueDecoderImpl.decodeInt(UInt16.self, from: v, codingPath: path)
    }

    mutating func decode(_ type: UInt32.Type) throws -> UInt32 {
        let (v, path) = try nextValue()
        return try ZdbValueDecoderImpl.decodeInt(UInt32.self, from: v, codingPath: path)
    }

    mutating func decode(_ type: UInt64.Type) throws -> UInt64 {
        let (v, path) = try nextValue()
        return try ZdbValueDecoderImpl.decodeInt(UInt64.self, from: v, codingPath: path)
    }

    mutating func decode<T: Decodable>(_ type: T.Type) throws -> T {
        let (v, path) = try nextValue()
        return try ZdbValueDecoderImpl.decodeNested(type, from: v, codingPath: path)
    }

    mutating func nestedContainer<NestedKey: CodingKey>(
        keyedBy type: NestedKey.Type
    ) throws -> KeyedDecodingContainer<NestedKey> {
        let (v, path) = try nextValue()
        return try ZdbValueDecoderImpl(value: v, codingPath: path).container(keyedBy: type)
    }

    mutating func nestedUnkeyedContainer() throws -> UnkeyedDecodingContainer {
        let (v, path) = try nextValue()
        return try ZdbValueDecoderImpl(value: v, codingPath: path).unkeyedContainer()
    }

    mutating func superDecoder() throws -> Decoder {
        let (v, path) = try nextValue()
        return ZdbValueDecoderImpl(value: v, codingPath: path)
    }
}

private struct ZdbSingleValueDecodingContainer: SingleValueDecodingContainer {
    let value: ZdbValue
    let codingPath: [CodingKey]

    func decodeNil() -> Bool {
        value.isNull || value.isAbsent
    }

    func decode(_ type: Bool.Type) throws -> Bool {
        guard case .bool(let b) = value else {
            throw DecodingError.typeMismatch(Bool.self, DecodingError.Context(codingPath: codingPath, debugDescription: "Expected bool, got \(value)"))
        }
        return b
    }

    func decode(_ type: String.Type) throws -> String {
        switch value {
        case .string(let s): return s
        case .reference(let p): return p
        default:
            throw DecodingError.typeMismatch(String.self, DecodingError.Context(codingPath: codingPath, debugDescription: "Expected string, got \(value)"))
        }
    }

    func decode(_ type: Double.Type) throws -> Double {
        try ZdbValueDecoderImpl.decodeDouble(from: value, codingPath: codingPath)
    }

    func decode(_ type: Float.Type) throws -> Float {
        Float(try decode(Double.self))
    }

    func decode(_ type: Int.Type) throws -> Int {
        try ZdbValueDecoderImpl.decodeInt(Int.self, from: value, codingPath: codingPath)
    }

    func decode(_ type: Int8.Type) throws -> Int8 {
        try ZdbValueDecoderImpl.decodeInt(Int8.self, from: value, codingPath: codingPath)
    }

    func decode(_ type: Int16.Type) throws -> Int16 {
        try ZdbValueDecoderImpl.decodeInt(Int16.self, from: value, codingPath: codingPath)
    }

    func decode(_ type: Int32.Type) throws -> Int32 {
        try ZdbValueDecoderImpl.decodeInt(Int32.self, from: value, codingPath: codingPath)
    }

    func decode(_ type: Int64.Type) throws -> Int64 {
        try ZdbValueDecoderImpl.decodeInt(Int64.self, from: value, codingPath: codingPath)
    }

    func decode(_ type: UInt.Type) throws -> UInt {
        try ZdbValueDecoderImpl.decodeInt(UInt.self, from: value, codingPath: codingPath)
    }

    func decode(_ type: UInt8.Type) throws -> UInt8 {
        try ZdbValueDecoderImpl.decodeInt(UInt8.self, from: value, codingPath: codingPath)
    }

    func decode(_ type: UInt16.Type) throws -> UInt16 {
        try ZdbValueDecoderImpl.decodeInt(UInt16.self, from: value, codingPath: codingPath)
    }

    func decode(_ type: UInt32.Type) throws -> UInt32 {
        try ZdbValueDecoderImpl.decodeInt(UInt32.self, from: value, codingPath: codingPath)
    }

    func decode(_ type: UInt64.Type) throws -> UInt64 {
        try ZdbValueDecoderImpl.decodeInt(UInt64.self, from: value, codingPath: codingPath)
    }

    func decode<T: Decodable>(_ type: T.Type) throws -> T {
        try ZdbValueDecoderImpl.decodeNested(type, from: value, codingPath: codingPath)
    }
}

// MARK: - Typed Operations & Collection Ergonomics

public protocol ZdbDocumentOperations: AnyObject, Sendable {
    func getRawValue(path: String) async throws -> ZdbValue
    func setRawValue(path: String, value: ZdbValue, options: MutationOptions) async throws -> MutationReceipt
    func updateRawFields(path: String, patch: [String: ZdbValue], options: MutationOptions) async throws -> MutationReceipt
    func deleteRawValue(path: String, options: MutationOptions) async throws -> MutationReceipt
    func listRawRecords(request: QueryRequest) async throws -> [RecordEnvelope]
}

public struct ZdbTypedCollection<T: Codable & Sendable>: Sendable {
    public let path: String
    private let ops: ZdbDocumentOperations

    public init(path: String, operations: ZdbDocumentOperations) {
        self.path = path.hasSuffix("/") && path.count > 1 ? String(path.dropLast()) : path
        self.ops = operations
    }

    public func documentPath(for id: String) -> String {
        if path == "/" { return "/\(id)" }
        return "\(path)/\(id)"
    }

    public func get(id: String) async throws -> T? {
        let val = try await ops.getRawValue(path: documentPath(for: id))
        if val.isAbsent || val.isNull { return nil }
        return try ZdbCodable.decode(T.self, from: val)
    }

    @discardableResult
    public func set(id: String, value: T, options: MutationOptions = MutationOptions()) async throws -> MutationReceipt {
        let encoded = try ZdbCodable.encode(value)
        return try await ops.setRawValue(path: documentPath(for: id), value: encoded, options: options)
    }

    @discardableResult
    public func update(id: String, patch: [String: ZdbValue], options: MutationOptions = MutationOptions()) async throws -> MutationReceipt {
        try await ops.updateRawFields(path: documentPath(for: id), patch: patch, options: options)
    }

    @discardableResult
    public func delete(id: String, options: MutationOptions = MutationOptions()) async throws -> MutationReceipt {
        try await ops.deleteRawValue(path: documentPath(for: id), options: options)
    }

    public func list(
        filters: [QueryFilter] = [],
        orderBy: [QueryOrderBy] = [],
        limit: UInt32? = nil,
        vector: VectorQuery? = nil
    ) async throws -> [T] {
        let req = QueryRequest(path: path, filters: filters, vector: vector, orderBy: orderBy, limit: limit, exactGet: false)
        let records = try await ops.listRawRecords(request: req)
        return try records.map { try ZdbCodable.decode(T.self, from: $0.payload) }
    }
}

extension ZdbClient: ZdbDocumentOperations {
    public func getRawValue(path: String) async throws -> ZdbValue {
        try await at(path).get().data
    }

    public func setRawValue(path: String, value: ZdbValue, options: MutationOptions) async throws -> MutationReceipt {
        try await at(path).set(value, options: options)
    }

    public func updateRawFields(path: String, patch: [String: ZdbValue], options: MutationOptions) async throws -> MutationReceipt {
        try await at(path).patch(patch, options: options)
    }

    public func deleteRawValue(path: String, options: MutationOptions) async throws -> MutationReceipt {
        try await at(path).delete(options: options)
    }

    public func listRawRecords(request: QueryRequest) async throws -> [RecordEnvelope] {
        try await executeList(request).data
    }

    public func get<T: Decodable>(path: String, as type: T.Type = T.self) async throws -> T? {
        let val = try await at(path).get().data
        if val.isAbsent || val.isNull { return nil }
        return try ZdbCodable.decode(type, from: val)
    }

    @discardableResult
    public func set<T: Encodable>(
        path: String,
        value: T,
        options: MutationOptions = MutationOptions()
    ) async throws -> MutationReceipt {
        try await at(path).set(try ZdbCodable.encode(value), options: options)
    }

    public func collection<T: Codable & Sendable>(
        path: String,
        as type: T.Type = T.self
    ) -> ZdbTypedCollection<T> {
        ZdbTypedCollection<T>(path: path, operations: self)
    }
}

extension ZdbBuilder {
    public func get<T: Decodable & Sendable>(as type: T.Type = T.self) async throws -> ResultEnvelope<T?> {
        let env = try await get()
        let decoded: T? = (env.data.isAbsent || env.data.isNull) ? nil : try ZdbCodable.decode(type, from: env.data)
        return ResultEnvelope(
            data: decoded,
            source: env.source,
            complete: env.complete,
            pendingWrites: env.pendingWrites,
            revision: env.revision,
            databaseEpoch: env.databaseEpoch,
            nextPageCursor: env.nextPageCursor,
            includedRefs: env.includedRefs
        )
    }

    @discardableResult
    public func set<T: Encodable>(
        _ value: T,
        options: MutationOptions = MutationOptions()
    ) async throws -> MutationReceipt {
        try await set(try ZdbCodable.encode(value), options: options)
    }
}
