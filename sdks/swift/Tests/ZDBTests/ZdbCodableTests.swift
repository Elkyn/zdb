import Testing
import Foundation
@testable import ZDB

private struct AuthorProfile: Codable, Sendable, Equatable {
    let name: String
    let verified: Bool
}

private enum PostStatus: String, Codable, Sendable, Equatable {
    case draft
    case published
}

private struct BlogPost: Codable, Sendable, Equatable {
    let title: String
    let likes: Int64
    let rating: Double
    let status: PostStatus
    let tags: [String]
    let metadata: [String: String]
    let author: AuthorProfile
    let authorRef: ZdbRef
    let createdAt: Date
    let attachment: Data
    let subtitle: String?
}

@Suite("ZDB Swift Codable & Typed Collection Tests")
struct ZdbCodableTests {
    private func makeTempDir(_ name: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("zdb_swift_codable_\(name)_\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    @Test("ZdbCodable encodes and decodes complex structs with native ZDB types (timestamp, bytes, ref, int64, float64)")
    func testCodableRoundTrip() throws {
        let createdAt = Date(timeIntervalSince1970: 1_700_000_000.123456)
        let post = BlogPost(
            title: "Offline-First Mobile Post",
            likes: 42,
            rating: 4.75,
            status: .published,
            tags: ["swift", "zdb", "offline-first"],
            metadata: ["lang": "en", "region": "us"],
            author: AuthorProfile(name: "Alice", verified: true),
            authorRef: try ZdbRef("/orgs/acme/users/u1"),
            createdAt: createdAt,
            attachment: Data([0x01, 0x02, 0xFE, 0xFF]),
            subtitle: nil
        )

        let zdbVal = try ZdbCodable.encode(post)
        guard case .object(let fields) = zdbVal else {
            Issue.record("Expected ZdbValue.object")
            return
        }

        // Verify exact native ZDB tags!
        #expect(fields["title"] == .string("Offline-First Mobile Post"))
        #expect(fields["likes"] == .int64(42))
        #expect(fields["rating"] == .float64(4.75))
        #expect(fields["status"] == .string("published"))
        #expect(fields["authorRef"] == .reference("/orgs/acme/users/u1"))
        #expect(fields["attachment"] == .bytes(Data([0x01, 0x02, 0xFE, 0xFF])))
        if case .timestamp(let micros) = fields["createdAt"] {
            #expect(micros == 1_700_000_000_123_456)
        } else {
            Issue.record("Expected native .timestamp for Date, got \(String(describing: fields["createdAt"]))")
        }

        // Wire binary round-trip + Codable decode
        let wireBytes = ZdbWireCodec.encodeValue(zdbVal)
        let decodedVal = try ZdbWireCodec.decodeValue(wireBytes)
        let decodedPost = try ZdbCodable.decode(BlogPost.self, from: decodedVal)
        #expect(decodedPost == post)
    }

    @Test("Typed get<T>, set<T>, and collection<T> against embedded ZdbClient")
    func testTypedClientAndCollectionEmbedded() async throws {
        let dir = try makeTempDir("typed")
        defer { try? FileManager.default.removeItem(at: dir) }

        let engine = try ZdbEmbeddedEngine.open(dataDir: dir.path)
        defer { engine.close() }
        let client = try ZdbClient(transport: engine)

        let post1 = BlogPost(
            title: "First Post",
            likes: 10,
            rating: 4.5,
            status: .published,
            tags: ["swift"],
            metadata: [:],
            author: AuthorProfile(name: "Alice", verified: true),
            authorRef: try ZdbRef("/orgs/acme/users/u1"),
            createdAt: Date(timeIntervalSince1970: 1_700_000_000),
            attachment: Data("hello".utf8),
            subtitle: "Intro"
        )

        // Direct client.set<T> and client.get<T>
        _ = try await client.set(path: "/orgs/acme/posts/p1", value: post1)
        let fetched: BlogPost? = try await client.get(path: "/orgs/acme/posts/p1", as: BlogPost.self)
        #expect(fetched == post1)

        let missing: BlogPost? = try await client.get(path: "/orgs/acme/posts/missing", as: BlogPost.self)
        #expect(missing == nil)

        // Typed collection<T>
        let posts = client.collection(path: "/orgs/acme/posts", as: BlogPost.self)
        let post2 = BlogPost(
            title: "Second Post",
            likes: 99,
            rating: 5.0,
            status: .draft,
            tags: ["mobile"],
            metadata: ["tier": "pro"],
            author: AuthorProfile(name: "Bob", verified: false),
            authorRef: try ZdbRef("/orgs/acme/users/u2"),
            createdAt: Date(timeIntervalSince1970: 1_700_000_100),
            attachment: Data(),
            subtitle: nil
        )
        _ = try await posts.set(id: "p2", value: post2)
        #expect(try await posts.get(id: "p2") == post2)

        let all = try await posts.list()
        #expect(all.count == 2)

        _ = try await posts.delete(id: "p2")
        #expect(try await posts.get(id: "p2") == nil)
    }
}
