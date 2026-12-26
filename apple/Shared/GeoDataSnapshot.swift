import CoreBridge
import CryptoKit
import Foundation

struct GeoDataDescriptor: Codable, Equatable {
    let version: String
    let geoIPHash: String
    let geoSiteHash: String
    let profileHash: String

    static func decode(_ value: Any?) throws -> Self? {
        guard let value else { return nil }
        guard let data = value as? Data else { throw GeoDataSnapshot.Failure.invalidDescriptor }
        let descriptor = try JSONDecoder().decode(Self.self, from: data)
        guard !descriptor.version.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw GeoDataSnapshot.Failure.invalidVersion
        }
        for hash in [descriptor.geoIPHash, descriptor.geoSiteHash, descriptor.profileHash] {
            guard hash.utf8.count == 64, hash.utf8.allSatisfy({
                (48...57).contains($0) || (97...102).contains($0)
            }) else { throw GeoDataSnapshot.Failure.invalidDescriptor }
        }
        return descriptor
    }
}

struct GeoDataSnapshot {
    enum Failure: Error {
        case invalidDescriptor, invalidVersion, incompletePair, snapshotMismatch, invalidDataset, invalidProfile
    }

    static let allowedSize = 1...(64 * 1024 * 1024)
    private let version: String
    private let ip: Data
    private let site: Data

    init(version: String, geoIP: Data, geoSite: Data) throws {
        guard !version.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw Failure.invalidVersion
        }
        let allowed = Self.allowedSize
        guard allowed.contains(geoIP.count), allowed.contains(geoSite.count) else {
            throw Failure.incompletePair
        }
        // Own the bytes even when the source uses mutable file mappings.
        ip = geoIP.withUnsafeBytes { Data($0) }
        site = geoSite.withUnsafeBytes { Data($0) }
        self.version = version
    }

    private func descriptor(for profile: Data) -> GeoDataDescriptor {
        func digest(_ data: Data) -> String {
            SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        }
        return GeoDataDescriptor(version: version, geoIPHash: digest(ip), geoSiteHash: digest(site),
                                 profileHash: digest(profile))
    }

    private static func result(_ pointer: UnsafeMutablePointer<CChar>?, failure: Failure) throws -> [String: Any] {
        guard let pointer else { throw failure }
        defer { RLFree(pointer) }
        guard let json = try? JSONSerialization.jsonObject(with: Data(String(cString: pointer).utf8)) as? [String: Any],
              json["error"] is NSNull else { throw failure }
        return json
    }

    func groups() throws -> (geoIP: [String], geoSite: [String]) {
        func list(_ kind: String, _ data: Data) throws -> [String] {
            var name = Array(kind.utf8CString)
            let pointer = data.withUnsafeBytes {
                RLGeoDataGroups(&name, UnsafeMutableRawPointer(mutating: $0.baseAddress), Int32($0.count))
            }
            guard let groups = try Self.result(pointer, failure: .invalidDataset)["groups"] as? [String] else {
                throw Failure.invalidDataset
            }
            return groups
        }
        return try (list("geoip", ip), list("geosite", site))
    }

    func validate(_ profile: Data) throws -> GeoDataDescriptor {
        let profile = profile.withUnsafeBytes { Data($0) }
        try check(profile)
        return descriptor(for: profile)
    }

    private func check(_ profile: Data) throws {
        guard Int32(exactly: profile.count) != nil else { throw Failure.invalidProfile }
        _ = try groups()
        _ = try Self.result(call(profile, RLValidateConfigWithGeoData), failure: .invalidProfile)
    }

    private func call<T>(_ profile: Data, _ bridge: (UnsafeMutableRawPointer?, Int32,
        UnsafeMutableRawPointer?, Int32, UnsafeMutableRawPointer?, Int32) -> T) -> T {
        let size = Int32(profile.count)
        return profile.withUnsafeBytes { config in
            ip.withUnsafeBytes { a in
                site.withUnsafeBytes { b in
                    bridge(UnsafeMutableRawPointer(mutating: config.baseAddress), size,
                           UnsafeMutableRawPointer(mutating: a.baseAddress), Int32(a.count),
                           UnsafeMutableRawPointer(mutating: b.baseAddress), Int32(b.count))
                }
            }
        }
    }

    static func prepare(profile: Data, expected: GeoDataDescriptor?,
                       load: (GeoDataDescriptor) throws -> GeoDataSnapshot) throws -> () -> UInt64 {
        guard let expected else {
            guard let size = Int32(exactly: profile.count) else { throw Failure.invalidProfile }
            return { profile.withUnsafeBytes { RLCreate(UnsafeMutableRawPointer(mutating: $0.baseAddress), size) } }
        }
        let snapshot = try load(expected)
        let profile = profile.withUnsafeBytes { Data($0) }
        guard snapshot.descriptor(for: profile) == expected else { throw Failure.snapshotMismatch }
        try snapshot.check(profile)
        return { snapshot.call(profile, RLCreateWithGeoData) }
    }
}
