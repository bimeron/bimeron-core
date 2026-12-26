import CoreBridge
import Foundation

typealias Snapshot = GeoDataSnapshot
func pair(_ ip: UInt8, _ site: UInt8 = 3, version: String = "v1") throws -> Snapshot {
    try Snapshot(version: version, geoIP: Data([ip]), geoSite: Data([site]))
}

func rejects(_ expected: Snapshot.Failure, _ action: () throws -> Void) throws {
    do {
        try action()
        fatalError("Expected \(expected)")
    } catch let error as Snapshot.Failure {
        precondition(error == expected)
    }
    precondition(creations.isEmpty)
}

let profile = Data([1, 0, 7])
let first = try pair(1)
let groups = try first.groups()
precondition(groups.geoIP == ["test"] && groups.geoSite == ["site"])
let pin = try first.validate(profile)
let descriptor = try GeoDataDescriptor.decode(JSONEncoder().encode(pin) as NSData)
precondition(descriptor == pin)
precondition(pin.profileHash == "cc16a44529d2b5a92d014d63669540ce2f7dd654d97971b0b3b60edc44d457a7")
precondition(pin.geoIPHash == "4bf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a")
precondition(pin.geoSiteHash == "084fed08b978af4d7d196a7446a86b58009e636b611db16211b65a9aadff29c5")
try rejects(.invalidDescriptor) { _ = try GeoDataDescriptor.decode("wrong type") }
let absent = try GeoDataDescriptor.decode(nil)
precondition(absent == nil)
func start(_ load: (GeoDataDescriptor) throws -> Snapshot) throws -> UInt64 {
    try Snapshot.prepare(profile: profile, expected: descriptor, load: load)()
}
let unknown = GeoDataDescriptor(version: "unknown", geoIPHash: pin.geoIPHash,
                                geoSiteHash: pin.geoSiteHash, profileHash: pin.profileHash)
do {
    _ = try Snapshot.prepare(profile: profile, expected: unknown) { requested in
        precondition(requested == unknown)
        throw CocoaError(.fileReadNoSuchFile)
    }()
    fatalError("Expected unknown version lookup to refuse startup")
} catch CocoaError.fileReadNoSuchFile {}
precondition(validations.count == 1 && creations.isEmpty && ordinary.isEmpty)

let plain = try Snapshot.prepare(profile: profile, expected: nil) { _ in fatalError() }()
precondition(plain == 41)
try rejects(.invalidProfile) { _ = try pair(2).validate(profile) }
try rejects(.snapshotMismatch) { _ = try start { _ in try pair(2) } }
try rejects(.snapshotMismatch) { _ = try start { _ in try pair(1, 4) } }
try rejects(.snapshotMismatch) { _ = try start { _ in try pair(1, version: "v2") } }
try rejects(.invalidDataset) { _ = try pair(1, 255).validate(profile) }
try rejects(.incompletePair) {
    _ = try start { try Snapshot(version: $0.version, geoIP: Data([1]), geoSite: Data()) }
}
do {
    _ = try start { _ in throw CocoaError(.fileReadNoPermission) }
    fatalError("Expected denied access")
} catch CocoaError.fileReadNoPermission {}
precondition(created.isEmpty)
try rejects(.invalidVersion) { _ = try pair(1, version: " ") }
let limit = 64 * 1024 * 1024
precondition(Snapshot.allowedSize.contains(limit) && !Snapshot.allowedSize.contains(limit + 1))
try rejects(.incompletePair) {
    _ = try Snapshot(version: "v1", geoIP: Data(count: limit + 1), geoSite: Data([3]))
}
try rejects(.snapshotMismatch) {
    _ = try Snapshot.prepare(profile: Data([1, 0, 8]), expected: pin) { _ in first }()
}
let invalid = GeoDataDescriptor(version: "v1", geoIPHash: "../", geoSiteHash: pin.geoSiteHash,
                                profileHash: pin.profileHash)
try rejects(.invalidDescriptor) { _ = try GeoDataDescriptor.decode(JSONEncoder().encode(invalid)) }
let emptyVersion = GeoDataDescriptor(version: "", geoIPHash: pin.geoIPHash,
                                     geoSiteHash: pin.geoSiteHash, profileHash: pin.profileHash)
try rejects(.invalidVersion) { _ = try GeoDataDescriptor.decode(JSONEncoder().encode(emptyVersion)) }
precondition(ordinary == [profile] && creations.isEmpty)
validations.removeAll()
let handle = try start { _ in first }
precondition(handle == 42 && created == [1, 3])
let expected = [profile, Data([1]), Data([3])]
precondition(creations == [expected] && validations == [expected])
creationFails = true
let failed = try start { _ in first }
let failedPlain = try Snapshot.prepare(profile: profile, expected: nil) { _ in fatalError() }()
precondition(failed == 0 && failedPlain == 0 && ordinary == [profile, profile])
precondition(creations == [expected, expected] && validations == creations)

let container = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
defer { try? FileManager.default.removeItem(at: container) }
let group = "fixture"
func shared(_ configured: Any?, _ requested: Any?, _ entitled: [String], _ url: URL?) throws -> GeoDataCache? {
    try GeoDataCache.shared(configured: configured, requested: requested, entitled: entitled) {
        precondition($0 == group)
        return url
    }
}
let disabled = try shared(nil, nil, [], nil)
precondition(disabled == nil)
for (configured, requested, entitled, url) in [
    (nil, group, [group], container), (group, nil, [group], container),
    (group, "other", [group], container), (group, group, [], container), (group, group, [group], nil)
] as [(String?, String?, [String], URL?)] {
    do {
        _ = try shared(configured, requested, entitled, url)
        fatalError("Expected shared cache rejection")
    } catch CocoaError.fileReadNoPermission {}
}
let cache = try shared(group, group, [group], container)!
for (hash, name, bytes) in [(pin.geoIPHash, "geoip.dat", Data([1])), (pin.geoSiteHash, "geosite.dat", Data([3]))] {
    let dir = cache.root.appendingPathComponent(hash)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    try bytes.write(to: dir.appendingPathComponent(name))
}
creationFails = false
creations.removeAll()
let create = try Snapshot.prepare(profile: profile, expected: pin, load: cache.resolve)
let site = cache.root.appendingPathComponent(pin.geoSiteHash).appendingPathComponent("geosite.dat")
try Data([4]).write(to: site)
try rejects(.snapshotMismatch) { _ = try start(cache.resolve) }
let sharedHandle = create()
precondition(sharedHandle == 42 && creations == [expected])
print("PASS GeoData snapshot and shared cache")
