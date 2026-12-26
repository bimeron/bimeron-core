import Foundation
import Security

struct GeoDataCache {
    static let groupKey = "BimeronGeoDataAppGroup"

    static func shared(configured: Any?, requested: Any?) throws -> Self? {
        guard configured != nil || requested != nil else { return nil }
        let task = SecTaskCreateFromSelf(nil)
        let groups = task.flatMap {
            SecTaskCopyValueForEntitlement($0, "com.apple.security.application-groups" as CFString, nil)
        } as? [String] ?? []
        return try shared(configured: configured, requested: requested, entitled: groups) {
            FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: $0)
        }
    }

    static func shared(configured: Any?, requested: Any?, entitled: [String],
                       container: (String) -> URL?) throws -> Self? {
        guard configured != nil || requested != nil else { return nil }
        guard let group = configured as? String, !group.isEmpty, group == requested as? String,
              entitled.contains(group), let url = container(group), url.isFileURL else {
            throw CocoaError(.fileReadNoPermission)
        }
        return Self(root: url.appendingPathComponent("GeoData", isDirectory: true))
    }

    let root: URL

    static func load(_ pin: GeoDataDescriptor) throws -> GeoDataSnapshot {
        let support = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                  appropriateFor: nil, create: false)
        return try GeoDataCache(root: support.appendingPathComponent("Bimeron/GeoData")).resolve(pin)
    }

    func resolve(_ pin: GeoDataDescriptor) throws -> GeoDataSnapshot {
        let directory = open(root.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard directory >= 0 else { throw CocoaError(.fileReadNoPermission) }
        defer { close(directory) }

        func read(_ hash: String, _ name: String) throws -> Data {
            guard hash.utf8.count == 64, hash.utf8.allSatisfy({
                (48...57).contains($0) || (97...102).contains($0)
            }) else { throw GeoDataSnapshot.Failure.invalidDescriptor }
            let folder = openat(directory, hash, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
            guard folder >= 0 else { throw CocoaError(.fileReadNoSuchFile) }
            defer { close(folder) }
            let fd = openat(folder, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
            guard fd >= 0 else { throw CocoaError(.fileReadNoSuchFile) }
            let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            defer { try? file.close() }
            var info = stat()
            guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
                  GeoDataSnapshot.allowedSize.contains(Int(info.st_size)),
                  let data = try file.read(upToCount: Int(info.st_size)), data.count == info.st_size,
                  try file.read(upToCount: 1) == nil else { throw GeoDataSnapshot.Failure.invalidDataset }
            return data
        }

        return try GeoDataSnapshot(version: pin.version, geoIP: read(pin.geoIPHash, "geoip.dat"),
                                   geoSite: read(pin.geoSiteHash, "geosite.dat"))
    }
}
