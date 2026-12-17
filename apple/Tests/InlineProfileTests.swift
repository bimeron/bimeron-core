import Foundation

@main
struct InlineProfileTests {
    static func main() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let profile = directory.appendingPathComponent("profile.conf")
        let key = directory.appendingPathComponent("key")
        let limit = 65_536

        func expect(_ expected: String) throws {
            let actual = try inlineProfile(profile.path)
            precondition(actual == Data(expected.utf8), "unexpected expanded profile")
        }
        func expectTooLarge() throws {
            do {
                _ = try inlineProfile(profile.path)
                fatalError("oversized input accepted")
            } catch ImportError.tooLarge {}
        }

        // A multibyte character makes the character and byte counts differ.
        let source = String(repeating: "\u{e9}", count: limit / 2)
        try Data(source.utf8).write(to: profile)
        try expect(source)
        try (Data(source.utf8) + Data([0xff])).write(to: profile)
        try expectTooLarge()
        try Data([0xff]).write(to: profile)
        do {
            _ = try inlineProfile(profile.path)
            fatalError("invalid UTF-8 accepted")
        } catch ImportError.invalidUTF8 {}

        let reference = "[AccessKey]\nFile = key"
        try Data(reference.utf8).write(to: profile)
        let padded = "x" + String(repeating: " ", count: limit - 1)
        try Data(padded.utf8).write(to: key)
        try expect("[AccessKey]\nKey = x")
        try Data((padded + " ").utf8).write(to: key)
        try expectTooLarge()

        let repeated = reference + "\nFile = " + key.path
        let value = String(repeating: "x", count: (limit - "[AccessKey]\nKey = \nKey = \n".utf8.count) / 2)
        try Data(value.utf8).write(to: key)
        let expanded = "[AccessKey]\nKey = " + value + "\nKey = " + value
        let padding = String(repeating: "\n", count: limit - expanded.utf8.count)
        try Data((repeated + padding).utf8).write(to: profile)
        try expect(expanded + padding)
        try Data((repeated + padding + "\n").utf8).write(to: profile)
        try expectTooLarge()

        // Put the extra byte before expansion so the second key crosses the limit.
        let prefix = String(repeating: "\n", count: padding.utf8.count + 1)
        try Data((prefix + repeated).utf8).write(to: profile)
        try expectTooLarge()
    }
}
