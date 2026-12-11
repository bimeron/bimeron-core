import Foundation

private let profileLimit = 65_536
enum ImportError: Error {
    case tooLarge, invalidUTF8
}

private func readProfileText(_ url: URL) throws -> String {
    let file = try FileHandle(forReadingFrom: url)
    defer { try? file.close() }
    var data = Data()
    while let chunk = try file.read(upToCount: profileLimit + 1 - data.count), !chunk.isEmpty {
        guard chunk.count <= profileLimit - data.count else { throw ImportError.tooLarge }
        data.append(chunk)
    }
    guard let text = String(data: data, encoding: .utf8) else { throw ImportError.invalidUTF8 }
    return text
}

func inlineProfile(_ path: String) throws -> Data {
    let url = URL(fileURLWithPath: path)
    let source = try readProfileText(url)
    var inKey = false
    var result = Data()
    func append(_ text: String) throws {
        guard text.utf8.count <= profileLimit - result.count else { throw ImportError.tooLarge }
        result.append(contentsOf: text.utf8)
    }
    for (index, line) in source.components(separatedBy: .newlines).enumerated() {
        if index > 0 { try append("\n") }
        let text = line.trimmingCharacters(in: .whitespaces)
        if text.hasPrefix("[") { inKey = text == "[AccessKey]" }
        if inKey, let separator = text.firstIndex(of: "="), text[..<separator].trimmingCharacters(in: .whitespaces) == "File" {
            let filename = text[text.index(after: separator)...].trimmingCharacters(in: .whitespaces)
            let keyURL = filename.hasPrefix("/") ? URL(fileURLWithPath: filename) : url.deletingLastPathComponent().appendingPathComponent(filename)
            let key = try readProfileText(keyURL).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !key.contains("\n"), !key.contains("\r") else { throw NSError(domain: "Bimeron", code: 1) }
            try append("Key = ")
            try append(key)
        } else {
            try append(line)
        }
    }
    return result
}
