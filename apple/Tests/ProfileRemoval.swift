import Foundation
import Security

@main
enum ProfileRemovalTest {
    static func main() throws {
        let id = UUID().uuidString
        for status in [errSecSuccess, errSecItemNotFound, errSecInteractionNotAllowed] {
            var calls = 0
            do {
                try ProfileStore.remove(id) { query in
                    calls += 1
                    precondition(CFEqual(query, ProfileStore.query(id) as CFDictionary))
                    return status
                }
                precondition(status != errSecInteractionNotAllowed)
            } catch let error as NSError {
                precondition(status == errSecInteractionNotAllowed)
                precondition(error.domain == NSOSStatusErrorDomain && error.code == Int(status))
            }
            precondition(calls == 1)
        }
    }
}
