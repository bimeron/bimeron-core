import Foundation
import Security

@main
enum ProfileRemovalTest {
    enum SimulatedFailure: Error { case cleanup, clear }

    static func checkRestart(previous: String?, saved: Bool) throws {
        let next = UUID().uuidString
        let unrelated = UUID().uuidString
        let active = saved ? next : previous
        let inactive = saved ? previous! : next
        let transaction = ProfileTransaction(previous: previous, next: next)
        var record: Data? = try JSONEncoder().encode(transaction)
        var secrets = Set([previous, next, unrelated].compactMap { $0 })

        func restart(_ failure: SimulatedFailure?) throws {
            guard let data = record else { return }
            try ProfileTransaction.replay(data, active: active, remove: { id, operation in
                precondition(id == inactive)
                precondition(operation == (saved ? nil : transaction.operation))
                if failure == .cleanup { throw SimulatedFailure.cleanup }
                secrets.remove(id)
            }, clear: {
                if failure == .clear { throw SimulatedFailure.clear }
                record = nil
            })
        }
        do { try restart(.cleanup); preconditionFailure("expected cleanup failure") }
        catch SimulatedFailure.cleanup {}
        precondition(record != nil && secrets.contains(inactive))
        do { try restart(.clear); preconditionFailure("expected record deletion failure") }
        catch SimulatedFailure.clear {}
        precondition(record != nil && !secrets.contains(inactive))
        try restart(nil)
        try restart(nil)
        precondition(record == nil && secrets == Set([active, unrelated].compactMap { $0 }))
    }

    static func main() throws {
        try checkRestart(previous: UUID().uuidString, saved: true)
        try checkRestart(previous: UUID().uuidString, saved: false)
        try checkRestart(previous: nil, saved: false)
        let record = ProfileTransaction(previous: UUID().uuidString, next: UUID().uuidString)
        do {
            try ProfileTransaction.replay(JSONEncoder().encode(record), active: UUID().uuidString,
                                          remove: { _, _ in preconditionFailure("unexpected deletion") },
                                          clear: { preconditionFailure("unexpected record deletion") })
            preconditionFailure("unexpected active profile accepted")
        } catch let error as CocoaError { precondition(error.code == .fileReadCorruptFile) }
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
