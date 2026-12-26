import Foundation
import CoreBridge

final class Store: AckStore {
    var current: StopAck?

    func replace(_ expected: StopAck?, with next: StopAck?) throws {
        guard current == expected else { throw AckError.conflict }
        if next?.state == .confirmed { throw AckError.unavailable }
        current = next
    }
}

let store = Store()
let profile = UUID().uuidString
let initial = ["stop_initial": NSNumber(value: true)]
var owner: StopSession? = StopSession(store: store)
var handle = try owner!.create(profile: profile, options: initial) { 101 }
stopResults = [0]
owner!.stop(&handle)
precondition(handle == 0 && calls == ["stop 101"])
let pending = store.current!
precondition(pending.state == .stopping)
owner = nil

let replacement = StopSession(store: store)
precondition(!replacement.retry(pending, handle: &handle))
let options = ["stop_predecessor": try JSONEncoder().encode(pending) as NSData]
do {
    _ = try replacement.create(profile: UUID().uuidString, options: options) {
        fatalError("Replacement must never create Core without confirmation")
    }
    fatalError("Replacement admitted without confirmation")
} catch AckError.conflict {}
precondition(store.current == pending && calls == ["stop 101"] && stopResults.isEmpty)
print("PASS: owner loss after teardown and failed persistence cannot confirm or restart")
