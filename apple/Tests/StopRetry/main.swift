import Foundation
import CoreBridge
import NetworkExtension

enum ProfileStore {
    static func read(_ id: String) throws -> Data { fatalError("Expected inline profile") }
}

func provider() -> PacketTunnelProvider {
    let provider = PacketTunnelProvider()
    provider.stopSession = nil
    let config = NETunnelProviderProtocol()
    config.providerConfiguration = ["profile_id": "DEADBEEF-0000-4000-8000-000000000001"]
    provider.protocolConfiguration = config
    return provider
}

func start(_ provider: PacketTunnelProvider, expecting code: Int) {
    provider.startTunnel(options: ["profile_data": NSData()]) { error in
        guard let error = error as NSError?, error.domain == "Bimeron", error.code == code else {
            fail("Expected Bimeron error \(code), got \(String(describing: error)); calls: \(calls)")
        }
    }
}

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data(("FAIL: " + message + "\n").utf8))
    exit(1)
}

func stop(_ provider: PacketTunnelProvider) {
    let done = DispatchSemaphore(value: 0)
    provider.stopTunnel(with: .userInitiated) { done.signal() }
    guard done.wait(timeout: .now() + 5) == .success else { fail("Stop timed out") }
}

func expect(_ expected: [String], _ scenario: String) {
    guard calls == expected else { fail("\(scenario): expected \(expected); got \(calls)") }
    print("PASS: \(scenario): \(calls.joined(separator: ", "))")
    calls.removeAll()
}

let tunnel = provider()
stopResults = [-1, -1, 0, 0, 0]
start(tunnel, expecting: 8)
stop(tunnel)
expect(["create 41", "stop 41"], "initial stop fails")

start(tunnel, expecting: 10)
stop(tunnel) // Drain the lifecycle queue and verify an idle stop preserves the retry.
expect(["stop 41"], "repeated failure blocks Core creation")

start(tunnel, expecting: 8)
stop(tunnel)
expect(["stop 41", "create 42", "stop 42"], "successful retry unlocks startup")

start(tunnel, expecting: 8)
stop(tunnel)
expect(["create 43", "stop 43"], "later startup has no stale handle")

missingSettings = true
stopResults = [-1, 0, 0]
let failedStartup = provider()
start(failedStartup, expecting: 3)
stop(failedStartup)
expect(["create 44", "stop 44"], "startup abort retains failed stop")

missingSettings = false
start(failedStartup, expecting: 8)
stop(failedStartup)
expect(["stop 44", "create 45", "stop 45"], "startup abort is retried by handle")
guard stopResults.isEmpty else { fail("Unused stop results") }

final class FixtureStore: AckStore {
    private let lock = NSLock()
    var ticket: UUID? = UUID(uuidString: fixtureProfile)
    var enrolled = false
    var failAfterEnrollment = false
    var current: StopAck?
    var reject = false
    var confirmationFailures = 0
    var onWrite: ((StopAck.State) -> Void)?
    var writes: [StopAck.State] = []
    func replace(_ expected: StopAck?, with next: StopAck?) throws {
        lock.lock()
        defer { lock.unlock() }
        guard !reject, current == expected, enrolled == (expected != nil) else { throw AckError.conflict }
        if expected == nil {
            guard let next, ticket == next.profile_id else { throw AckError.conflict }
            ticket = nil
        }
        enrolled = true
        if failAfterEnrollment { throw AckError.unavailable }
        if next?.state == .confirmed, confirmationFailures > 0 {
            confirmationFailures -= 1
            throw AckError.unavailable
        }
        current = next
        if let next { writes.append(next.state); onWrite?(next.state) }
    }
}

let fixtureProfile = "DEADBEEF-0000-4000-8000-000000000001"
let initial: [String: NSObject] = ["stop_initial": NSNumber(value: true)]
func predecessor(_ record: StopAck) -> [String: NSObject] {
    ["stop_predecessor": try! JSONEncoder().encode(record) as NSData]
}
func blocked(_ session: StopSession, _ options: [String: NSObject]?) {
    do {
        _ = try session.create(profile: fixtureProfile, options: options) { fail("Unexpected Core creation") }
        fail("Unexpected admission")
    } catch {}
}

let store = FixtureStore()
let owner = StopSession(store: store, now: { 0 })
blocked(owner, nil)
store.reject = true
blocked(owner, initial)
store.reject = false
var handle = try owner.create(profile: fixtureProfile, options: initial) { 71 }
let active = store.current!
let restarted = StopSession(store: store, now: { 0 })
blocked(restarted, initial)
blocked(restarted, predecessor(active))
var wrong: UInt64 = 72
owner.retry(active, handle: &handle)
owner.stop(&wrong)
restarted.retry(active, handle: &handle)
expect([], "lost owner and wrong handle cannot stop A")
stopResults = [-1, 0]
owner.stop(&handle)
owner.stop(&handle)
let confirmed = store.current!
precondition(confirmed.state == .confirmed && handle == 0)
precondition(store.writes == [.active, .stopping, .confirmed])
expect(["stop 71", "stop 71"], "one timeout followed by success and duplicate stop")
for field in 0...2 {
    let stale = StopAck(profile_id: field == 0 ? UUID() : confirmed.profile_id,
                        attempt_id: field == 1 ? UUID() : confirmed.attempt_id,
                        instance_id: field == 2 ? UUID() : confirmed.instance_id, state: .confirmed)
    blocked(restarted, predecessor(stale))
}
handle = try restarted.create(profile: fixtureProfile, options: predecessor(confirmed)) { 73 }
precondition(store.current!.attempt_id != active.attempt_id && store.current!.instance_id != active.instance_id)
blocked(owner, predecessor(confirmed))
stopResults = [-1, -1, 0]
restarted.stop(&handle)
precondition(store.current?.reason == "timeout" && handle == 73)
blocked(owner, predecessor(confirmed))
restarted.retry(confirmed, handle: &handle)
precondition(handle == 73)
restarted.retry(store.current!, handle: &handle)
precondition(handle == 0 && store.current?.state == .confirmed)
expect(["stop 73", "stop 73", "stop 73"], "two timeouts block start until explicit owner retry")

for code: Int32 in [-2, -3] {
    let db = FixtureStore()
    let session = StopSession(store: db)
    var h = try session.create(profile: fixtureProfile, options: initial) { 74 }
    stopResults = [code]
    session.stop(&h)
    precondition(h == 74 && db.current?.state == .failed)
    precondition(db.current?.reason == (code == -2 ? "unknown_handle" : "terminal"))
    session.retry(db.current!, handle: &h)
    expect(["stop 74"], "unknown and terminal failures do not retry automatically")
}

for replaceRecord in [false, true] {
    let db = FixtureStore()
    let session = StopSession(store: db)
    var h = try session.create(profile: fixtureProfile, options: initial) { 75 }
    db.confirmationFailures = 2
    stopResults = [0]
    session.stop(&h)
    let stopping = db.current!
    precondition(h == 0 && stopping.state == .stopping)
    if replaceRecord { db.current = active }
    session.retry(stopping, handle: &h)
    precondition(replaceRecord ? db.current == active : db.current?.state == .confirmed)
    expect(["stop 75"], "retry only storage and preserve newer owner")
}

for elapsed: UInt64 in [9_999_999_999, 10_000_000_000, 10_000_000_001] {
    let db = FixtureStore()
    let session = StopSession(store: db, now: { elapsed })
    var h = try session.create(profile: fixtureProfile, options: initial) { 76 }
    session.stop(&h, requestedAt: 0)
    precondition(h == 76 && db.current?.state != .confirmed)
    if elapsed >= 10_000_000_000 { precondition(db.writes == [.active]) }
    expect([], "queue delay exhausts cleanup budget")
}

let db = FixtureStore()
let dev = provider()
dev.stopSession = StopSession(store: db)
stopResults = [0]
dev.startTunnel(options: ["profile_data": NSData(), "stop_initial": NSNumber(value: true)]) { error in
    precondition((error as NSError?)?.code == 8)
}
stop(dev)
dev.finishSettings?(nil)
stop(dev)
precondition(db.current?.state == .confirmed)
expect(["create 46", "stop 46"], "manual stop during startup confirms once")

let partial = FixtureStore()
partial.failAfterEnrollment = true
blocked(StopSession(store: partial), initial)
partial.failAfterEnrollment = false
precondition(partial.enrolled && partial.current == nil)
blocked(StopSession(store: partial), initial)
partial.current = confirmed
partial.enrolled = false
blocked(StopSession(store: partial), predecessor(confirmed))
blocked(StopSession(store: partial), initial)
expect([], "partial enrollment and missing witness block startup")

let race = FixtureStore()
let countLock = NSLock()
var creations = 0
DispatchQueue.concurrentPerform(iterations: 16) { _ in
    _ = try? StopSession(store: race).create(profile: fixtureProfile, options: initial) {
        countLock.lock()
        defer { countLock.unlock() }
        creations += 1
        return 81
    }
}
precondition(creations == 1 && race.current?.state == .active)
expect([], "concurrent first starts admit one creator")

let timed = FixtureStore()
var clock: [UInt64] = [0, 1_000_000_000, 8_000_000_000, 9_000_000_000, 9_000_000_000]
let timedOwner = StopSession(store: timed, now: { clock.removeFirst() })
var timedHandle = try timedOwner.create(profile: fixtureProfile, options: initial) { 82 }
budgets = []
stopResults = [-1, 0]
timedOwner.stop(&timedHandle, requestedAt: 0)
precondition(budgets == [4375, 1750])
expect(["stop 82", "stop 82"], "retry consumes only remaining budget after queue and teardown")

let aborted = provider()
let abortStore = FixtureStore()
aborted.stopSession = StopSession(store: abortStore)
missingSettings = true
stopResults = [-1, -1]
aborted.startTunnel(options: ["profile_data": NSData(), "stop_initial": NSNumber(value: true)]) { error in
    precondition((error as NSError?)?.code == 3)
}
stop(aborted)
missingSettings = false
start(aborted, expecting: 10)
stop(aborted)
precondition(abortStore.current?.state == .failed && abortStore.current?.reason == "timeout")
expect(["create 47", "stop 47", "stop 47"], "startup abort blocks new Core and idle stop preserves pending cleanup")

let failedCreate = FixtureStore()
let refused = StopSession(store: failedCreate)
let rejected = try refused.create(profile: fixtureProfile, options: initial) { 0 }
precondition(rejected == 0 && failedCreate.current == nil && failedCreate.enrolled)
blocked(refused, initial)
expect([], "failed creation never manufactures confirmation or repeats enrollment")

let lateDB = FixtureStore()
var lateClock: [UInt64] = [0, 0, 10_000_000_000, 10_000_000_000, 10_000_000_000]
let lateOwner = StopSession(store: lateDB, now: { lateClock.removeFirst() })
var lateHandle = try lateOwner.create(profile: fixtureProfile, options: initial) { 83 }
stopResults = [-1]
lateOwner.stop(&lateHandle, requestedAt: 0)
precondition(lateDB.current?.state == .stopping && lateHandle == 83)
expect(["stop 83"], "no additional wait at the deadline")

let slowDB = FixtureStore()
var tick: UInt64 = 0
let slowOwner = StopSession(store: slowDB, now: { tick })
var slowHandle = try slowOwner.create(profile: fixtureProfile, options: initial) { 84 }
slowDB.onWrite = { if $0 == .stopping { tick = 10_000_000_000 } }
slowOwner.stop(&slowHandle)
precondition(slowDB.writes == [.active, .stopping] && slowHandle == 84)
expect([], "slow stopping write leaves no time for automatic wait")

let finishedDB = FixtureStore()
var ticks: [UInt64] = [0, 0, 10_000_000_000]
let finishedOwner = StopSession(store: finishedDB, now: { ticks.isEmpty ? 11_000_000_000 : ticks.removeFirst() })
var finishedHandle = try finishedOwner.create(profile: fixtureProfile, options: initial) { 85 }
stopResults = [0]
finishedOwner.stop(&finishedHandle, requestedAt: 0)
precondition(finishedHandle == 0 && finishedDB.current?.state == .stopping)
finishedOwner.retry(finishedDB.current!, handle: &finishedHandle)
precondition(finishedDB.current?.state == .confirmed)
expect(["stop 85"], "expired success retains proof for storage-only recovery")

func cleanup(_ provider: PacketTunnelProvider, _ record: StopAck, accepted: Bool) {
    let request = try! JSONEncoder().encode(["cleanup_only": record])
    let done = DispatchSemaphore(value: 0)
    provider.handleAppMessage(request) { response in
        precondition((response == Data()) == accepted)
        done.signal()
    }
    precondition(done.wait(timeout: .now() + 2) == .success)
}
cleanup(aborted, confirmed, accepted: false)
stopResults = [0]
let pending = abortStore.current!
cleanup(aborted, pending, accepted: true)
cleanup(aborted, pending, accepted: false)
precondition(abortStore.current?.state == .confirmed)
expect(["stop 47"], "owner IPC rejects stale requests and joins only the pending operation")

let noTicket = FixtureStore()
noTicket.ticket = nil
blocked(StopSession(store: noTicket), initial)
noTicket.ticket = UUID()
blocked(StopSession(store: noTicket), initial)
expect([], "initial marker cannot bypass missing or mismatched enrollment ticket")

func checkRoute(_ provider: PacketTunnelProvider, _ request: String, _ expected: String?) {
    var called = false
    provider.handleAppMessage(Data(request.utf8)) { response in
        precondition(response == expected.map { Data($0.utf8) })
        called = true
    }
    precondition(called)
}
let snapshotRequest = #"{"version":1,"command":"snapshot"}"#
let connected = provider()
let connectedDB = FixtureStore()
connected.stopSession = StopSession(store: connectedDB)
connectedFixture = true
stopResults = [0]
let connectedDone = DispatchSemaphore(value: 0)
let retryRouteDone = DispatchSemaphore(value: 0)
let unsupportedRetry = Data(#"{"version":1,"error":"unsupported"}"#.utf8)
let queuedRetryDone = DispatchSemaphore(value: 0)
connected.startTunnel(options: ["profile_data": NSData(), "stop_initial": NSNumber(value: true)]) { error in
    precondition(error == nil)
    var retryRequest: Data!
    func readSnapshot(_ request: String) {
        connected.handleAppMessage(Data(request.utf8)) { response in
            let envelope = try! JSONSerialization.jsonObject(with: response!) as! [String: Any]
            let result = envelope["result"] as! [String: Any]
            #if BIMERON_DEV_APPEX
            precondition(result["retry_now"] as? Bool == true)
            #else
            precondition(result["retry_now"] as? Bool == false)
            #endif
            let snapshot = result["snapshot"] as! [String: Any]
            let status = snapshot["status"] as! [String: Any]
            retryRequest = try! JSONSerialization.data(withJSONObject: [
                "version": 1, "command": "retry_now",
                "instance": result["instance"]!, "session": result["session"]!,
                "attempt": result["attempt"]!, "next_attempt_at": status["NextAttemptAt"]!
            ])
        }
        precondition(retryRequest != nil)
    }
    readSnapshot(snapshotRequest)
    readSnapshot(#"{"version":1,"command":"snapshot","Command":"retry_now"}"#)
    connected.handleAppMessage(Data(#"{"version":1,"command":"start","command":"snapshot"}"#.utf8)) { response in
        if let response {
            let envelope = try! JSONSerialization.jsonObject(with: response) as! [String: Any]
            let result = envelope["result"] as! [String: Any]
            precondition(result["instance"] as? String == retryInstance)
        }
    }
    #if !BIMERON_DEV_APPEX
    connected.handleAppMessage(Data(#"{"version":1,"command":"snapshot","command":"retry_now"}"#.utf8)) { response in
        precondition(response != nil)
    }
    #endif
    precondition(retryCalls == 0)
    checkRoute(connected, "status", #"{"status":{"State":"connected"}}"#)
    checkRoute(connected, "events", #"[{"Code":"fixture"}]"#)
    for command in ["start", "https", "dns_series", "cancel", "result"] {
        checkRoute(connected, "{\"version\":1,\"command\":\"\(command)\"}", nil)
    }
    checkRoute(connected, #"{"version":1,"command":"snapshot","cleanup_only":{}}"#, nil)
    checkRoute(connected, snapshotRequest + String(repeating: " ", count: 4096), nil)
    for _ in 0..<2 {
        connected.handleAppMessage(retryRequest) { response in
            #if BIMERON_DEV_APPEX
            precondition(response == Data(#"{"version":1,"result":{"accepted":true}}"#.utf8))
            #else
            precondition(response == unsupportedRetry)
            #endif
            retryRouteDone.signal()
        }
    }
    connected.stopTunnel(with: .userInitiated) { connectedDone.signal() }
    connected.handleAppMessage(retryRequest) { response in
        precondition(response == unsupportedRetry)
        queuedRetryDone.signal()
    }
}
precondition(connected.settingsReady.wait(timeout: .now() + 2) == .success)
connected.finishSettings?(nil)
precondition(connectedDone.wait(timeout: .now() + 2) == .success)
for _ in 0..<2 {
    precondition(retryRouteDone.wait(timeout: .now() + 2) == .success)
}
precondition(queuedRetryDone.wait(timeout: .now() + 2) == .success)
#if BIMERON_DEV_APPEX
precondition(retryCalls == 2)
#else
precondition(retryCalls == 0)
#endif
connected.finishSettings?(nil)
stop(connected)
let stoppedRetryDone = DispatchSemaphore(value: 0)
connected.handleAppMessage(Data(#"{"version":1,"command":"retry_now"}"#.utf8)) { response in
    precondition(response == unsupportedRetry)
    stoppedRetryDone.signal()
}
precondition(stoppedRetryDone.wait(timeout: .now() + 2) == .success)
checkRoute(connected, snapshotRequest, nil)
precondition(connectedDB.current?.state == .confirmed)
expect(["create 48", "start 48", "stop 48"], "stop at connected callback and late settings cannot restart Core")

let queued = provider()
let queuedDB = FixtureStore()
var expiredQueue = true
queued.stopSession = StopSession(store: queuedDB, now: {
    DispatchTime.now().uptimeNanoseconds + (expiredQueue ? 11_000_000_000 : 0)
})
queued.startTunnel(options: ["profile_data": NSData(), "stop_initial": NSNumber(value: true)]) { error in
    precondition((error as NSError?)?.code == 8)
}
precondition(queued.settingsReady.wait(timeout: .now() + 2) == .success)
let queuedRecord = queuedDB.current!
expiredQueue = false
cleanup(queued, queuedRecord, accepted: false)
expiredQueue = true
stop(queued)
precondition(queuedDB.writes == [.active])
cleanup(queued, queuedRecord, accepted: false)
expect(["create 49"], "live session and expired recovery reject cleanup IPC")

expiredQueue = false
let entered = DispatchSemaphore(value: 0)
let resume = DispatchSemaphore(value: 0)
let completed = DispatchSemaphore(value: 0)
queuedDB.onWrite = { state in
    if state == .stopping {
        entered.signal()
        precondition(resume.wait(timeout: .now() + 3) == .success)
    }
}
stopResults = [0]
queued.handleAppMessage(try JSONEncoder().encode(["cleanup_only": queuedRecord])) { data in
    precondition(data == Data())
    completed.signal()
}
precondition(entered.wait(timeout: .now() + 2) == .success)
cleanup(queued, queuedRecord, accepted: false)
resume.signal()
precondition(completed.wait(timeout: .now() + 2) == .success)
precondition(queuedDB.current?.state == .confirmed)
expect(["stop 49"], "expired queued stop recovers once despite concurrent cleanup IPC")

let slowConfirmDB = FixtureStore()
var confirmClock: UInt64 = 0
let slowConfirm = StopSession(store: slowConfirmDB, now: { confirmClock })
var confirmHandle = try slowConfirm.create(profile: fixtureProfile, options: initial) { 90 }
confirmClock = 10_000_000_000
precondition(!slowConfirm.stop(&confirmHandle, requestedAt: 0))
slowConfirmDB.onWrite = { if $0 == .confirmed { confirmClock += 10_000_000_000 } }
stopResults = [0]
precondition(!slowConfirm.retry(slowConfirmDB.current!, handle: &confirmHandle))
precondition(confirmHandle == 0 && slowConfirmDB.current?.state == .confirmed)
expect(["stop 90"], "late confirmation keeps durable proof but rejects expired recovery")

let slowCheckDB = FixtureStore()
var checkClock: UInt64 = 10_000_000_000
let slowCheck = StopSession(store: slowCheckDB, now: { checkClock })
var checkHandle = try slowCheck.create(profile: fixtureProfile, options: initial) { 91 }
precondition(!slowCheck.stop(&checkHandle, requestedAt: 0))
let checkRecord = slowCheckDB.current!
slowCheckDB.onWrite = { _ in checkClock += 10_000_000_000 }
precondition(!slowCheck.retry(checkRecord, handle: &checkHandle))
precondition(checkHandle == 91 && slowCheckDB.current == checkRecord)
precondition(slowCheckDB.writes == [.active, .active])
expect([], "expiry during initial store comparison skips teardown and status writes")
slowCheckDB.onWrite = nil
stopResults = [0]
precondition(slowCheck.retry(checkRecord, handle: &checkHandle))
precondition(checkHandle == 0 && slowCheckDB.current?.state == .confirmed)
expect(["stop 91"], "fresh request recovers the handle after comparison expiry")
func checkGeoDataStartup() throws {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: root) }
    let snapshot = try GeoDataSnapshot(version: UUID().uuidString, geoIP: Data([1]), geoSite: Data([3]))
    let pin = try snapshot.validate(Data([1]))
    let options: [String: NSObject] = [
        "profile_data": Data([1]) as NSData, "stop_initial": NSNumber(value: true),
        "geodata_descriptor": try JSONEncoder().encode(pin) as NSData
    ]
    let db = FixtureStore()
    let tunnel = provider()
    tunnel.stopSession = StopSession(store: db)
    tunnel.loadGeoData = GeoDataCache(root: root).resolve
    func blockedStart(_ options: [String: NSObject]) {
        let done = DispatchSemaphore(value: 0)
        tunnel.startTunnel(options: options) { error in
            precondition((error as NSError?)?.code == 11)
            done.signal()
        }
        precondition(done.wait(timeout: .now() + 2) == .success)
        precondition(db.ticket != nil && db.writes.isEmpty && created.isEmpty && calls.isEmpty)
    }
    blockedStart(options)
    let ip = root.appendingPathComponent(pin.geoIPHash).appendingPathComponent("geoip.dat")
    let site = root.appendingPathComponent(pin.geoSiteHash).appendingPathComponent("geosite.dat")
    for url in [ip, site] {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
    }
    try Data([1]).write(to: ip)
    blockedStart(options)
    try Data([2]).write(to: site)
    blockedStart(options)
    try Data([3]).write(to: site)
    blockedStart(options.merging(["geodata_descriptor": NSData()]) { _, new in new })
    expect([], "GeoData failures preserve the enrollment ticket")

    let rejected = provider()
    let rejectedDB = FixtureStore()
    rejected.stopSession = StopSession(store: rejectedDB)
    rejected.loadGeoData = GeoDataCache(root: root).resolve
    creationFails = true
    let rejectedDone = DispatchSemaphore(value: 0)
    rejected.startTunnel(options: options) { error in
        precondition((error as NSError?)?.code == 2)
        rejectedDone.signal()
    }
    precondition(rejectedDone.wait(timeout: .now() + 2) == .success)
    creationFails = false
    precondition(rejectedDB.ticket == nil && rejectedDB.current == nil && rejectedDB.writes == [.active])
    precondition(CoreBridge.creations.last == [Data([1]), Data([1]), Data([3])])
    expect([], "failed pinned Core creation rolls back ownership without reissuing enrollment")

    stopResults = [0]
    let done = DispatchSemaphore(value: 0)
    tunnel.startTunnel(options: options) { error in
        precondition(error == nil)
        tunnel.stopTunnel(with: .userInitiated) { done.signal() }
    }
    precondition(tunnel.settingsReady.wait(timeout: .now() + 2) == .success)
    tunnel.finishSettings?(nil)
    precondition(done.wait(timeout: .now() + 2) == .success)
    precondition(db.current?.state == .confirmed && created == [1, 3])
    expect(["start 42", "stop 42"], "validated GeoData handle follows the owner stop protocol")
}
try checkGeoDataStartup()

func checkFailedProviderStatus(_ status: String, handle: UInt64, expectedCode: String?) {
    let tunnel = provider()
    let db = FixtureStore()
    tunnel.stopSession = StopSession(store: db)
    failedStatusFixture = status
    stopResults = [0]
    let done = DispatchSemaphore(value: 0)
    tunnel.startTunnel(options: ["profile_data": NSData(), "stop_initial": NSNumber(value: true)]) { failure in
        let error = failure as NSError?
        precondition(error?.domain == "Bimeron" && error?.code == 6)
        var expectedInfo = [NSLocalizedDescriptionKey: "Core tunnel startup failed"]
        if let expectedCode { expectedInfo["BimeronCoreErrorCode"] = expectedCode }
        precondition(error?.userInfo as? [String: String] == expectedInfo)
        done.signal()
    }
    precondition(tunnel.settingsReady.wait(timeout: .now() + 2) == .success)
    tunnel.finishSettings?(nil)
    precondition(done.wait(timeout: .now() + 2) == .success)
    failedStatusFixture = nil
    precondition(db.current?.state == .confirmed)
    expect(["create \(handle)", "start \(handle)", "stop \(handle)"], "failed status preserves only an approved startup error code")
}

checkFailedProviderStatus(
    #"{"status":{"State":"failed","LastError":"ssconf_redirect_consent_required","LastErrorPermanent":true,"ErrorStage":"untrusted_fixture_text"}}"#,
    handle: 50, expectedCode: "ssconf_redirect_consent_required")
checkFailedProviderStatus(
    #"{"status":{"State":"failed","LastError":"untrusted_fixture_text","LastErrorPermanent":true}}"#,
    handle: 51, expectedCode: nil)
checkFailedProviderStatus(
    #"{"status":{"State":"failed","LastError":"ssconf_redirect_consent_required"}}"#,
    handle: 52, expectedCode: nil)
