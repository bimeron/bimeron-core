import Foundation
import CoreBridge
import NetworkExtension

enum ProfileStore {
    static func read(_ id: String) throws -> Data { fatalError("Expected fixture profile") }
}

func startProvider(owner: Data? = nil) -> PacketTunnelProvider {
    let provider = PacketTunnelProvider()
    let config = NETunnelProviderProtocol()
    config.providerConfiguration = ["profile_id": "fixture"]
    provider.protocolConfiguration = config
    let done = DispatchSemaphore(value: 0)
    var options: [String: NSObject] = ["profile_data": NSData()]
    if let owner { options["diagnostics_owner"] = owner as NSData }
    provider.startTunnel(options: options) { error in
        precondition(error == nil)
        done.signal()
    }
    precondition(provider.settingsReady.wait(timeout: .now() + 2) == .success)
    provider.finishSettings?(nil)
    precondition(done.wait(timeout: .now() + 2) == .success)
    return provider
}

let exportRoot = ProcessInfo.processInfo.environment["BIMERON_C05_DIAGNOSTICS_EXPORT_DIR"].map {
    URL(fileURLWithPath: $0, isDirectory: true)
}
if let exportRoot {
    try FileManager.default.createDirectory(at: exportRoot, withIntermediateDirectories: true)
}

func send(_ provider: PacketTunnelProvider, _ command: String, _ fields: [String: Any] = [:],
          capture: String? = nil) -> [String: Any]? {
    var request = fields
    request["version"] = 1
    request["command"] = command
    let done = DispatchSemaphore(value: 0)
    var envelope: [String: Any]?
    let body = try! JSONSerialization.data(withJSONObject: request)
    var reply: Data?
    provider.handleAppMessage(body) { data in
        reply = data
        if let data {
            envelope = try! JSONSerialization.jsonObject(with: data) as? [String: Any]
        }
        done.signal()
    }
    precondition(done.wait(timeout: .now() + 2) == .success)
    if let envelope { precondition(envelope["version"] as? Int == 1) }
    if let exportRoot, let capture {
        try! body.write(to: exportRoot.appendingPathComponent(capture + ".request.json"), options: .atomic)
        try! reply!.write(to: exportRoot.appendingPathComponent(capture + ".json"), options: .atomic)
    }
    return envelope
}

func result(_ envelope: [String: Any]?) -> [String: Any] {
    envelope?["result"] as! [String: Any]
}

func stop(_ provider: PacketTunnelProvider) {
    let done = DispatchSemaphore(value: 0)
    provider.stopTunnel(with: .userInitiated) { done.signal() }
    precondition(done.wait(timeout: .now() + 2) == .success)
}

connectedFixture = true
let first = startProvider()
let snapshot = result(send(first, "snapshot", capture: "snapshot-idle"))
let stats = snapshot["snapshot"] as! [String: Any]
let status = stats["status"] as! [String: Any]
let session = status["Session"] as! [String: Any]
precondition(status["State"] as? String == "connected" && status["Attempt"] as? Int == snapshot["attempt"] as? Int)
precondition(session["id"] as? String == snapshot["session"] as? String && session["active"] as? Bool == true)
precondition(session["mode"] as? String == "vpn")
var scope = snapshot.filter { ["instance", "session", "attempt"].contains($0.key) }
scope["mode"] = "offline"
let started = result(send(first, "start", scope, capture: "start"))
let jobID = started["job_id"] as! String
precondition(result(send(first, "start", scope))["job_id"] as? String == jobID)
scope.removeValue(forKey: "mode")
scope["job_id"] = jobID
precondition(result(send(first, "snapshot", capture: "snapshot-job"))["job_id"] as? String == jobID)
let deadline = Date().addingTimeInterval(2)
while result(send(first, "result", scope))["completed"] as? Int != 2 {
    precondition(Date() < deadline)
    Thread.sleep(forTimeInterval: 0.01)
}
let running = result(send(first, "result", scope, capture: "result"))
precondition(running["phase"] as? String == "running" && running["completed"] as? Int == 2)
let partial = result(send(first, "cancel", scope, capture: "cancel"))
precondition(partial["phase"] as? String == "cancelled")
precondition(partial["completed"] as? Int == 2 && partial["dns"] as? String == "nodata")
precondition(partial["icmp"] as? String == "unavailable" && partial["icmp_ms"] == nil && partial["https"] == nil)
precondition(result(send(first, "result", scope, capture: "result-cancelled"))["phase"] as? String == "cancelled")
stop(first)
precondition(send(first, "result", scope)?["error"] as? String == "unsupported")

let second = startProvider()
let next = result(send(second, "snapshot"))
precondition(next["instance"] as? String != snapshot["instance"] as? String)
precondition(send(second, "result", scope)?["error"] as? String == "stale_binding")
var nextScope = next.filter { ["instance", "session", "attempt"].contains($0.key) }
nextScope["mode"] = "offline"
nextScope["job_id"] = result(send(second, "start", nextScope))["job_id"] as! String
stop(second)
precondition(send(second, "result", nextScope)?["error"] as? String == "unsupported")
print("PASS: serialized diagnostic job, duplicate start, partial cancellation, Stop and stale instance")

let owner = Data(repeating: 42, count: 32)
let owned = startProvider(owner: owner)
let publicSnapshot = result(send(owned, "snapshot"))
precondition(publicSnapshot["local_diagnostics"] == nil && publicSnapshot["icmp_available"] == nil)
let publicScope = publicSnapshot.filter { ["instance", "session", "attempt"].contains($0.key) }
precondition(send(owned, "ping", publicScope)?["error"] as? String == "unauthorized")
let ownerFields = ["diagnostics_owner": owner.base64EncodedString()]
let boundSnapshot = result(send(owned, "snapshot", ownerFields))
precondition(boundSnapshot["local_diagnostics"] as? Bool == true && boundSnapshot["icmp_available"] == nil)
var pingScope = publicScope
pingScope["diagnostics_owner"] = owner.base64EncodedString()
precondition(send(owned, "ping", pingScope)?["error"] as? String == "unsupported")
let evidence = boundSnapshot["provider_network_evidence"] as! [String: Any]
precondition(evidence["dns_servers"] as? [String] == ["198.18.0.2"])
precondition(evidence["dns_protection"] as? String == "unknown" &&
             evidence["traffic_protection"] as? String == "unknown")
precondition(publicSnapshot["provider_network_evidence"] == nil)
var ownedScope = boundSnapshot.filter { ["instance", "session", "attempt"].contains($0.key) }
ownedScope["mode"] = "local"
precondition(send(owned, "start", ownedScope)?["error"] as? String == "unauthorized")
ownedScope["diagnostics_owner"] = owner.base64EncodedString()
let localStart = result(send(owned, "start", ownedScope))
ownedScope.removeValue(forKey: "mode")
ownedScope["job_id"] = localStart["job_id"] as! String
var wrongOwner = ownedScope
wrongOwner["diagnostics_owner"] = Data(repeating: 43, count: 32).base64EncodedString()
precondition(send(owned, "cancel", wrongOwner)?["error"] as? String == "unauthorized")
precondition(send(owned, "result", wrongOwner)?["error"] as? String == "unauthorized")
precondition(result(send(owned, "snapshot", wrongOwner))["job_id"] == nil)
let localDeadline = Date().addingTimeInterval(2)
while true {
    let outcome = result(send(owned, "result", ownedScope))
    if outcome["phase"] as? String == "complete" {
        precondition(outcome["local"] as? String == "connected" && outcome["completed"] as? Int == 1)
        precondition(outcome["https"] == nil && outcome["dns"] == nil && outcome["icmp"] == nil)
        break
    }
    precondition(Date() < localDeadline)
    Thread.sleep(forTimeInterval: 0.01)
}
stop(owned)
precondition(send(owned, "result", ownedScope)?["error"] as? String == "unsupported")
print("PASS: verified startup owner, passive job, wrong-owner rejection and revocation on Stop")
