import CoreBridge
import Foundation
import NetworkExtension

enum ProfileStore {
    static func read(_ id: String) throws -> Data { fatalError("Expected fixture profile") }
}

let scope = ["Instance": "fixture", "Session": "one",
             "Attempt": "00000000-0000-0000-0000-000000000001"]
let scopeData = try JSONSerialization.data(withJSONObject: scope)

func send(_ provider: PacketTunnelProvider, _ command: String, _ body: Data) -> Data? {
    var request = Data(("fixture_prompt_" + command + "\n").utf8)
    request.append(body)
    let done = DispatchSemaphore(value: 0)
    var result: Data?
    provider.handleAppMessage(request) { result = $0; done.signal() }
    precondition(done.wait(timeout: .now() + 2) == .success)
    return result
}

func text(_ data: Data?) -> String? {
    data.flatMap { String(data: $0, encoding: .utf8) }
}

for (kind, action) in [("ssh", "reply"), ("ssconf", "reply"), ("ssconf", "decline"), ("ssh", "cancel")] {
    let provider = PacketTunnelProvider()
    let config = NETunnelProviderProtocol()
    config.providerConfiguration = ["profile_id": "fixture"]
    provider.protocolConfiguration = config
    let startup = DispatchSemaphore(value: 0)
    provider.startTunnel(options: ["profile_data": NSData()]) { error in
        precondition(error != nil)
        startup.signal()
    }
    precondition(provider.settingsReady.wait(timeout: .now() + 2) == .success)
    // Keep settings completion gated so the provider cannot reach connected.
    precondition(text(send(provider, kind, scopeData)) == "true")
    var pending: [String: Any]?
    let deadline = Date().addingTimeInterval(2)
    while pending == nil && Date() < deadline {
        if let data = send(provider, "pending", scopeData), text(data) != "null" {
            pending = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        }
        if pending == nil { Thread.sleep(forTimeInterval: 0.001) }
    }
    guard let pending, let id = pending["ID"] as? String else { fatalError("Missing pending request") }
    precondition(startup.wait(timeout: .now()) == .timedOut)
    precondition(pending["Attempt"] as? String == scope["Attempt"])
    precondition((pending["RemainingMS"] as? Int ?? 0) > 0)

    var wrong = scope
    wrong["Attempt"] = "stale"
    let wrongData = try JSONSerialization.data(withJSONObject: wrong)
    precondition(text(send(provider, "pending", wrongData)) == "false")
    precondition(text(send(provider, "cancel", wrongData)) == "false")

    var reply: [String: Any] = scope
    reply["ID"] = id
    if kind == "ssh" {
        precondition(pending["SSH"] != nil && pending["Redirect"] == nil)
        reply["Answers"] = [String](repeating: String(repeating: "A", count: 1000), count: 3) + [""]
        let overhead = try JSONSerialization.data(withJSONObject: reply).count
        let prefix = [String](repeating: String(repeating: "A", count: 1000), count: 3)
        reply["Answers"] = prefix + [String(repeating: "A", count: 4097 - overhead)]
        let oversized = try JSONSerialization.data(withJSONObject: reply)
        precondition(oversized.count == 4097 && text(send(provider, "reply", oversized)) == "false")
        reply["Answers"] = prefix + [String(repeating: "A", count: 4096 - overhead)]
    } else {
        precondition(pending["SSH"] == nil)
        let origins = pending["Redirect"] as? [String: String]
        precondition(origins == ["From": "https://a.example.invalid", "To": "https://b.example.invalid"])
        if action == "decline" { reply["Decline"] = true }
        else { reply["Approve"] = origins }
    }
    let body = try JSONSerialization.data(withJSONObject: reply)
    if kind == "ssh" { precondition(body.count == 4096) }
    if action == "cancel" {
        precondition(text(send(provider, "cancel", scopeData)) == "true")
        precondition(text(send(provider, "reply", body)) == "false")
    } else {
        precondition(text(send(provider, "reply", body)) == "true")
        precondition(text(send(provider, "reply", body)) == "false")
    }
    precondition(text(send(provider, "pending", scopeData)) == (action == "cancel" ? "false" : "null"))
    let stopped = DispatchSemaphore(value: 0)
    provider.stopTunnel(with: .userInitiated) { stopped.signal() }
    precondition(stopped.wait(timeout: .now() + 2) == .success)
    precondition(startup.wait(timeout: .now() + 2) == .success)
    precondition(text(send(provider, "pending", scopeData)) == "false")
}

func completes(_ start: (@escaping (Bool) -> Void) -> Void) -> Bool {
    let done = DispatchSemaphore(value: 0)
    var result = false
    start { result = $0; done.signal() }
    precondition(done.wait(timeout: .now() + 2) == .success)
    return result
}

func verified(_ provider: PacketTunnelProvider, owner: UInt64, handle: UInt64, command: String = "pending",
              body: Data = scopeData) -> String? {
    var frame = Data(("prompt_" + command + "\n").utf8)
    frame.append(body)
    let done = DispatchSemaphore(value: 0)
    var result: Data?
    provider.handleVerifiedPromptMessage(frame, owner: owner, handle: handle) { result = $0; done.signal() }
    precondition(done.wait(timeout: .now() + 2) == .success)
    return text(result)
}

for ending in ["peerLoss", "connected", "stop", "failure", "expiry", "frame", "ssconf"] {
    connectedFixture = true
    let provider = PacketTunnelProvider()
    if ending == "expiry" { provider.promptBindingWindow = .milliseconds(500) }
    let config = NETunnelProviderProtocol()
    config.providerConfiguration = ["profile_id": "fixture"]
    provider.protocolConfiguration = config
    let startup = DispatchSemaphore(value: 0)
    provider.startTunnel(options: ["profile_data": NSData()]) { error in
        precondition((error == nil) == (["connected", "expiry"].contains(ending)))
        startup.signal()
    }
    precondition(provider.settingsReady.wait(timeout: .now() + 2) == .success)
    guard let handleText = text(send(provider, "handle", Data())),
          let handle = UInt64(handleText), handle != 0 else { fatalError("Missing fixture handle") }
    func bind(_ owner: UInt64, _ target: UInt64) -> Bool {
        completes { provider.bindVerifiedPromptOwner(owner, scope: scopeData, handle: target, completion: $0) }
    }
    precondition(!bind(0, handle) && !bind(1, handle + 1))
    precondition(bind(1, handle) && !bind(2, handle))
    precondition(verified(provider, owner: 2, handle: handle) == "false")
    precondition(verified(provider, owner: 1, handle: handle + 1) == "false")
    provider.revokeVerifiedPromptOwner(2, handle: handle)
    provider.revokeVerifiedPromptOwner(1, handle: handle + 1)
    precondition(verified(provider, owner: 1, handle: handle) == "null")
    precondition(text(send(provider, ending == "ssconf" ? "seed_ssconf" : "seed_ssh", scopeData)) == "true")
    var pending: [String: Any]?
    let wait = DispatchTime.now() + .seconds(2)
    while pending == nil && DispatchTime.now() < wait {
        if let result = verified(provider, owner: 1, handle: handle) {
            pending = try JSONSerialization.jsonObject(with: Data(result.utf8), options: .fragmentsAllowed) as? [String: Any]
        }
        if pending == nil { Thread.sleep(forTimeInterval: 0.001) }
    }
    guard let id = pending?["ID"] as? String else { fatalError("Missing verified pending request") }
    var reply: [String: Any] = scope
    reply["ID"] = id
    if ending == "ssconf" {
        let origins = pending?["Redirect"] as? [String: String]
        precondition(origins == ["From": "https://a.example.invalid", "To": "https://b.example.invalid"])
        precondition(pending?["SSH"] == nil)
        reply["Approve"] = ["From": "https://a.example.invalid", "To": "https://wrong.example.invalid"]
        let wrongHop = try JSONSerialization.data(withJSONObject: reply)
        precondition(verified(provider, owner: 1, handle: handle, command: "reply", body: wrongHop) == "false")
        reply["Approve"] = origins
    }
    let prefix = [String](repeating: String(repeating: "A", count: 1000), count: 3)
    if ending != "ssconf" {
        reply["Answers"] = prefix + [""]
        let overhead = try JSONSerialization.data(withJSONObject: reply).count + "prompt_reply\n".utf8.count
        reply["Answers"] = prefix + [String(repeating: "A", count: 4097 - overhead)]
        let oversized = try JSONSerialization.data(withJSONObject: reply)
        precondition(oversized.count + "prompt_reply\n".utf8.count == 4097)
        precondition(verified(provider, owner: 1, handle: handle, command: "reply", body: oversized) == "false")
        reply["Answers"] = prefix + [String(repeating: "A", count: 4096 - overhead)]
    }
    let response = try JSONSerialization.data(withJSONObject: reply)
    if ending != "ssconf" { precondition(response.count + "prompt_reply\n".utf8.count == 4096) }

    if ending == "peerLoss" {
        provider.revokeVerifiedPromptOwner(1, handle: handle)
        precondition(verified(provider, owner: 1, handle: handle) == "false")
        precondition(!bind(1, handle))
        precondition(text(send(provider, "pending", scopeData)) == "false")
        precondition(verified(provider, owner: 1, handle: handle, command: "reply", body: response) == "false")
    } else if ending == "failure" {
        provider.finishSettings?(NSError(domain: "Fixture", code: 1))
        precondition(startup.wait(timeout: .now() + 2) == .success)
    } else if ending == "expiry" {
        let deadline = DispatchTime.now() + .seconds(2)
        while verified(provider, owner: 1, handle: handle) != "false" && DispatchTime.now() < deadline {
            Thread.sleep(forTimeInterval: 0.001)
        }
        precondition(verified(provider, owner: 1, handle: handle) == "false")
        precondition(verified(provider, owner: 1, handle: handle, command: "reply", body: response) == "false")
        precondition(text(send(provider, "pending", scopeData)) == "false")
        precondition(!bind(1, handle) && startup.wait(timeout: .now()) == .timedOut)
        provider.finishSettings?(nil)
        precondition(startup.wait(timeout: .now() + 2) == .success)
    } else if ending == "frame" || ending == "ssconf" {
        precondition(verified(provider, owner: 1, handle: handle, command: "reply", body: response) == "true")
        precondition(verified(provider, owner: 1, handle: handle, command: "reply", body: response) == "false")
    } else if ending == "connected" {
        provider.finishSettings?(nil)
        precondition(startup.wait(timeout: .now() + 2) == .success)
        precondition(verified(provider, owner: 1, handle: handle) == "false")
        precondition(!bind(1, handle))
    }
    let stopped = DispatchSemaphore(value: 0)
    provider.stopTunnel(with: .userInitiated) { stopped.signal() }
    precondition(stopped.wait(timeout: .now() + 2) == .success)
    if !["connected", "failure", "expiry"].contains(ending) {
        precondition(startup.wait(timeout: .now() + 2) == .success)
    }
    precondition(verified(provider, owner: 1, handle: handle) == "false")
    precondition(!bind(1, handle))
    precondition(verified(provider, owner: 1, handle: handle, command: "reply", body: response) == "false")
}
