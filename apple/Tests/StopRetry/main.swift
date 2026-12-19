import Foundation
import CoreBridge
import NetworkExtension

enum ProfileStore {
    static func read(_ id: String) throws -> Data { fatalError("Expected inline profile") }
}

func provider() -> PacketTunnelProvider {
    let provider = PacketTunnelProvider()
    let config = NETunnelProviderProtocol()
    config.providerConfiguration = ["profile_id": "fixture"]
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
