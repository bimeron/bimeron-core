import Foundation
import NetworkExtension
import CoreBridge
import SystemExtensions

func fail(_ message: String) -> Never { fputs("error: \(message)\n", stderr); exit(1) }
let args = CommandLine.arguments
guard args.count >= 2 else { fail("version | activate | deactivate | install <conf> | start | stop | status | events | remove") }
let command = args[1]
let bundle = Bundle.main.bundleIdentifier ?? "com.noob-rp.bimeron"
let providerBundle = bundle + ".packet"
if command == "version" {
    if let p = RLVersion() { print(String(cString: p)); RLFree(p) }; exit(0)
}
var activation: SystemActivation?
if command == "activate" || command == "deactivate" {
    guard Bundle.main.object(forInfoDictionaryKey: "RLExtensionKind") as? String == "system-extension" else { fail("activation is only for system-extension builds") }
    let delegate = SystemActivation(); activation = delegate
    let request = command == "activate" ? OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: providerBundle, queue: .main) : OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: providerBundle, queue: .main)
    request.delegate = delegate; OSSystemExtensionManager.shared.submitRequest(request); dispatchMain()
}

func inlineProfile(_ path: String) throws -> Data {
    let url = URL(fileURLWithPath: path)
    let source = try String(contentsOf: url, encoding: .utf8)
    var inKey = false
    let lines = try source.components(separatedBy: .newlines).map { line -> String in
        let text = line.trimmingCharacters(in: .whitespaces)
        if text.hasPrefix("[") { inKey = text == "[AccessKey]" }
        if inKey, let separator = text.firstIndex(of: "="), text[..<separator].trimmingCharacters(in: .whitespaces) == "File" {
            let filename = text[text.index(after: separator)...].trimmingCharacters(in: .whitespaces)
            let keyURL = filename.hasPrefix("/") ? URL(fileURLWithPath: filename) : url.deletingLastPathComponent().appendingPathComponent(filename)
            let key = try String(contentsOf: keyURL, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !key.contains("\n"), !key.contains("\r") else { throw NSError(domain: "Bimeron", code: 1) }
            return "Key = " + key
        }
        return line
    }
    return Data(lines.joined(separator: "\n").utf8)
}

func loadManagers(_ completion: @escaping ([NETunnelProviderManager]) -> Void) {
    NETunnelProviderManager.loadAllFromPreferences { managers, error in
        guard error == nil, let managers = managers else { fail("cannot read VPN preferences; verify signing and provisioning") }
        let matches = managers.filter { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerBundle }
        guard matches.count <= 1 else { fail("multiple Bimeron configurations found") }
        completion(matches)
    }
}

func activeProfile(_ matches: [NETunnelProviderManager]) -> String? {
    guard let manager = matches.first else { return nil }
    guard let id = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["profile_id"] as? String,
          UUID(uuidString: id) != nil else { fail("cannot identify the installed profile. VPN configuration retained") }
    return id
}

let mutating = command == "install" || command == "remove"
if mutating {
    do { _ = try ProfileTransaction.lock(bundle: bundle) }
    catch { fail("cannot lock profile changes (\(error.localizedDescription)). Retry install or remove") }
}
loadManagers { matches in
    let manager = matches.first ?? NETunnelProviderManager()
    if mutating {
        do { try ProfileTransaction.recover(bundle: bundle, active: activeProfile(matches)) }
        catch { fail("cannot finish pending profile cleanup (\(error.localizedDescription)). Retry install or remove") }
    }
    switch command {
    case "install":
        guard args.count == 3, manager.connection.status == .disconnected || manager.connection.status == .invalid else { fail("install requires a profile and disconnected session") }
        do {
            let data = try inlineProfile(args[2])
            let h = data.withUnsafeBytes { RLCreate(UnsafeMutableRawPointer(mutating: $0.baseAddress), Int32($0.count)) }
            guard h != 0 else { fail("invalid profile; VPN mode and KillSwitch=false required") }
            _ = RLStop(h)
            let id = UUID().uuidString
            let transaction = ProfileTransaction(previous: activeProfile(matches), next: id)
            try transaction.begin(bundle: bundle)
            try ProfileStore.write(id, data, operation: transaction.operation)
            let config = NETunnelProviderProtocol()
            config.providerBundleIdentifier = providerBundle; config.serverAddress = "Bimeron"
            config.providerConfiguration = ["profile_id": id]
            manager.protocolConfiguration = config; manager.localizedDescription = "Bimeron Core"; manager.isEnabled = true
            manager.saveToPreferences { saveError in
                loadManagers { saved in
                    let active = activeProfile(saved)
                    do { try ProfileTransaction.recover(bundle: bundle, active: active) }
                    catch {
                        let outcome = active == id ? "new VPN configuration saved" : "new VPN configuration was not installed"
                        fail("\(outcome). Profile cleanup pending (\(error.localizedDescription)). Retry install or remove")
                    }
                    guard saveError == nil, active == id else { fail("cannot save VPN preferences; verify provisioning") }
                    print("Bimeron Core VPN configuration registered"); exit(0)
                }
            }
        } catch { fail("cannot import profile (\(error.localizedDescription)). Retry install or remove") }
    case "start":
        guard !matches.isEmpty else { fail("install a profile first") }
        do {
            guard let session = manager.connection as? NETunnelProviderSession,
                let id = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["profile_id"] as? String else { fail("invalid provider configuration") }
            let data = try ProfileStore.read(id)
            try session.startTunnel(options: ["profile_data": data as NSData])
            print("Start requested"); exit(0)
        } catch { fail("VPN start rejected or Keychain profile unavailable") }
    case "stop": manager.connection.stopVPNTunnel(); print("Stop requested"); exit(0)
    case "status", "events":
        print("System VPN status: \(manager.connection.status.rawValue)")
        if let session = manager.connection as? NETunnelProviderSession, session.status == .connected {
            do { try session.sendProviderMessage(Data(command.utf8)) { data in
                if let data = data, let text = String(data: data, encoding: .utf8) { print(text) }; exit(0)
            }} catch { fail("core status unavailable") }
        } else { exit(0) }
    case "remove":
        guard !matches.isEmpty else { print("Removed"); exit(0) }
        guard manager.connection.status == .disconnected || manager.connection.status == .invalid else { fail("stop VPN before removal") }
        let id = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["profile_id"] as? String
        if let id = id {
            do { try ProfileStore.remove(id) }
            catch { fail("cannot remove Keychain profile (OSStatus \((error as NSError).code)). VPN configuration retained for retry") }
        }
        manager.removeFromPreferences { error in
            if error != nil { fail("cannot remove VPN configuration. Retry remove to finish cleanup") }
            print("Removed"); exit(0)
        }
    default: fail("unknown command")
    }
}
DispatchQueue.main.asyncAfter(deadline: .now() + 15) { fail("system operation timed out") }
dispatchMain()
