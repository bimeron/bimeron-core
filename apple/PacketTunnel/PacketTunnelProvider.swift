import Foundation
import Network
import NetworkExtension
import CoreBridge

final class PacketTunnelProvider: NEPacketTunnelProvider {
    var loadGeoData: (GeoDataDescriptor) throws -> GeoDataSnapshot = GeoDataCache.load
    private let lifecycle = DispatchQueue(label: "Bimeron.lifecycle")
    private let output = DispatchQueue(label: "Bimeron.packet-output")
    private let lock = NSLock()
    private var handle: UInt64 = 0
    #if BIMERON_LOCAL_DIAGNOSTICS
    private var networkEvidence = ProviderNetworkEvidence.snapshot(appliedSettings: nil)
    #endif
    #if BIMERON_VERIFIED_PROMPTS
    private var promptChannel: PromptChannel?
    private var promptHandleBeforeStart: UInt64 = 0
    private var promptBindingDeadline: DispatchTime?
    #if BIMERON_PROMPT_FIXTURE
    var promptBindingWindow: DispatchTimeInterval = .seconds(30)
    #else
    private let promptBindingWindow: DispatchTimeInterval = .seconds(30)
    #endif

    private func expirePromptBinding() {
        if let deadline = promptBindingDeadline, DispatchTime.now() >= deadline {
            revokePromptChannel()
        }
    }

    private func beginPromptBinding(_ handle: UInt64) {
        promptHandleBeforeStart = handle
        let deadline = DispatchTime.now() + promptBindingWindow
        promptBindingDeadline = deadline
        lifecycle.asyncAfter(deadline: deadline) { [weak self] in
            guard let self, self.promptHandleBeforeStart == handle else { return }
            self.expirePromptBinding()
        }
    }

    // Only an authenticated ingress with proven pre-connect delivery may
    // invoke these entry points. The NE app-message callback cannot do so.
    func bindVerifiedPromptOwner(_ owner: UInt64, scope: Data, handle: UInt64,
                                 completion: @escaping (Bool) -> Void) {
        lifecycle.async {
            self.expirePromptBinding()
            guard handle != 0, self.promptHandleBeforeStart == handle,
                  self.current() == handle, self.promptChannel == nil else {
                completion(false)
                return
            }
            self.promptChannel = PromptChannel(handle: handle, verifiedOwner: owner, scope: scope)
            completion(self.promptChannel != nil)
        }
    }

    func revokeVerifiedPromptOwner(_ owner: UInt64, handle: UInt64) {
        lifecycle.async {
            guard handle != 0, self.current() == handle, self.promptChannel?.belongs(to: owner) == true else { return }
            self.revokePromptChannel()
        }
    }

    private func revokePromptChannel() {
        promptHandleBeforeStart = 0
        promptBindingDeadline = nil
        promptChannel?.revoke()
        promptChannel = nil
    }

    func handleVerifiedPromptMessage(_ message: Data, owner: UInt64, handle: UInt64, completion: @escaping (Data?) -> Void) {
        lifecycle.async {
            self.expirePromptBinding()
            guard handle != 0, self.current() == handle else {
                completion(Data("false".utf8))
                return
            }
            completion(self.promptChannel?.route(message, currentHandle: handle, verifiedOwner: owner)
                       ?? Data("false".utf8))
        }
    }
    #endif
    #if BIMERON_LOCAL_PROMPT_TRANSPORT && os(macOS)
    private func attachPromptTransport(_ options: [String: NSObject]?, profile: String, handle: UInt64) throws {
        guard let value = options?["prompt_enrollment"] else { return }
        guard stopSession != nil, let data = value as? Data, data.count <= 1024,
              let fields = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              fields["Session"] as? String == profile else { throw failure(12) }
        let status = data.withUnsafeBytes {
            RLAttachPromptTransport(handle, UnsafeMutableRawPointer(mutating: $0.baseAddress), Int32($0.count))
        }
        guard status == 0 else { throw failure(12) }
    }
    #endif
    private var pendingStopHandle: UInt64 = 0
    #if BIMERON_DEV_APPEX
    var stopSession: StopSession? = StopSession(store: KeychainAckStore())
    #else
    var stopSession: StopSession?
    #endif
    private let cleanupRequest = DispatchSemaphore(value: 1)
    private var timer: DispatchSourceTimer?
    private var monitor: NWPathMonitor?
    private var pendingStart: ((Error?) -> Void)?
    private func finishStart(_ error: Error?) {
        #if BIMERON_LOCAL_PROMPT_TRANSPORT && os(macOS)
        RLDetachPromptTransport(current())
        #endif
        #if BIMERON_VERIFIED_PROMPTS
        revokePromptChannel()
        #endif
        let callback = pendingStart
        pendingStart = nil
        callback?(error)
    }
    private func current() -> UInt64 { lock.lock(); defer { lock.unlock() }; return handle }
    private func setHandle(_ value: UInt64) {
        lock.lock()
        defer { lock.unlock() }
        handle = value
        #if BIMERON_LOCAL_DIAGNOSTICS
        networkEvidence = .snapshot(appliedSettings: nil)
        #endif
    }
    private func failure(_ code: Int) -> NSError { NSError(domain: "Bimeron", code: code, userInfo: [NSLocalizedDescriptionKey: "Core tunnel startup failed"] ) }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        lifecycle.async {
            guard self.current() == 0 else { completionHandler(self.failure(1)); return }
            if self.pendingStopHandle != 0 {
                guard self.stopSession == nil else { completionHandler(self.failure(10)); return }
                guard RLStop(self.pendingStopHandle) == 0 else {
                    completionHandler(NSError(domain: "Bimeron", code: 10, userInfo: [
                        NSLocalizedDescriptionKey: "Previous Core tunnel could not be stopped"
                    ]))
                    return
                }
                self.pendingStopHandle = 0
            }
            self.pendingStart = completionHandler
            do {
                guard self.current() == 0,
                    let config = self.protocolConfiguration as? NETunnelProviderProtocol,
                    let id = config.providerConfiguration?["profile_id"] as? String else { throw self.failure(1) }
                let profile: Data
                if let provided = options?["profile_data"] as? NSData { profile = provided as Data }
                else if Bundle.main.object(forInfoDictionaryKey: "RLExtensionKind") as? String == "system-extension" { throw self.failure(9) }
                else { profile = try ProfileStore.read(id) }
                let create: () -> UInt64
                do {
                    let pin = try GeoDataDescriptor.decode(options?["geodata_descriptor"])
                    let group = options?[GeoDataCache.groupKey]
                    if pin == nil, group != nil { throw GeoDataSnapshot.Failure.invalidDescriptor }
                    create = try GeoDataSnapshot.prepare(profile: profile, expected: pin) { descriptor in
                        let configured = Bundle.main.object(forInfoDictionaryKey: GeoDataCache.groupKey)
                        if let shared = try GeoDataCache.shared(configured: configured, requested: group) {
                            return try shared.resolve(descriptor)
                        }
                        return try self.loadGeoData(descriptor)
                    }
                } catch {
                    throw NSError(domain: "Bimeron", code: 11, userInfo: [
                        NSLocalizedDescriptionKey: "The selected GeoData pair is unavailable or invalid."
                    ])
                }
                let h = try self.stopSession?.create(profile: id, options: options, make: create) ?? create()
                guard h != 0 else { throw self.failure(2) }
                self.setHandle(h)
                #if BIMERON_LOCAL_PROMPT_TRANSPORT && os(macOS)
                try self.attachPromptTransport(options, profile: id, handle: h)
                #endif
                #if BIMERON_VERIFIED_PROMPTS
                self.beginPromptBinding(h)
                #endif
                #if BIMERON_LOCAL_DIAGNOSTICS
                // The startup owner is installed once, independently of app messages.
                #if BIMERON_DIAGNOSTIC_FIXTURE
                let ownsStartup = true
                #else
                let ownsStartup = self.stopSession != nil
                #endif
                if ownsStartup, let owner = options?["diagnostics_owner"] as? Data, owner.count == 32 {
                    _ = owner.withUnsafeBytes {
                        RLSetDiagnosticsOwner(h, UnsafeMutableRawPointer(mutating: $0.baseAddress), Int32($0.count))
                    }
                }
                #endif
                guard let pointer = RLSettings(h) else { throw self.failure(3) }
                let data = Data(String(cString: pointer).utf8); RLFree(pointer)
                guard let details = try JSONSerialization.jsonObject(with: data) as? [String: Any], let mtu = details["mtu"] as? Int else { throw self.failure(4) }
                let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "198.18.0.2")
                let ipv4 = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.0"])
                ipv4.includedRoutes = [NEIPv4Route.default()]; settings.ipv4Settings = ipv4
                let ipv6 = NEIPv6Settings(addresses: ["fdfe:524c::1"], networkPrefixLengths: [128])
                ipv6.includedRoutes = [NEIPv6Route.default()]; settings.ipv6Settings = ipv6
                let dns = NEDNSSettings(servers: ["198.18.0.2"])
                dns.matchDomains = [""]; dns.matchDomainsNoSearch = true; settings.dnsSettings = dns
                settings.mtu = NSNumber(value: mtu)
                self.setTunnelNetworkSettings(settings) { error in
                    self.lifecycle.async {
                        guard self.current() == h else { return }
                        if let error = error { self.abort(h); self.finishStart(error); return }
                        #if BIMERON_LOCAL_DIAGNOSTICS
                        self.lock.lock()
                        self.networkEvidence = .snapshot(appliedSettings: settings)
                        self.lock.unlock()
                        #endif
                        #if BIMERON_VERIFIED_PROMPTS
                        self.expirePromptBinding()
                        self.promptHandleBeforeStart = 0
                        self.promptBindingDeadline = nil
                        #endif
                        guard RLStart(h) == 0 else { self.abort(h); self.finishStart(self.failure(5)); return }
                        self.waitForCore(h)
                    }
                }
            } catch { self.abort(self.current()); self.finishStart(error) }
        }
    }
    private func abort(_ h: UInt64, requestedAt: UInt64 = DispatchTime.now().uptimeNanoseconds) {
        #if BIMERON_VERIFIED_PROMPTS
        revokePromptChannel()
        #endif
        #if BIMERON_LOCAL_PROMPT_TRANSPORT && os(macOS)
        RLDetachPromptTransport(h)
        #endif
        setHandle(0)
        timer?.cancel()
        timer = nil
        guard h != 0 else { return }
        if let stopSession {
            pendingStopHandle = h
            stopSession.stop(&pendingStopHandle, requestedAt: requestedAt)
        } else if RLStop(h) != 0 { pendingStopHandle = h }
    }
    private func waitForCore(_ h: UInt64) {
        let deadline = DispatchTime.now() + .seconds(90)
        let t = DispatchSource.makeTimerSource(queue: lifecycle); timer = t
        t.schedule(deadline: .now(), repeating: .milliseconds(200))
        t.setEventHandler { [weak self] in
            guard let self = self, self.current() == h else { return }
            guard DispatchTime.now() < deadline else {
                self.abort(h)
                self.finishStart(self.failure(6))
                return
            }
            guard let p = RLStatus(h) else { return }
            let data = Data(String(cString: p).utf8); RLFree(p)
            let value = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
            let status = value?["status"] as? [String: Any]
            let state = status?["State"] as? String
            if state == "connected" {
                self.timer?.cancel(); self.timer = nil
                self.readPackets(h); self.output.async { self.writePackets(h) }
                self.watchPath(h); self.finishStart(nil)
            } else if state == "failed" {
                var error = self.failure(6)
                if state == "failed",
                   status?["LastErrorPermanent"] as? Bool == true,
                   status?["LastError"] as? String == "ssconf_redirect_consent_required" {
                    var info = error.userInfo
                    info["BimeronCoreErrorCode"] = "ssconf_redirect_consent_required"
                    error = NSError(domain: error.domain, code: error.code, userInfo: info)
                }
                self.abort(h)
                self.finishStart(error)
            }
        }
        t.resume()
    }
    private func readPackets(_ h: UInt64) {
        guard current() == h else { return }
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self = self, self.current() == h else { return }
            for packet in packets {
                _ = packet.withUnsafeBytes { RLWritePacket(h, UnsafeMutableRawPointer(mutating: $0.baseAddress), Int32($0.count)) }
            }
            self.readPackets(h)
        }
    }
    private func writePackets(_ h: UInt64) {
        var buffer = [UInt8](repeating: 0, count: 65535)
        while current() == h {
            let count = buffer.withUnsafeMutableBytes { RLReadPacket(h, $0.baseAddress, 65535, 100) }
            if count < 0 { return }
            if count == 0 { continue }
            let data = Data(buffer.prefix(Int(count)))
            let family = buffer[0] >> 4 == 6 ? AF_INET6 : AF_INET
            if !packetFlow.writePackets([data], withProtocols: [NSNumber(value: family)]) {
                cancelTunnelWithError(failure(7)); return
            }
        }
    }
    private func watchPath(_ h: UInt64) {
        let m = NWPathMonitor(); monitor = m
        var previous: String?
        m.pathUpdateHandler = { [weak self] path in
            guard self?.current() == h else { return }
            let identity = "\(path.status)-" + path.availableInterfaces.map { $0.name }.sorted().joined(separator: ",")
            if let old = previous, old != identity { RLNetworkChanged(h) }
            previous = identity
        }
        m.start(queue: lifecycle)
    }
    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        let requestedAt = DispatchTime.now().uptimeNanoseconds
        lifecycle.async {
            self.monitor?.cancel()
            self.monitor = nil
            self.abort(self.current(), requestedAt: requestedAt)
            self.finishStart(self.failure(8))
            completionHandler()
        }
    }
    private func routesDiagnostics(_ command: String) -> Bool {
        #if BIMERON_DIAGNOSTIC_FIXTURE || BIMERON_LOCAL_DIAGNOSTICS
        if ["start", "result", "cancel"].contains(command) { return true }
        #endif
        #if BIMERON_LOCAL_DIAGNOSTICS
        if ["ping", "https", "dns_series"].contains(command) { return true }
        #endif
        return command == "snapshot" || command == "retry_now"
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        #if BIMERON_PROMPT_FIXTURE
        if routePromptFixture(current(), messageData, completionHandler) { return }
        #endif
        let pointer: UnsafeMutablePointer<CChar>?
        #if BIMERON_LOCAL_DIAGNOSTICS
        var snapshotHandle: UInt64?
        #endif
        if messageData == Data("status".utf8) { pointer = RLStatus(current()) }
        else if messageData == Data("events".utf8) { pointer = RLEvents(current()) }
        else if messageData.count <= 4096,
                let fields = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any],
                fields["cleanup_only"] == nil, let command = fields["command"] as? String,
                routesDiagnostics(command) {
            // Forward only known keys and the command selected by this router.
            // Core must never decode a second spelling or duplicate command.
            var requestKeys = ["version", "instance", "session", "attempt", "next_attempt_at", "job_id", "mode"]
            #if BIMERON_LOCAL_DIAGNOSTICS
            requestKeys.append("diagnostics_owner")
            #endif
            var forwarded = fields.filter { requestKeys.contains($0.key) }
            #if BIMERON_DEV_APPEX
            forwarded["command"] = command == "snapshot" ? "dev_snapshot" : command
            #else
            if command == "retry_now" {
                completionHandler?(Data(#"{"version":1,"error":"unsupported"}"#.utf8))
                return
            }
            forwarded["command"] = command
            #endif
            guard let request = try? JSONSerialization.data(withJSONObject: forwarded),
                  request.count <= 4096 else {
                completionHandler?(nil)
                return
            }
            if command != "snapshot" {
                let handle = current()
                lifecycle.async {
                    guard handle != 0, handle == self.current() else {
                        completionHandler?(Data(#"{"version":1,"error":"unsupported"}"#.utf8))
                        return
                    }
                    let pointer = request.withUnsafeBytes {
                        RLDiagnostics(handle, UnsafeMutableRawPointer(mutating: $0.baseAddress), Int32($0.count))
                    }
                    guard let pointer else { completionHandler?(nil); return }
                    let data = Data(String(cString: pointer).utf8)
                    RLFree(pointer)
                    completionHandler?(data)
                }
                return
            }
            let handle = current()
            guard handle != 0 else { completionHandler?(nil); return }
            #if BIMERON_LOCAL_DIAGNOSTICS
            snapshotHandle = handle
            #endif
            pointer = request.withUnsafeBytes {
                RLDiagnostics(handle, UnsafeMutableRawPointer(mutating: $0.baseAddress), Int32($0.count))
            }
            guard handle == current() else {
                if let pointer { RLFree(pointer) }
                completionHandler?(nil)
                return
            }
        }
        else {
            let requestedAt = DispatchTime.now().uptimeNanoseconds
            guard let session = stopSession, messageData.count <= 1024,
                  let fields = try? JSONDecoder().decode([String: StopAck].self, from: messageData),
                  fields.count == 1, let expected = fields["cleanup_only"],
                  cleanupRequest.wait(timeout: .now()) == .success else {
                completionHandler?(nil)
                return
            }
            lifecycle.async {
                defer { self.cleanupRequest.signal() }
                guard self.current() == 0,
                      session.retry(expected, handle: &self.pendingStopHandle, requestedAt: requestedAt) else {
                    completionHandler?(nil)
                    return
                }
                completionHandler?(Data())
            }
            return
        }
        guard let p = pointer else { completionHandler?(nil); return }
        let data = Data(String(cString: p).utf8)
        RLFree(p)
        #if BIMERON_LOCAL_DIAGNOSTICS
        // Only an owner-authorized snapshot can contain applied settings.
        if var envelope = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           var result = envelope["result"] as? [String: Any], result["local_diagnostics"] as? Bool == true {
            lock.lock()
            let evidence = snapshotHandle == handle ? networkEvidence : nil
            lock.unlock()
            guard let evidence else { completionHandler?(nil); return }
            if let encoded = try? JSONEncoder().encode(evidence),
               let value = try? JSONSerialization.jsonObject(with: encoded) {
                result["provider_network_evidence"] = value
                envelope["result"] = result
                completionHandler?(try? JSONSerialization.data(withJSONObject: envelope))
                return
            }
        }
        #endif
        completionHandler?(data)
    }
}
