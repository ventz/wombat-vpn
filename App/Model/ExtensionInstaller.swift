import Foundation
import NetworkExtension
import os
import SystemExtensions
import TunnelCore

/// Activates a bundled packet tunnel system extension. The first activation needs the user's
/// approval in System Settings › General › Login Items & Extensions; later app updates replace
/// the extension without asking again. There are two: WireGuard (always) and OpenConnect
/// (activated once the user has an AnyConnect VPN, so nobody approves an extension they don't use).
@MainActor
class ExtensionInstaller: NSObject, ObservableObject {
    enum State: Equatable {
        case unknown, activating, needsApproval, active, failed(String), requiresApplicationsFolder
    }

    @Published private(set) var state: State = .unknown
    let identifier: String
    /// "WireGuard" or "OpenConnect", for banners.
    let engineName: String
    private let log = Logger(subsystem: AppIdentity.logSubsystem, category: "extension")
    /// The next replacement may go ahead: this extension's tunnels were stopped for it.
    private var replacementPrepared = false
    /// This request was answered `.replace`: if it fails now, the older extension stays installed.
    private var replacing = false
    /// A replacement was canceled on purpose while its tunnels stop; its failure isn't one.
    private var deferringReplacement = false
    /// The canceled request, until its own "canceled" callback arrives: only then is the next
    /// request sent, or a late callback would read as "same build installed" (Fable 2).
    private var deferredRequest: ObjectIdentifier?
    /// One deferral per launch: a "canceled" callback that comes late must not start another
    /// round of stopping VPNs (security-13 L2).
    private var deferredThisLaunch = false
    /// The VPNs `stopTunnelsBeforeReplacing` ended (tunnel ids), handed to `onReplaced` once the
    /// new extension is in place so the app can connect them again (review security-13 H1).
    private var stoppedForReplacement: [UUID] = []
    /// Called after a replacement finished, with the VPNs Wombat ended for it.
    var onReplaced: (([UUID]) -> Void)?

    /// The extension's XPC service (NEMachServiceName), checked after each activation.
    let machService: String
    /// The extension's launchd job has no Mach service (CLAUDE.md pitfall 43): set by
    /// `checkService` after an activation, shown as a banner. Only a restart or a higher build fixes it.
    @Published private(set) var serviceMissing = false
    private var serviceCheck: Task<Void, Never>?
    /// The last failure was the category's refusal of a sound extension: macOS's VPN daemon is
    /// most likely out of file descriptors (2026-12-07). The banner offers the restart command,
    /// and `daemonWatch` retries the activation by itself once the daemon has been restarted.
    @Published private(set) var daemonSuspected = false
    private var daemonWatch: Task<Void, Never>?
    /// Automatic retries made this launch, and when the last one was (`ExtensionService.AutoRetry`).
    private var automaticRetries = 0
    private var lastAutomaticRetry: Date?
    /// Bumped by every activation: a bundle check that finishes after Try Again writes nothing.
    private var attempt = 0
    /// The latest request: a failure of an older one (Try Again during approval) changes nothing
    /// (security-15b N4).
    private var currentRequest: ObjectIdentifier?

    init(identifier: String = AppIdentity.extensionBundleID, engineName: String = "WireGuard",
         machService: String = AppIdentity.extensionMachService) {
        self.identifier = identifier
        self.engineName = engineName
        self.machService = machService
    }

    #if DEBUG
    /// Demo mode (screenshots) only.
    func setDemoState(_ state: State) { self.state = state }
    #endif

    /// Activates once; later calls only retry after a failure.
    func activateIfNeeded() {
        switch state {
        case .unknown, .failed: activate()
        default: return
        }
    }

    func activate() {
        // System extensions only activate from /Applications (unless developer mode is on, which needs SIP off).
        guard Bundle.main.bundlePath.hasPrefix("/Applications/") else {
            state = .requiresApplicationsFolder
            return
        }
        state = .activating
        attempt += 1
        daemonSuspected = false
        stopDaemonWatch()
        let request = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: identifier, queue: .main)
        currentRequest = ObjectIdentifier(request)
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    var needsAttention: Bool {
        switch state {
        case .needsApproval, .failed, .requiresApplicationsFolder: return true
        default: return false
        }
    }
}

extension ExtensionInstaller: OSSystemExtensionRequestDelegate {
    nonisolated func request(_ request: OSSystemExtensionRequest,
                             actionForReplacingExtension existing: OSSystemExtensionProperties,
                             withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        #if DEBUG
        // Local builds keep the same version number, so always install the one just built.
        return .replace
        #else
        // Replace only with a newer build. An older notarized Wombat, launched from anywhere by a
        // same-user process, would otherwise put back its older extension and its fixed bugs
        // (review NEW-10). Release builds always carry a higher build number than the test
        // builds before them (CLAUDE.md, pitfall 11). Rolling back means removing the extension
        // first (System Settings › General › Login Items & Extensions).
        let installed = Int(existing.bundleVersion) ?? 0, offered = Int(ext.bundleVersion) ?? 0
        guard offered > installed else { return .cancel }
        // macOS SIGKILLs the old extension and creates the new launchd job without waiting for the
        // old process to exit. One still busy with a connected VPN takes long enough that the new
        // job is created without its XPC service, which then stays missing until a restart
        // (2026-11-18: 1.4.6 → 1.4.8, the old OpenConnect process died 13 ms after the kill, the
        // job was made at 6 ms). So the first time, cancel, stop this extension's tunnels, wait
        // for them to end, and ask again; the second time, replace. The update would end those
        // tunnels anyway. An IDLE process can be slow too (WireGuard, 1.4.8/54 → 55), so since
        // 1.4.9 every extension does this and is then asked to quit (`quitForReplacement`): with
        // no old process left, there's nothing to race. Not a guarantee (a VPN with the kill
        // switch or on-demand stays up, and an extension older than 1.4.9 doesn't know the
        // request); the app also checks the service afterwards (`checkService`).
        let canceled = ObjectIdentifier(request)
        return MainActor.assumeIsolated { () -> OSSystemExtensionRequest.ReplacementAction in
            if replacementPrepared || deferredThisLaunch {
                replacementPrepared = false
                replacing = true
                return .replace
            }
            deferredThisLaunch = true
            replacementPrepared = true
            deferringReplacement = true
            deferredRequest = canceled
            Task { @MainActor in
                await self.stopTunnelsBeforeReplacing()
                await self.askToQuitBeforeReplacing()
                // Its "canceled" callback first (at most 5 s), then the request that replaces.
                for _ in 0..<50 where self.deferredRequest != nil {
                    try? await Task.sleep(for: .milliseconds(100))
                }
                self.deferredRequest = nil
                self.deferringReplacement = false
                self.activate()
            }
            return .cancel
        }
        #endif
    }

    /// Stops this user's connected or connecting VPNs in this extension and waits (at most 15 s)
    /// until they have ended. Never another account's, and never one with the kill switch or
    /// on-demand on: ending those needs the user's approval (SEC-1), and on-demand would start it
    /// again (review security-11 M1). Those take their chances with the replacement, which the
    /// backup hand-off route covers.
    private func stopTunnelsBeforeReplacing() async {
        let managers = (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? []
        let active = managers.filter {
            guard let proto = $0.protocolConfiguration as? NETunnelProviderProtocol,
                  proto.providerBundleIdentifier == identifier,
                  (proto.providerConfiguration?[ProviderConfigKey.ownerUID] as? NSNumber)?.uint32Value == getuid(),
                  !proto.includeAllNetworks, !$0.isOnDemandEnabled else { return false }
            return [.connected, .connecting, .reasserting].contains($0.connection.status)
        }
        guard !active.isEmpty else { return }
        log.notice("Stopping \(active.count, privacy: .public) VPN(s) before replacing \(self.identifier, privacy: .public)")
        let ids = active.compactMap {
            (($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?[ProviderConfigKey.tunnelID] as? String).flatMap(UUID.init)
        }
        // Added to, not replaced: VPNs a daemon restart ended may already be listed.
        for id in ids where !stoppedForReplacement.contains(id) { stoppedForReplacement.append(id) }
        active.forEach { $0.connection.stopVPNTunnel() }
        for _ in 0..<150 where active.contains(where: { ![.disconnected, .invalid].contains($0.connection.status) }) {
            try? await Task.sleep(for: .milliseconds(100))
        }
        // The extension's own stop work (the gateway's goodbye) ends just after the status does.
        try? await Task.sleep(for: .seconds(1))
    }

    /// Once per replacement, whatever its outcome: the VPNs stopped for it shouldn't stay down.
    private func reportStoppedTunnels() {
        guard !stoppedForReplacement.isEmpty else { return }
        let stopped = stoppedForReplacement
        stoppedForReplacement = []
        onReplaced?(stopped)
    }

    /// Asks the running extension to quit (it does only with no VPN running), then gives the
    /// process a moment to be gone before the replacement is requested again.
    private func askToQuitBeforeReplacing() async {
        guard let engine = ExtensionSecrets.Engine(bundleID: identifier) else { return }
        if await ExtensionSecrets.quitForReplacement(engine) {
            log.notice("\(self.identifier, privacy: .public) quit before its replacement")
            try? await Task.sleep(for: .seconds(1))
        } else {
            log.notice("\(self.identifier, privacy: .public) didn't quit before its replacement (busy, not running, or older)")
        }
    }

    nonisolated func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        MainActor.assumeIsolated {
            log.notice("System extension \(self.identifier, privacy: .public) needs approval")
            state = .needsApproval
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        MainActor.assumeIsolated {
            log.notice("System extension \(self.identifier, privacy: .public) active (result \(result.rawValue, privacy: .public))")
            replacementPrepared = false  // a later update stops the tunnels again (L7)
            replacing = false
            stopDaemonWatch()
            state = .active
            // A replacement that finishes at the next restart leaves today's job alone.
            reportStoppedTunnels()
            if result == .willCompleteAfterReboot { return }
            checkService()
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        let failed = ObjectIdentifier(request)
        MainActor.assumeIsolated {
            let code = (error as NSError).code
            // .requestCanceled after `.cancel` above means the same build is already installed.
            if code == OSSystemExtensionError.requestCanceled.rawValue {
                // Canceled on purpose while the tunnels stop: the next request replaces it.
                if deferringReplacement {
                    if deferredRequest == failed { deferredRequest = nil }
                    return
                }
                guard currentRequest == failed else { return }  // an older request's late answer (security-15c F1)
                replacementPrepared = false
                state = .active
                reportStoppedTunnels()  // e.g. VPNs a daemon restart ended (security-15b N3)
                checkService()
                return
            }
            guard currentRequest == failed else {
                log.notice("Ignoring a failure of an earlier request for \(self.identifier, privacy: .public)")
                return
            }
            replacementPrepared = false
            let wasReplacing = replacing
            replacing = false
            reportStoppedTunnels()  // the old extension still runs them
            let ns = error as NSError
            log.error("System extension \(self.identifier, privacy: .public) failed (\(ns.domain, privacy: .public) \(code, privacy: .public)): \(error.localizedDescription, privacy: .public)")
            guard ExtensionService.isValidationFailure(domain: ns.domain, code: code, description: error.localizedDescription) else {
                state = .failed(ExtensionService.activationFailedMessage(
                    domain: ns.domain, code: code, description: error.localizedDescription, replacing: wasReplacing))
                daemonSuspected = false
                stopDaemonWatch()
                return
            }
            // The category refused: check our own copy first (off the main actor: it hashes the
            // whole extension), then blame either this copy or macOS's VPN daemon.
            let attempt = self.attempt, identifier = self.identifier
            let domain = ns.domain, description = error.localizedDescription
            state = .failed(ExtensionService.activationFailedMessage(
                domain: domain, code: code, description: description, replacing: wasReplacing))
            Task { @MainActor in
                let bundle = await Task.detached { VPNDaemon.checkBundledExtension(identifier: identifier) }.value
                guard attempt == self.attempt, self.currentRequest == failed else { return }  // Try Again meanwhile
                self.state = .failed(ExtensionService.activationFailedMessage(
                    domain: domain, code: code, description: description,
                    replacing: wasReplacing, bundle: bundle))
                self.daemonSuspected = bundle != .unsound
                if self.daemonSuspected { self.afterDaemonRefusal() } else { self.stopDaemonWatch() }
            }
        }
    }
}

// MARK: - macOS's VPN daemon out of file descriptors

extension ExtensionInstaller {
    /// The banner blames the daemon. Retry by itself (`ExtensionService.AutoRetry`): at most
    /// twice per launch, either once the daemon has been restarted (`wombat doctor --fix`, the
    /// manual command, a reboot of the service) or, right after an automatic retry that was
    /// refused again, once more 10 s later (the new daemon was still starting, quality-15 M3).
    /// After that only Try Again. A local process can't fake a restart (`VPNDaemonProcess`).
    fileprivate func afterDaemonRefusal() {
        let since = lastAutomaticRetry.map { Date().timeIntervalSince($0) }
        switch ExtensionService.AutoRetry.afterRefusal(retriesSoFar: automaticRetries, sinceLastRetry: since) {
        case .stop:
            log.notice("Not retrying \(self.identifier, privacy: .public) again by itself; Try Again stays")
            stopDaemonWatch()
        case .retrySoon:
            daemonWatch?.cancel()
            daemonWatch = Task { @MainActor [weak self] in
                try? await Task.sleep(for: .seconds(10))
                guard let self, !Task.isCancelled, self.daemonSuspected else { return }
                // VPNs reconnected on the old extension meanwhile end with the replacement:
                // list them so they come back afterwards (security-15b N2).
                let up = await self.activeTunnelIDs() ?? []
                guard !Task.isCancelled, self.daemonSuspected else { return }
                self.retryAfterDaemonRestart(reconnect: up)
            }
        case .waitForRestart:
            watchDaemon()
        }
    }

    /// Looks at the daemon every 3 s (every 30 s after 20 minutes) for as long as the banner
    /// shows. Every 30 s it also notes this user's VPNs on this extension that are up: killing
    /// the daemon ends them, and they're connected again after the update (`onReplaced` →
    /// `TunnelStore.reconnectAfterUpdate`), so a kill-switch VPN doesn't stay down (reviews 15, M1).
    private func watchDaemon() {
        daemonWatch?.cancel()
        daemonWatch = Task { @MainActor [weak self] in
            var baseline: ExtensionService.DaemonIdentity?
            var up: [UUID] = []
            var lastLook = Date.distantPast
            let start = Date()
            while true {
                guard let self, !Task.isCancelled, self.daemonSuspected else { return }
                // The daemon first: once it has restarted, the VPNs are already down, so the list
                // from before the restart is the one to reconnect (security-15b N1).
                let now = VPNDaemon.identity()
                if baseline == nil {
                    baseline = now  // unreadable at first: start from the first one seen
                } else if ExtensionService.daemonRestarted(since: baseline, now: now) {
                    // Give the new daemon a moment to come up before sysextd asks it to validate.
                    try? await Task.sleep(for: .seconds(3))
                    guard !Task.isCancelled, self.daemonSuspected else { return }
                    self.log.notice("macOS's VPN daemon restarted; retrying \(self.identifier, privacy: .public)")
                    self.retryAfterDaemonRestart(reconnect: up)
                    return
                }
                if Date().timeIntervalSince(lastLook) >= 30 {
                    lastLook = Date()
                    // Kept only if it loaded and the daemon didn't restart while it loaded.
                    if let fresh = await self.activeTunnelIDs(), VPNDaemon.identity() == baseline { up = fresh }
                }
                let wait = ExtensionService.AutoRetry.pollInterval(after: Date().timeIntervalSince(start))
                try? await Task.sleep(for: .seconds(wait))
            }
        }
    }

    private func retryAfterDaemonRestart(reconnect up: [UUID]) {
        daemonWatch = nil
        // The first automatic retry may run the stop-and-quit replacement step again (pitfall 43):
        // the restart ended this extension's VPNs anyway. Never while a deferral is in flight,
        // and only once per launch, so the security-13 L2 bound becomes two rounds, not one per restart.
        if automaticRetries == 0, deferredRequest == nil, !deferringReplacement { deferredThisLaunch = false }
        automaticRetries += 1
        lastAutomaticRetry = Date()
        for id in up where !stoppedForReplacement.contains(id) { stoppedForReplacement.append(id) }
        activate()
    }

    /// This user's connected or connecting VPNs on this extension (any kill switch or on-demand setting).
    private func activeTunnelIDs() async -> [UUID]? {
        guard let managers = try? await NETunnelProviderManager.loadAllFromPreferences() else { return nil }
        return managers.compactMap {
            guard let proto = $0.protocolConfiguration as? NETunnelProviderProtocol,
                  proto.providerBundleIdentifier == identifier,
                  (proto.providerConfiguration?[ProviderConfigKey.ownerUID] as? NSNumber)?.uint32Value == getuid(),
                  [.connected, .connecting, .reasserting].contains($0.connection.status) else { return nil }
            return (proto.providerConfiguration?[ProviderConfigKey.tunnelID] as? String).flatMap(UUID.init)
        }
    }

    fileprivate func stopDaemonWatch() {
        daemonWatch?.cancel()
        daemonWatch = nil
    }
}

// MARK: - A lost XPC service

extension ExtensionInstaller {
    /// After every activation outcome: macOS may have just created this extension's launchd job
    /// without its Mach service (CLAUDE.md pitfall 43; seen 2026-11-18 on an IDLE WireGuard
    /// extension, 1.4.8/54 → 55). Then nothing the app sends reaches the extension until a restart
    /// or the next update. The app can't repair it: re-activating the same build is answered
    /// "already active" without a replacement (device test 2026-11-19), and turning the extension
    /// off and on removes its VPNs. So it only tells the user (`ExtensionService.missingMessage`).
    /// Checked after a moment, so a replaced process has time to exit.
    fileprivate func checkService() {
        guard serviceCheck == nil else { return }
        serviceCheck = Task { @MainActor in
            defer { self.serviceCheck = nil }
            try? await Task.sleep(for: .seconds(3))
            let missing = MachServiceLookup.state(of: self.machService) == .missing
            if missing, !self.serviceMissing {
                self.log.error("XPC service of \(self.identifier, privacy: .public) is missing; restart the Mac or install a newer build")
            }
            self.serviceMissing = missing
        }
    }

    var serviceMissingMessage: String { ExtensionService.missingMessage(engine: engineName) }
}

/// The Tailnet extension's installer, activated only once a tailnet exists.
@MainActor
final class TailnetInstaller: ExtensionInstaller {
    init() { super.init(identifier: AppIdentity.tailnetExtensionBundleID, engineName: "Tailnet", machService: AppIdentity.tailnetMachService) }
}

/// The OpenConnect extension's installer (its own type, so views can observe both).
@MainActor
final class OpenConnectInstaller: ExtensionInstaller {
    init() { super.init(identifier: AppIdentity.openConnectExtensionBundleID, engineName: "OpenConnect",
                   machService: AppIdentity.openConnectMachService) }
}
