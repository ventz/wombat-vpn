import AppKit
import Combine
import Foundation
import NetworkExtension
import os
import TunnelCore

/// One tunnel as the UI sees it: the NE manager plus the parsed (non-secret) view of its config.
@MainActor
final class Tunnel: ObservableObject, Identifiable {
    /// Replaced on every reload: NE hands out fresh manager objects, and saving through a stale
    /// one fails with "configuration is stale".
    private(set) var manager: NETunnelProviderManager
    let id: UUID
    @Published private(set) var status: NEVPNStatus
    /// WireGuard (or AmneziaWG) tunnel, or a Cisco AnyConnect VPN. Fixed per tunnel: it decides
    /// which system extension runs it.
    let kind: Kind
    /// WireGuard only.
    @Published private(set) var configuration: TunnelConfiguration?
    /// AnyConnect only.
    @Published private(set) var profile: OpenConnectProfile?
    /// The profile's client certificate, as named in the keychain; looked up when the profile
    /// loads, never in a view body (Q5-M7). nil: none chosen; "" : missing from the keychain.
    @Published private(set) var clientCertificateName: String?
    /// Computed once per configuration change, never in a view body (a hostile config can make
    /// the review expensive).
    @Published private(set) var findings: [Finding] = []
    @Published var stats: RuntimeStats?
    @Published var lastError: String?
    /// The error says the network extension is off: the UI offers to open its settings. Derived
    /// from the message, so a later, unrelated error never shows the button (quality-3). The
    /// OpenConnect approval blocker gets the button too, but stays out of `extensionErrors`
    /// (those are hidden or cleared once the extension answers; the blocker isn't about that).
    var errorNeedsExtension: Bool {
        // By prefix: the app may join its hand-off cause to the text (HandOffReport).
        lastError.map { error in
            Self.extensionErrorPrefixes.contains { error.hasPrefix($0) } || error == ExtensionSecrets.openConnectNeedsApproval
        } == true
    }
    private static let extensionErrorPrefixes = Array(extensionErrors) + HandOffReport.adviceTexts
    static let extensionErrors: Set<String> = [ExtensionSecrets.notRunning, ExtensionSecrets.openConnectNotRunning, ExtensionSecrets.tailnetNotRunning]
    /// Bumped by every start and every stop the app makes, so a hand-off still waiting for an
    /// earlier start can tell that its result no longer describes the tunnel.
    private(set) var startCount = 0
    /// When this app last started the tunnel: a session that connected before it is an older one.
    private(set) var lastStartAt: Date?
    /// The app stopped it (the user's disconnect, or switching tunnels): the extension's reason
    /// for that stop ("canceled") isn't an error to show.
    private(set) var stoppedByApp = false

    /// What the app's launch hand-off ran into for the current start, if anything: joined with
    /// the extension's "didn't deliver ... in time" so that text doesn't hide the app's cause.
    private(set) var handOffNote: AppHandOffNote?

    /// Lines the app itself added to this start's log (the end reason, hand-off problems): put
    /// back after every copy of the extension's log, which doesn't have them (review S2).
    private(set) var appLogLines: [String] = []

    /// The start (`startCount`) whose sign-in went over by provider message (ProviderHandOff):
    /// the XPC route's "didn't start" verdict doesn't apply to it.
    var backupHandOffStart: Int?

    func markStart() -> (count: Int, at: Date) {
        startCount += 1
        stoppedByApp = false
        handOffNote = nil
        appLogLines = []
        let at = Date()
        lastStartAt = at
        return (startCount, at)
    }

    func markStop() {
        startCount += 1
        stoppedByApp = true
    }

    /// The app's stop has been seen through to .disconnected: a later session that macOS starts
    /// (on-demand, System Settings) and that then drops must still say why (quality-10 M1).
    func clearStopMark() { stoppedByApp = false }

    /// Copies the extension's log every second for a while after a start (TunnelStore.followLog).
    var logFollow: Task<Void, Never>?

    var disconnectRuleStatus: DisconnectReasonRule.Status { Self.ruleStatus(status) }
    static func ruleStatus(_ status: NEVPNStatus) -> DisconnectReasonRule.Status {
        switch status {
        case .disconnected: .disconnected
        case .connecting: .connecting
        case .connected: .connected
        case .reasserting: .reasserting
        case .disconnecting: .disconnecting
        default: .other
        }
    }
    /// The last engine log lines fetched from the extension, kept after the tunnel stops.
    @Published var recentLog: [String] = []

    /// Adds the drop reason to the kept log. The extension writes its own "Tunnel ended" line,
    /// but macOS stops delivering messages once the session is stopping, so the app never gets
    /// that last copy (device test, build 39). Same timestamp format as `RecentLog`.
    func noteEnd(_ reason: String) {
        appendAppLine("\(Self.logTimestamp()) Tunnel ended: \(LogScrubber.scrub(reason))")
    }

    private func appendAppLine(_ line: String) {
        appLogLines.append(line)
        if appLogLines.count > 20 { appLogLines.removeFirst(appLogLines.count - 20) }
        recentLog.append(line)
    }

    /// The launch hand-off failed: kept in the log (Save Diagnostics) and added to the shown
    /// error if the extension's timeout already replaced it.
    func noteHandOff(_ note: AppHandOffNote) {
        handOffNote = note
        appendAppLine("\(Self.logTimestamp()) Hand-off: \(LogScrubber.scrub(note.text))")
        if let shown = lastError, HandOffReport.isHandOffTimeout(shown) {
            lastError = HandOffReport.reason(extensionReason: shown, appNote: note)
        }
    }

    private static func logTimestamp() -> String {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f.string(from: Date())
    }

    enum Kind: String { case wireGuard, openConnect, tailnet }

    init(manager: NETunnelProviderManager, id: UUID) {
        self.manager = manager
        self.id = id
        let bundle = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
        switch ExtensionSecrets.Engine(bundleID: bundle) {
        case .openConnect: kind = .openConnect
        case .tailnet: kind = .tailnet
        case .wireGuard, nil: kind = .wireGuard
        }
        status = manager.connection.status
    }

    var engine: ExtensionSecrets.Engine {
        switch kind {
        case .wireGuard: .wireGuard
        case .openConnect: .openConnect
        case .tailnet: .tailnet
        }
    }
    var isOpenConnect: Bool { kind == .openConnect }
    var isTailnet: Bool { kind == .tailnet }
    /// Where the tunnel goes, for lists: the AnyConnect gateway, the tailnet's coordination
    /// server or the first peer's endpoint.
    var serverText: String? {
        switch kind {
        case .openConnect: profile?.displayServer
        case .tailnet: tailnetProfile?.displayServer
        case .wireGuard: configuration?.peers.first?.endpoint?.hostString
        }
    }
    /// A tailnet's profile (no secret), from the app's keychain copy.
    @Published var tailnetProfile: TailnetProfile?
    /// The Tailnet extension's last status for this tunnel (polled while it runs).
    @Published var tailnetStatus: TailnetStatus?
    /// "WireGuard", "AmneziaWG" or "AnyConnect".
    var protocolName: String {
        isTailnet ? "Tailnet" : isOpenConnect ? "AnyConnect" : (configuration?.isAmnezia == true ? "AmneziaWG" : "WireGuard")
    }

    var name: String { manager.localizedDescription ?? "Tunnel" }
    var proto: NETunnelProviderProtocol? { manager.protocolConfiguration as? NETunnelProviderProtocol }
    /// On-demand that macOS is actually running: rules only run for the enabled configuration,
    /// and enabling another VPN (another account's tunnel, another app) disables this one
    /// without telling us (review SEC-7).
    var isOnDemand: Bool { manager.isEnabled && manager.isOnDemandEnabled }
    /// On-demand is switched on, running or paused: what disconnecting or switching clears, so
    /// approval prompts check this, not `isOnDemand` (security-6 L3).
    var hasOnDemandSetting: Bool { manager.isOnDemandEnabled }
    /// On-demand is switched on here, but another VPN configuration took over (SEC-7).
    var isOnDemandPaused: Bool { manager.isOnDemandEnabled && !manager.isEnabled }
    /// Whether "Allow local network" can take effect without the kill switch. macOS honors
    /// `excludeLocalNetworks` only with `includeAllNetworks` or `enforceRoutes`, and
    /// `enforceRoutes` doesn't apply to default routes (Apple, developer forums thread 832079),
    /// so only a WireGuard split tunnel, whose routes the app knows, qualifies. A full tunnel or
    /// a gateway's routes leave local subnets to the routing table's more specific routes.
    var canAllowLANWithoutKillSwitch: Bool { !isOpenConnect && configuration.map { !$0.isFullTunnel } == true }
    /// The kill switch is holding traffic in the tunnel right now.
    var isKillSwitchActive: Bool { isActive && proto?.includeAllNetworks == true }
    var connectedSince: Date? {
        #if DEBUG
        if demoStatus != nil { return status == .connected ? demoSince : nil }
        #endif
        return status == .connected ? manager.connection.connectedDate : nil
    }
    var isActive: Bool { [.connected, .connecting, .reasserting].contains(status) }

    func replaceManager(_ manager: NETunnelProviderManager) {
        self.manager = manager
        refreshStatus()
        objectWillChange.send()
    }

    func refreshStatus() {
        #if DEBUG
        if let demoStatus { status = demoStatus; return }
        #endif
        status = manager.connection.status
        // A tailnet's status describes the running node only; a later connect starts fresh.
        if status != .connected, tailnetStatus != nil { tailnetStatus = nil }
        // Up since the last start means the extension started it from its current copy (it
        // refuses any other): "didn't start" is stale. Also at launch, via reload. A session from
        // before the start (a stop that stalled during a reconnect) doesn't count.
        let up = TunnelErrorRules.isUp(since: lastStartAt, connected: status == .connected, connectedDate: manager.connection.connectedDate)
        let kept = TunnelErrorRules.error(lastError, tunnelIsUp: up, extensionErrors: Self.extensionErrors)
        if kept != lastError { lastError = kept }
    }

    #if DEBUG
    /// Demo mode (screenshots): fixed status, config and counters, no NE configuration.
    var demoStatus: NEVPNStatus?
    var demoSince: Date?
    func setDemo(status: NEVPNStatus, config: TunnelConfiguration, stats: RuntimeStats?, since: Date?) {
        demoStatus = status
        demoSince = since
        self.status = status
        configuration = config
        findings = ConfigReview.review(config)
        self.stats = stats
    }
    func setDemo(status: NEVPNStatus, profile: OpenConnectProfile, stats: RuntimeStats?, since: Date?) {
        demoStatus = status
        demoSince = since
        self.status = status
        self.profile = profile
        self.stats = stats
    }
    #endif

    /// Loads the app's keychain copy for display (public keys, addresses). Keys are rendered
    /// only after authentication.
    func loadConfiguration() {
        guard let reference = proto?.passwordReference else { configuration = nil; profile = nil; findings = []; return }
        let text = try? ConfigKeychain.read(reference)
        if isTailnet {
            tailnetProfile = text.flatMap { TailnetFile.parse($0).profile }
            return
        }
        if isOpenConnect {
            profile = text.flatMap { OpenConnectFile.parse($0).profile }
            clientCertificateName = profile?.clientCertificate.map { ClientIdentities.item(sha256: $0)?.name ?? "" }
            return
        }
        configuration = text.flatMap { WgQuick.parse($0).configuration }
        findings = configuration.map(ConfigReview.review) ?? []
    }

    /// The saved text (wg-quick or the AnyConnect profile), from the keychain.
    var savedText: String? { proto?.passwordReference.flatMap { try? ConfigKeychain.read($0) } }

    var statusText: String {
        switch status {
        case .connected:
            // A tailnet is up before it is signed in: "Connected" alone would hide the one thing
            // the user has to do (accessibility-9 H1).
            if let sub = tailnetSubstate { return "Connected, \(sub)" }
            return "Connected"
        case .connecting: return "Connecting…"
        case .disconnecting: return "Disconnecting…"
        case .reasserting: return "Reconnecting…"
        case .disconnected: return "Disconnected"
        case .invalid: return "Invalid"
        @unknown default: return "Unknown"
        }
    }

    /// What a connected tailnet still waits for, if anything.
    var tailnetSubstate: String? {
        guard isTailnet, status == .connected else { return nil }
        switch tailnetStatus?.state {
        case "NeedsLogin": return "needs sign-in"
        case "NeedsMachineAuth": return "waiting for approval"
        default: return nil
        }
    }

    var cliStatus: String {
        switch status {
        case .connected: return "connected"
        case .connecting: return "connecting"
        case .disconnecting: return "disconnecting"
        case .reasserting: return "reasserting"
        case .disconnected: return "disconnected"
        default: return "invalid"
        }
    }
}

@MainActor
final class TunnelStore: ObservableObject {
    @Published private(set) var tunnels: [Tunnel] = []
    @Published private(set) var loaded = false
    @Published var loadError: String?

    private let log = Logger(subsystem: AppIdentity.logSubsystem, category: "app")
    /// Called when an AnyConnect VPN exists, so the app activates the OpenConnect extension.
    var needsOpenConnect: (() -> Void)?
    /// Activates the Tailnet extension; set by the app model, called once a tailnet exists.
    var needsTailnet: (() -> Void)?
    private var tailnetRequested = false
    /// Why the OpenConnect extension can't run yet (not approved, not in /Applications), or nil.
    /// Asked before a sign-in, so nobody approves a Duo push for a connect that can't start
    /// (quality-6 M3).
    var openConnectBlocker: (() async -> String?)?
    private var openConnectRequested = false
    /// Runs an AnyConnect sign-in with the user (the app's sign-in window).
    var signIn: ((Tunnel, OpenConnectProfile) async throws -> AnyConnectSession)?
    /// Asks whether to pin a certificate macOS doesn't trust (see SignInCoordinator).
    var confirmTrust: ((_ host: String, _ sha256: String, _ reason: String) -> Bool)?
    private var statusObserver: NSObjectProtocol?
    private var configObserver: NSObjectProtocol?
    private var statsTimer: Timer?
    private var statsWatchers = 0
    private var statsInFlight = false

    /// Tunnels whose new or edited configuration the extension hasn't received yet, because it
    /// wasn't running (macOS launches it only to run a tunnel). Ids only, never configs; handed
    /// over at the next connect or whenever the extension is up.
    @Published private(set) var pendingHandOff: Set<UUID> = Set((UserDefaults.standard.stringArray(forKey: "pendingHandOff") ?? []).compactMap(UUID.init(uuidString:))) {
        didSet { UserDefaults.standard.set(pendingHandOff.map(\.uuidString), forKey: "pendingHandOff") }
    }

    /// AnyConnect VPNs whose latest session the app started with a profile that sets Routes or
    /// DNSDomains (issue #5). The extension keeps that profile, on every reconnect too, until the
    /// session ends, even after an edit removes the keys and the reconnect is canceled:
    /// setAllowProfileRoutes() won't turn the switch off while one of them is up. Rewritten at
    /// every start, in the same step (kept while the earlier session is still up; only the app
    /// starts an AnyConnect session: a start without its nonce gets no sign-in), so a mark left
    /// from a session that has ended does no harm: the
    /// check also needs the VPN to be up. Not dropped on a disconnect notice, which can arrive
    /// after the next start. Ids only, kept across app restarts, since a VPN keeps running while
    /// Wombat is closed; pruned with the VPNs that are gone.
    private var profileRoutingSessions: Set<UUID> = Set((UserDefaults.standard.stringArray(forKey: "profileRoutingSessions") ?? []).compactMap(UUID.init(uuidString:))) {
        didSet { UserDefaults.standard.set(profileRoutingSessions.map(\.uuidString), forKey: "profileRoutingSessions") }
    }

    init() {
        // An extension that keeps dropping the connection is queued like one that isn't running,
        // but shown (security-8 L1); an answer later clears it (syncPass).
        ExtensionSecrets.onPersistentInterruption = { [weak self] message in self?.extensionProblem = message }
        statusObserver = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] note in
            MainActor.assumeIsolated {
                guard let self, let session = note.object as? NETunnelProviderSession,
                      let tunnel = self.tunnels.first(where: { $0.manager.connection === session }) else { return }
                let before = tunnel.status
                tunnel.refreshStatus()
                if before != tunnel.status { self.announce(tunnel, from: before) }
                // Kept while a hand-off is pending: the error explains why (S3-M1).
                if tunnel.status == .connected, !self.pendingHandOff.contains(tunnel.id) { tunnel.lastError = nil }
                // The extension runs (or just refused an outdated copy): deliver what waited for it.
                if !self.pendingHandOff.isEmpty { Task { await self.syncToExtension() } }
                if tunnel.status == .disconnected { tunnel.stats = nil }  // no stale counters (Q2-L4)
                // A tunnel that was connected at launch gets the 1.2.0 migration now (quality-6 M1).
                if tunnel.status == .disconnected, !self.neutralizedServers { Task { await self.neutralizeServerAddresses() } }
                // The extension's log lives only as long as its tunnel: copy it every second after
                // a start, whether or not the Log tab is open, and once more while it stops, so the
                // Log tab and Save Diagnostics still have it after a drop (issue #1: the gateway
                // ended the session a second after connecting, and the Log tab said "No log yet").
                // The status can skip .disconnecting (it is read live), so the follow-up copies
                // don't depend on seeing it (quality-10 H2).
                if before != tunnel.status {
                    if [.connecting, .connected, .reasserting].contains(tunnel.status) { self.followLog(tunnel) }
                    if tunnel.status == .disconnecting { Task { await self.keepRecentLog(tunnel, force: true) } }
                }
                // A start that fails ends in .disconnected; the extension's reason (for example
                // the kill-switch DNS message) is only available from the connection. A tunnel
                // can also be ended while up: the gateway ends an AnyConnect session, a tailnet's
                // plan gate or owner check ends it (quality-9 M3), WireGuard's engine fails. Its
                // reason is fetched the same way, for every kind (issue #1).
                let fetchReason = DisconnectReasonRule.shouldFetch(before: Tunnel.ruleStatus(before), now: tunnel.disconnectRuleStatus,
                                                                   stoppedByApp: tunnel.stoppedByApp)
                if tunnel.status == .disconnected, tunnel.stoppedByApp { tunnel.clearStopMark() }
                if fetchReason {
                    let log = self.log
                    let name = tunnel.name  // read on the main actor; the callback isn't
                    tunnel.manager.connection.fetchLastDisconnectError { error in
                        guard let error else { return }
                        // macOS may wrap the provider's error; its own message is the useful one.
                        // macOS's agent error (the extension process went away, e.g. replaced by
                        // an update) becomes plain words; its domain and code go to the log.
                        let ns = error as NSError
                        if let agent = DisconnectReasonRule.agentError(in: ns) {
                            log.error("\(name, privacy: .public) ended: extension process went away (\(agent.domain, privacy: .public) \(agent.code, privacy: .public))")
                        }
                        let text = DisconnectReasonRule.text(for: ns)
                        Task { @MainActor in
                            let shown = HandOffReport.reason(extensionReason: text, appNote: tunnel.handOffNote)
                            tunnel.lastError = shown
                            tunnel.noteEnd(shown)
                        }
                    }
                }
                self.objectWillChange.send()
            }
        }
        configObserver = NotificationCenter.default.addObserver(forName: .NEVPNConfigurationChange, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { _ = Task { await self?.reload() } }
        }
    }

    /// One place announces connection changes, so VoiceOver users hear them whether the window,
    /// the menu bar popover or nothing is open.
    private func announce(_ tunnel: Tunnel, from before: NEVPNStatus) {
        let text: String
        // Routine changes are medium priority (they don't interrupt); failures are high (A-M1).
        var priority = NSAccessibilityPriorityLevel.medium
        switch tunnel.status {
        case .connected: text = "\(tunnel.name) connected"
        case .disconnected where before == .connecting: text = "\(tunnel.name) failed to connect"; priority = .high
        case .disconnected: text = "\(tunnel.name) disconnected"
        case .reasserting: text = "\(tunnel.name) reconnecting"
        default: return
        }
        NSAccessibility.post(element: NSApp as Any, notification: .announcementRequested, userInfo: [
            .announcement: text,
            .priority: priority.rawValue,
        ])
        Preferences.postStatusNotification(text)
    }

    /// A tailnet's sign-in state changes while the tunnel stays connected, so announce() never
    /// sees them (accessibility-9 H1).
    private func announceTailnet(_ tunnel: Tunnel, state: String, from old: String?) {
        let text: String
        var priority = NSAccessibilityPriorityLevel.medium
        switch state {
        case "NeedsLogin": text = "\(tunnel.name): sign-in needed"; priority = .high
        case "NeedsMachineAuth": text = "\(tunnel.name): waiting for an administrator to approve this Mac"
        case "Running" where old == "NeedsLogin" || old == "NeedsMachineAuth": text = "\(tunnel.name): signed in"
        default: return
        }
        NSAccessibility.post(element: NSApp as Any, notification: .announcementRequested, userInfo: [
            .announcement: text,
            .priority: priority.rawValue,
        ])
    }

    /// Failures that happen before the status changes never reach announce(); say them too.
    private func announceFailure(_ tunnel: Tunnel, _ error: Error) {
        NSAccessibility.post(element: NSApp as Any, notification: .announcementRequested, userInfo: [
            .announcement: "\(tunnel.name): \(error.localizedDescription)",
            .priority: NSAccessibilityPriorityLevel.high.rawValue,
        ])
    }

    // MARK: Loading

    private var reloading = false
    private var reloadAgain = false
    private var reloadWaiters: [CheckedContinuation<Void, Never>] = []

    /// Configuration-change notifications arrive in bursts; one reload runs at a time and a
    /// burst collapses into one more pass, so an older result can't overwrite a newer one.
    /// A caller that arrives while a reload runs waits for the pass it asked for: `save()` used to
    /// return here at once, while macOS's change notification (posted before the save returns) had
    /// a reload in flight that started too early to see the new VPN. `save()` then handed back an
    /// unloaded copy, and `wombat import` reported the new VPN as "invalid" (2026-12-08).
    func reload() async {
        #if DEBUG
        if DemoMode.isOn { return }
        #endif
        if reloading {
            reloadAgain = true
            await withCheckedContinuation { reloadWaiters.append($0) }
            return
        }
        reloading = true
        repeat {
            reloadAgain = false
            await reloadOnce()
        } while reloadAgain
        reloading = false
        let waiters = reloadWaiters
        reloadWaiters = []
        for waiter in waiters { waiter.resume() }
    }

    private func reloadOnce() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            // A newer request came in while this list was loading (a save that finished, another
            // change): it may predate that change, so don't publish it; the next pass reads again.
            if reloadAgain { return }
            var next: [Tunnel] = []
            for manager in managers {
                guard let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
                      ExtensionSecrets.Engine(bundleID: proto.providerBundleIdentifier) != nil,
                      let id = (proto.providerConfiguration?[ProviderConfigKey.tunnelID] as? String).flatMap(UUID.init) else { continue }
                // Another account's tunnel (configurations are system-wide): not ours to show,
                // start or change. Tunnels from before the owner was recorded count as ours only
                // if their keychain item is in this user's keychain.
                if let owner = proto.providerConfiguration?[ProviderConfigKey.ownerUID] as? NSNumber {
                    guard owner.uint32Value == getuid() else { continue }
                } else {
                    guard let reference = proto.passwordReference, ConfigKeychain.exists(reference) else { continue }
                }
                // Keep the existing object (views, stats, errors) and swap in the fresh manager.
                if let existing = tunnels.first(where: { $0.id == id }) {
                    existing.replaceManager(manager)
                    existing.loadConfiguration()
                    next.append(existing)
                } else {
                    let tunnel = Tunnel(manager: manager, id: id)
                    tunnel.loadConfiguration()
                    next.append(tunnel)
                }
            }
            tunnels = next.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            // The OpenConnect extension is activated only once there is a VPN that needs it.
            if !openConnectRequested, tunnels.contains(where: \.isOpenConnect) {
                openConnectRequested = true  // once per launch; adding a VPN or connecting asks again (Q5-L12)
                needsOpenConnect?()
            }
            if !tailnetRequested, tunnels.contains(where: \.isTailnet) {
                tailnetRequested = true
                needsTailnet?()
            }
            // Forget queued hand-offs of tunnels that no longer exist (removed elsewhere, or a
            // failed add), so nothing waits for them forever (quality-3).
            let existing = Set(tunnels.map(\.id))
            if !pendingHandOff.isSubset(of: existing) { pendingHandOff.formIntersection(existing) }
            if !profileRoutingSessions.isSubset(of: existing) { profileRoutingSessions.formIntersection(existing) }
            loadError = nil
            // Every configuration with a tunnel id counts as existing, shown or not (another
            // account's, one we skipped): only a tunnel with no configuration at all is offered.
            let configured = Set(managers.compactMap { manager -> UUID? in
                guard let proto = manager.protocolConfiguration as? NETunnelProviderProtocol else { return nil }
                return (proto.providerConfiguration?[ProviderConfigKey.tunnelID] as? String).flatMap(UUID.init)
            })
            let removed = RemovedConfigs.find(ConfigKeychain.list(), existing: configured, now: Date())
                .filter { $0.kind != .tailnet || TailnetPreview.enabled }
            if removed.map(\.id) != removedConfigs.map(\.id) {
                if !removed.isEmpty { log.notice("\(removed.count, privacy: .public) VPN(s) removed outside Wombat still have keychain settings; offering a restore") }
                removedConfigs = removed
            }
            if !neutralizedServers { Task { await neutralizeServerAddresses() } }
        } catch {
            loadError = error.localizedDescription
            log.error("Loading tunnels failed: \(error.localizedDescription, privacy: .public)")
        }
        loaded = true
    }

    private var pendingRetry: Task<Void, Never>?
    /// A failure talking to the extension that isn't about one tunnel (shown as a banner; Q3-L6).
    @Published private(set) var extensionProblem: String?
    private var syncing = false
    private var syncAgain = false

    /// While something waits for the extension, look again every 15 s (a Mach lookup, cheap):
    /// macOS may start it on its own (after an update, or on demand) without any status change
    /// the app would see, and the launch-time sync can run before its service is registered.
    private func retryWhilePending() {
        guard pendingRetry == nil, !pendingHandOff.isEmpty else { return }
        pendingRetry = Task { [weak self] in
            try? await Task.sleep(for: .seconds(15))
            guard let self else { return }
            self.pendingRetry = nil
            await self.syncToExtension()
        }
    }

    /// Hands over configurations the extension doesn't have, or has in an older revision (first
    /// run after an extension reinstall, edits made while it wasn't running).
    func syncToExtension() async {
        // Started from several places (status changes, the retry, a connect): one at a time, and
        // a burst collapses into one more pass, like reload() (Q3-L5).
        if syncing { syncAgain = true; return }
        syncing = true
        defer { syncing = false }
        repeat {
            syncAgain = false
            await syncPass()
        } while syncAgain
    }

    private func syncPass() async {
        let pending = pendingHandOff
        // Each extension on its own: one that isn't running must not hold up the other.
        var skipped = Set<ExtensionSecrets.Engine>()
        for tunnel in tunnels {
            await stampOwner(tunnel)
            guard !skipped.contains(tunnel.engine) else { continue }
            switch await ExtensionSecrets.has(tunnel.engine, id: tunnel.id, revision: Self.revision(tunnel)) {
            case .notRunning:  // normal: it runs only with a tunnel
                retryWhilePending()
                skipped.insert(tunnel.engine)
                continue
            case .failed(let message): extensionProblem = message; skipped.insert(tunnel.engine); continue
            case .yes:  // current already
                extensionProblem = nil
                let kept = TunnelErrorRules.errorAfterExtensionAnswered(tunnel.lastError, extensionErrors: Tunnel.extensionErrors)
                if kept != tunnel.lastError { tunnel.lastError = kept }
                if pending.contains(tunnel.id) { pendingHandOff.remove(tunnel.id) }
                continue
            case .no: break
            }
            do {
                try await handOff(tunnel)
            } catch let failure as ExtensionSecrets.Failure where failure.unreachable {
                skipped.insert(tunnel.engine)
            } catch {
                tunnel.lastError = error.localizedDescription
            }
        }
        // Keys of tunnels deleted while the extension was unreachable, or removed in System
        // Settings, would otherwise stay in its store forever. Only after a clean load: a failed
        // load must not look like "no tunnels".
        if loaded, loadError == nil {
            for engine in ExtensionSecrets.Engine.allCases where !skipped.contains(engine) {
                let removed = await ExtensionSecrets.prune(engine, keeping: tunnels.filter { $0.engine == engine }.map(\.id))
                if removed > 0 { log.notice("The \(engine.name, privacy: .public) dropped \(removed, privacy: .public) orphaned configuration(s)") }
            }
        }
    }

    /// Records the owner on tunnels created before it was stored, so the extension and other
    /// accounts can tell them apart.
    /// Records the owner and a revision on configurations made before those existed.
    private func stampOwner(_ tunnel: Tunnel) async {
        guard let proto = tunnel.proto, proto.providerConfiguration?[ProviderConfigKey.ownerUID] == nil
            || proto.providerConfiguration?[ProviderConfigKey.revision] == nil else { return }
        do {
            try await tunnel.manager.loadFromPreferences()
            guard let fresh = tunnel.proto else { return }
            var config = fresh.providerConfiguration ?? [:]
            if config[ProviderConfigKey.ownerUID] == nil { config[ProviderConfigKey.ownerUID] = NSNumber(value: getuid()) }
            if config[ProviderConfigKey.revision] == nil {
                config[ProviderConfigKey.revision] = UUID().uuidString
                pendingHandOff.insert(tunnel.id)  // the extension's copy needs the new revision
            }
            fresh.providerConfiguration = config
            try await tunnel.manager.saveToPreferences()
        } catch {
            log.error("Could not record the owner of \(tunnel.name, privacy: .public): \(error.localizedDescription, privacy: .public)")
        }
    }

    func tunnel(named name: String) -> Tunnel? {
        tunnels.first { $0.name.caseInsensitiveCompare(name) == .orderedSame }
    }

    // MARK: Adding and editing

    /// Saves a new tunnel: the app's keychain copy, the extension's copy, then the VPN
    /// configuration (macOS asks the user to allow VPN configurations the first time).
    @discardableResult
    func add(name requested: String, text: String) async throws -> Tunnel {
        if OpenConnectFile.looksLikeProfile(text) { return try await addOpenConnect(name: requested, text: text) }
        let parsed = WgQuick.parse(text)
        guard let config = parsed.configuration else {
            throw StoreError.invalid(parsed.errors.map(\.description).joined(separator: "\n"))
        }
        let name = TunnelName.unique(TunnelName.sanitize(requested), existing: tunnels.map(\.name))
        let id = UUID()
        let reference = try ConfigKeychain.store(text, tunnelID: id, name: name)
        let revision = UUID().uuidString
        do {
            try await ExtensionSecrets.store(.wireGuard, id: id, text: text, revision: revision)
        } catch let failure as ExtensionSecrets.Failure where failure.unreachable {
            pendingHandOff.insert(id)  // handed over when the extension next runs
        } catch {
            ConfigKeychain.delete(reference)
            throw error
        }

        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = AppIdentity.extensionBundleID
        proto.passwordReference = reference  // the app's own copy; the extension never reads it
        proto.providerConfiguration = [ProviderConfigKey.formatVersion: 1, ProviderConfigKey.tunnelID: id.uuidString,
                                       ProviderConfigKey.ownerUID: NSNumber(value: getuid()),
                                       ProviderConfigKey.revision: revision,
                                       ProviderConfigKey.onDemand: false]
        proto.serverAddress = Self.serverAddress(config)
        // Tunnels that carry most traffic default to the kill switch with the LAN blocked:
        // TunnelVision (CVE-2024-3661) and TunnelCrack LocalNet (CVE-2023-36672) both abuse
        // routes the local network controls. Users can relax it per tunnel.
        if config.isFullTunnel {
            proto.includeAllNetworks = true
            proto.excludeLocalNetworks = false
        }
        return try await save(proto, name: name, id: id, reference: reference)
    }

    /// Saves a new AnyConnect VPN. Its profile holds no secret; the extension gets a copy so it
    /// knows the gateway and the certificate pin, and a session at each connect.
    @discardableResult
    func addOpenConnect(name requested: String, text: String) async throws -> Tunnel {
        let parsed = OpenConnectFile.parse(text)
        guard let profile = parsed.profile else {
            throw StoreError.invalid(parsed.errors.map(\.description).joined(separator: "\n"))
        }
        // Routes and DNSDomains only with Settings › General's switch on (issue #5). The app's and
        // the CLI's imports, duplicate and restore all come through here.
        if let reason = profile.profileRoutesRefusal(allowed: Preferences.allowProfileRoutes) { throw StoreError.invalid(reason) }
        needsOpenConnect?()
        let name = TunnelName.unique(TunnelName.sanitize(requested), existing: tunnels.map(\.name))
        let id = UUID()
        // Marked in the same step as the check above, before the first await: the switch can't be
        // turned off until this VPN is saved and listed.
        let savesRouting = profile.setsRoutingKeys
        if savesRouting { profileRoutingSaves.append((id: id, name: name)) }
        defer { if savesRouting, let i = profileRoutingSaves.firstIndex(where: { $0.id == id }) { profileRoutingSaves.remove(at: i) } }
        let canonical = OpenConnectFile.serialize(profile)
        let reference = try ConfigKeychain.store(canonical, tunnelID: id, name: name, kind: .openConnect)
        let revision = UUID().uuidString
        do {
            try await ExtensionSecrets.store(.openConnect, id: id, text: canonical, revision: revision)
        } catch let failure as ExtensionSecrets.Failure where failure.unreachable {
            pendingHandOff.insert(id)
        } catch {
            ConfigKeychain.delete(reference)
            throw error
        }
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = AppIdentity.openConnectExtensionBundleID
        proto.passwordReference = reference
        var configuration: [String: Any] = [ProviderConfigKey.formatVersion: 1, ProviderConfigKey.tunnelID: id.uuidString,
                                            ProviderConfigKey.ownerUID: NSNumber(value: getuid()),
                                            ProviderConfigKey.revision: revision,
                                            ProviderConfigKey.onDemand: false]
        // For the extension, which refuses Routes and DNSDomains without it (issue #5).
        if savesRouting { configuration[ProviderConfigKey.profileRoutes] = true }
        proto.providerConfiguration = configuration
        proto.serverAddress = Self.neutralServerAddress  // SEC-9
        // The gateway (or the profile's Routes) decides the routes when it connects, so the kill
        // switch starts off: with a split-tunnel VPN it would send everything to a gateway that
        // drops it. Users turn it on per VPN when the gateway takes all traffic, never with Routes
        // (issue #5). Duplicate and restore come through here too, so they start off as well.
        return try await save(proto, name: name, id: id, reference: reference)
    }

    /// Saves a new tailnet (Tailscale or Headscale). Its profile holds no secret; the node's keys
    /// are made by the Tailnet extension at the first sign-in and never leave it.
    @discardableResult
    func addTailnet(name requested: String, text: String) async throws -> Tunnel {
        let parsed = TailnetFile.parse(text)
        guard let profile = parsed.profile else {
            throw StoreError.invalid(parsed.errors.map(\.description).joined(separator: "\n"))
        }
        needsTailnet?()
        let name = TunnelName.unique(TunnelName.sanitize(requested), existing: tunnels.map(\.name))
        let id = UUID()
        let canonical = TailnetFile.serialize(profile)
        let reference = try ConfigKeychain.store(canonical, tunnelID: id, name: name, kind: .tailnet)
        let revision = UUID().uuidString
        do {
            try await ExtensionSecrets.store(.tailnet, id: id, text: canonical, revision: revision)
        } catch let failure as ExtensionSecrets.Failure where failure.unreachable {
            pendingHandOff.insert(id)
        } catch {
            ConfigKeychain.delete(reference)
            throw error
        }
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = AppIdentity.tailnetExtensionBundleID
        proto.passwordReference = reference
        proto.providerConfiguration = [ProviderConfigKey.formatVersion: 1, ProviderConfigKey.tunnelID: id.uuidString,
                                       ProviderConfigKey.ownerUID: NSNumber(value: getuid()),
                                       ProviderConfigKey.revision: revision,
                                       ProviderConfigKey.onDemand: false]
        proto.serverAddress = Self.neutralServerAddress  // SEC-9
        // An overlay, not a full tunnel: no kill switch (spike design 2.6).
        return try await save(proto, name: name, id: id, reference: reference)
    }

    /// Asks a running tailnet for a sign-in page (its URL then shows in the status).
    /// Returns the sign-in page, already checked against the profile's own server; the URL is
    /// never in the status polls (security-9-fable NV2).
    func tailnetLogin(_ tunnel: Tunnel) async throws -> URL {
        let reply = try await tailnetCommand(.tailnetLogin, tunnel)
        guard let profile = tunnel.tailnetProfile, let text = reply.authURL,
              TailnetControl.isValidLoginURL(text, control: profile.controlURL), let url = URL(string: text) else {
            throw StoreError.invalid("The coordination server's sign-in page isn't on its own address; not opened")
        }
        return url
    }

    /// Signs a running tailnet out: the coordination server expires the node's key.
    func tailnetLogout(_ tunnel: Tunnel) async throws {
        _ = try await tailnetCommand(.tailnetLogout, tunnel)
    }

    private func tailnetCommand(_ message: ProviderMessage, _ tunnel: Tunnel) async throws -> TailnetCommandReply {
        guard tunnel.isTailnet, let session = tunnel.manager.connection as? NETunnelProviderSession else {
            throw StoreError.invalid("The tailnet isn't connected")
        }
        guard let data = await send(message, to: session), let reply = TailnetCommandReply.decode(data) else {
            throw StoreError.invalid("The Tailnet extension didn't answer")
        }
        if let error = reply.error { throw StoreError.invalid(error) }
        return reply
    }

    private func save(_ proto: NETunnelProviderProtocol, name: String, id: UUID, reference: Data) async throws -> Tunnel {
        let manager = NETunnelProviderManager()
        manager.localizedDescription = name
        manager.protocolConfiguration = proto
        // Saved disabled, always: macOS enables one VPN configuration of this kind at a time, so
        // enabling a new one would silently switch off the current one, ours or another app's
        // (with its on-demand rules and kill switch), and another account's first import used
        // to do exactly that (reviews SEC-7, NEW-4). connect() and on-demand enable it when used.
        manager.isEnabled = false
        let engine = ExtensionSecrets.Engine(bundleID: proto.providerBundleIdentifier) ?? .wireGuard
        do {
            try await manager.saveToPreferences()
        } catch {
            ConfigKeychain.delete(reference)
            pendingHandOff.remove(id)
            try? await ExtensionSecrets.remove(engine, id: id)
            throw error
        }
        log.notice("Added tunnel \(name, privacy: .public)")
        await reload()
        return tunnels.first { $0.id == id } ?? Tunnel(manager: manager, id: id)
    }

    /// AnyConnect VPNs that update() is saving with a profile that sets Routes, once per save in
    /// progress: setProtection() won't turn their kill switch on meanwhile (issue #5).
    private var routesSaves: [UUID] = []
    /// AnyConnect VPNs that update() or addOpenConnect() is saving with a profile that sets Routes
    /// or DNSDomains, once per save in progress, by the name the user knows them by:
    /// setAllowProfileRoutes() won't turn the switch for them off meanwhile (issue #5). Each save
    /// marks itself in the same step as it checks the switch, before its first await.
    private var profileRoutingSaves: [(id: UUID, name: String)] = []

    /// Replaces a tunnel's config text (and optionally its name).
    func update(_ tunnel: Tunnel, name: String? = nil, text requested: String) async throws {
        var text = requested
        let server: String
        var becomesFull = false
        var openConnect: OpenConnectProfile?
        if tunnel.isOpenConnect {
            let parsed = OpenConnectFile.parse(text)
            guard let profile = parsed.profile else {
                throw StoreError.invalid(parsed.errors.map(\.description).joined(separator: "\n"))
            }
            text = OpenConnectFile.serialize(profile)
            server = Self.neutralServerAddress
            openConnect = profile
        } else {
            let parsed = WgQuick.parse(text)
            guard let config = parsed.configuration else {
                throw StoreError.invalid(parsed.errors.map(\.description).joined(separator: "\n"))
            }
            server = Self.serverAddress(config)
            // A split tunnel edited into a full one gets the same kill-switch default as a full
            // tunnel imported new (review NEW-10). One that was already full keeps its setting.
            becomesFull = config.isFullTunnel && tunnel.configuration?.isFullTunnel == false
        }
        // Routes and DNSDomains only with Settings › General's switch on (issue #5). Checked and
        // marked in one step, before the first await: the switch can't be turned off until this
        // save is over, and after it setAllowProfileRoutes() finds them in the saved profile.
        if let reason = openConnect?.profileRoutesRefusal(allowed: Preferences.allowProfileRoutes) { throw StoreError.invalid(reason) }
        let savesRouting = openConnect?.setsRoutingKeys == true
        if savesRouting { profileRoutingSaves.append((id: tunnel.id, name: tunnel.name)) }
        defer { if savesRouting, let i = profileRoutingSaves.firstIndex(where: { $0.id == tunnel.id }) { profileRoutingSaves.remove(at: i) } }
        try await tunnel.manager.loadFromPreferences()
        guard let proto = tunnel.proto else { throw StoreError.invalid("Tunnel has no protocol configuration") }
        // Routes can't be saved while the kill switch is on (issue #5), and the kill switch is
        // never turned off here: that needs Touch ID. Before anything is stored, so nothing to undo.
        if let reason = openConnect?.killSwitchRefusal(killSwitch: proto.includeAllNetworks) { throw StoreError.invalid(reason) }
        // Until this save ends, setProtection() won't turn the kill switch on: it reads the saved
        // profile, which still lacks these Routes while the extension's copy is stored.
        let savesRoutes = openConnect?.refusesKillSwitch == true
        if savesRoutes { routesSaves.append(tunnel.id) }
        defer { if savesRoutes, let i = routesSaves.firstIndex(of: tunnel.id) { routesSaves.remove(at: i) } }
        let newName = name.map { TunnelName.unique(TunnelName.sanitize($0), existing: tunnels.filter { $0 !== tunnel }.map(\.name)) } ?? tunnel.name
        let oldReference = proto.passwordReference
        let oldName = tunnel.manager.localizedDescription
        let oldServer = proto.serverAddress
        let oldIncludeAll = proto.includeAllNetworks, oldExcludeLocal = proto.excludeLocalNetworks, oldEnforceRoutes = proto.enforceRoutes
        let oldProviderConfiguration = proto.providerConfiguration
        let oldRevision = oldProviderConfiguration?[ProviderConfigKey.revision] as? String ?? ""
        let revision = UUID().uuidString
        // Without the current text there is nothing to roll the extension back to (F-19).
        guard let oldText = oldReference.flatMap({ try? ConfigKeychain.read($0) }) else {
            throw StoreError.invalid("The keychain item for this tunnel is missing; delete and re-import it")
        }

        let reference = try ConfigKeychain.store(text, tunnelID: tunnel.id, name: newName, kind: tunnel.kind)
        var deferred = false
        do {
            do {
                try await ExtensionSecrets.store(tunnel.engine, id: tunnel.id, text: text, revision: revision)
            } catch let failure as ExtensionSecrets.Failure where failure.unreachable {
                deferred = true  // the extension keeps the old copy until it runs again
            }
            proto.passwordReference = reference
            proto.serverAddress = server
            var providerConfiguration = proto.providerConfiguration ?? [:]
            providerConfiguration[ProviderConfigKey.revision] = revision
            // For the extension, which refuses Routes and DNSDomains without it; gone once the
            // profile has neither (issue #5). The rollback below restores the old value.
            if tunnel.isOpenConnect {
                if savesRouting {
                    providerConfiguration[ProviderConfigKey.profileRoutes] = true
                } else {
                    providerConfiguration.removeValue(forKey: ProviderConfigKey.profileRoutes)
                }
            }
            proto.providerConfiguration = providerConfiguration
            if becomesFull && !proto.includeAllNetworks {
                proto.includeAllNetworks = true
                proto.excludeLocalNetworks = false
                proto.enforceRoutes = false
            }
            tunnel.manager.localizedDescription = newName
            // Checked again against the manager's current setting, in case the kill switch went
            // on during the awaits above; the rollback below undoes the rest (issue #5).
            if let reason = openConnect?.killSwitchRefusal(killSwitch: proto.includeAllNetworks || tunnel.proto?.includeAllNetworks == true) {
                throw StoreError.invalid(reason)
            }
            try await tunnel.manager.saveToPreferences()
        } catch {
            // Roll everything back: in-memory manager, keychain, extension copy.
            proto.passwordReference = oldReference
            proto.serverAddress = oldServer
            proto.includeAllNetworks = oldIncludeAll
            proto.excludeLocalNetworks = oldExcludeLocal
            proto.enforceRoutes = oldEnforceRoutes
            proto.providerConfiguration = oldProviderConfiguration
            tunnel.manager.localizedDescription = oldName
            ConfigKeychain.delete(reference)
            if !deferred {
                // If even the rollback fails, the extension holds the rejected text: re-send the
                // current one at the next chance (the revisions differ, so it won't start; S3-L2).
                do { try await ExtensionSecrets.store(tunnel.engine, id: tunnel.id, text: oldText, revision: oldRevision) } catch { pendingHandOff.insert(tunnel.id) }
            }
            throw error
        }
        if deferred { pendingHandOff.insert(tunnel.id) }
        if let oldReference { ConfigKeychain.delete(oldReference) }
        tunnel.loadConfiguration()
        objectWillChange.send()
    }

    func delete(_ tunnel: Tunnel) async throws {
        // A connected tailnet signs out first, so its node key stops working at the server, not
        // just on this Mac (security-9-astra S9-5, security-7 L3). Best effort: a tailnet that
        // isn't connected can't reach its server, and its keys still go with the extension's copy.
        if tunnel.isTailnet, tunnel.status == .connected, tunnel.tailnetStatus?.state == "Running" {
            do { try await tailnetLogout(tunnel) } catch {
                log.error("Could not sign \(tunnel.name, privacy: .public) out before deleting it: \(error.localizedDescription, privacy: .public)")
            }
        }
        if tunnel.isActive { tunnel.manager.connection.stopVPNTunnel() }
        let reference = tunnel.proto?.passwordReference
        try await tunnel.manager.removeFromPreferences()
        if let reference { ConfigKeychain.delete(reference) }
        pendingHandOff.remove(tunnel.id)
        // Its sign-in cookies. A failure is reported after the rest is cleaned up (review NEW-10).
        let cookiesRemoved = tunnel.isOpenConnect ? await SSODataStore.remove(tunnel.id) : true
        do {
            try await ExtensionSecrets.remove(tunnel.engine, id: tunnel.id)
        } catch {
            // The tunnel is gone either way; syncToExtension prunes the extension's copy the
            // next time the extension is reachable.
            log.error("Extension copy of \(tunnel.name, privacy: .public) not removed yet: \(error.localizedDescription, privacy: .public)")
        }
        await reload()
        if !cookiesRemoved {
            throw StoreError.invalid("“\(tunnel.name)” was deleted, but its single sign-on cookies couldn't be removed. Sign out at your identity provider to end that session.")
        }
    }

    // MARK: VPNs removed outside Wombat

    /// VPNs whose configuration macOS removed (an extension turned off in System Settings, a VPN
    /// deleted there) while Wombat's keychain copy stayed (1.4.6 report, 2026-11-18).
    @Published private(set) var removedConfigs: [RemovedConfigs.Removed<Data>] = []
    /// One restore or forget at a time (a second click would add every VPN twice).
    @Published private(set) var handlingRemoved = false

    /// Adds each one again from its keychain copy, as a new VPN with the defaults of an import
    /// (a full tunnel gets the kill switch again; on-demand stays off), then drops the old
    /// items. Clicked in the app only: the CLI can't trigger it. Returns the ones that failed, with
    /// why.
    func restoreRemoved() async -> [RestoreFailure] {
        guard !handlingRemoved else { return [] }
        handlingRemoved = true
        defer { handlingRemoved = false }
        var failed: [RestoreFailure] = []
        for removed in removedConfigs {
            var gateway: String?
            do {
                let text = try ConfigKeychain.read(removed.newest)
                switch removed.kind {
                case .tailnet: try await addTailnet(name: removed.name, text: text)
                case .openConnect:
                    gateway = OpenConnectFile.parse(text).profile?.displayServer
                    try await addOpenConnect(name: removed.name, text: text)
                case .wireGuard: try await add(name: removed.name, text: text)
                }
                removed.references.forEach(ConfigKeychain.delete)
                log.notice("Restored a VPN removed outside Wombat")
            } catch {
                log.error("Restoring a removed VPN failed: \(error.localizedDescription, privacy: .public)")
                failed.append(RestoreFailure(name: removed.name, reason: error.localizedDescription, gateway: gateway))
            }
        }
        await reload()
        return failed
    }

    /// A VPN restoreRemoved() couldn't add back, the error's text, and an AnyConnect profile's
    /// gateway when it could be read (the banner names it for a profile the switch refused).
    struct RestoreFailure {
        let name: String
        let reason: String
        let gateway: String?
    }

    /// Deletes the keychain copies of the removed VPNs: they won't be offered again.
    func forgetRemoved() async {
        guard !handlingRemoved else { return }
        handlingRemoved = true
        defer { handlingRemoved = false }
        for removed in removedConfigs { removed.references.forEach(ConfigKeychain.delete) }
        removedConfigs = []
        await reload()
    }

    /// A copy under a new name (same keys): handy for variants such as split vs full tunnel.
    @discardableResult
    func duplicate(_ tunnel: Tunnel) async throws -> Tunnel {
        // A copy of a tailnet would be a second node that signs in again: not in the spike.
        guard !tunnel.isTailnet else { throw StoreError.invalid("Tailnets can't be duplicated yet; add another one") }
        guard let reference = tunnel.proto?.passwordReference else { throw StoreError.invalid("The keychain item is missing") }
        return try await add(name: "\(tunnel.name) copy", text: try ConfigKeychain.read(reference))
    }

    func rename(_ tunnel: Tunnel, to requested: String) async throws {
        guard !TunnelName.sanitize(requested).isEmpty else { throw StoreError.invalid("The name can't be empty") }
        let name = TunnelName.unique(TunnelName.sanitize(requested), existing: tunnels.filter { $0 !== tunnel }.map(\.name))
        try await tunnel.manager.loadFromPreferences()
        tunnel.manager.localizedDescription = name
        try await tunnel.manager.saveToPreferences()
        await reload()
    }

    /// What System Settings shows under the VPN's "Server" field. The same for every tunnel: the
    /// VPN preferences file is readable by every account, and an endpoint identifies the server
    /// to a censor (review SEC-9). Wombat shows the real server itself.
    static let neutralServerAddress = "Wombat"
    private static func serverAddress(_ c: TunnelConfiguration) -> String { neutralServerAddress }

    /// Sets on-demand and its mirror in providerConfiguration, which the extension reads.
    static func setOnDemandEnabled(_ manager: NETunnelProviderManager, _ on: Bool) {
        manager.isOnDemandEnabled = on
        guard let proto = manager.protocolConfiguration as? NETunnelProviderProtocol else { return }
        var configuration = proto.providerConfiguration ?? [:]
        configuration[ProviderConfigKey.onDemand] = on
        proto.providerConfiguration = configuration
    }

    /// Tunnels saved before 1.2.0 still name their server in the shared preferences file (SEC-9)
    /// and lack the on-demand mirror (SEC-2).
    private var neutralizedServers = false
    private func neutralizeServerAddresses() async {
        guard !neutralizedServers else { return }
        neutralizedServers = true
        for tunnel in tunnels {
            guard let proto = tunnel.proto else { continue }
            let mirrored = proto.providerConfiguration?[ProviderConfigKey.onDemand] as? Bool
            guard proto.serverAddress != Self.neutralServerAddress || mirrored != tunnel.manager.isOnDemandEnabled else { continue }
            // Saving a connected tunnel's configuration could restart it: leave it for a later
            // reload, after it disconnects.
            if tunnel.isActive { neutralizedServers = false; continue }
            do {
                try await tunnel.manager.loadFromPreferences()
                tunnel.proto?.serverAddress = Self.neutralServerAddress
                Self.setOnDemandEnabled(tunnel.manager, tunnel.manager.isOnDemandEnabled)
                try await tunnel.manager.saveToPreferences()
            } catch {
                log.error("Could not update the Server field of a tunnel: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    // MARK: After an update

    static let updateDisconnectedMessage = "This VPN was disconnected while Wombat installed an update. Connect again to sign in."

    /// The VPNs Wombat ended so macOS could replace their extension (`ExtensionInstaller`,
    /// review security-13 H1). WireGuard and Tailnet ones connect again; an AnyConnect VPN needs
    /// a sign-in, so it only gets a note. Never when something else is up or on demand by then:
    /// connecting would end it or switch its on-demand off unasked.
    func reconnectAfterUpdate(_ ids: [UUID]) async {
        // The new extension gets its configurations first (AppModel's `.active` sync).
        try? await Task.sleep(for: .seconds(2))
        await reload()
        for id in ids {
            guard let tunnel = tunnels.first(where: { $0.id == id }), !tunnel.isActive else { continue }
            if tunnel.isOpenConnect {
                tunnel.lastError = Self.updateDisconnectedMessage
                continue
            }
            if tunnels.contains(where: { $0.isActive || $0.isOnDemand }) {
                log.notice("Not reconnecting \(tunnel.id, privacy: .public) after the update: another VPN is up or on demand")
                continue
            }
            do {
                try await connect(tunnel, source: "the update")
                log.notice("Reconnected \(tunnel.id, privacy: .public) after the update")
            } catch {
                tunnel.lastError = "Wombat disconnected this VPN to install an update and couldn't connect it again: \(error.localizedDescription)"
            }
        }
    }

    // MARK: Connecting

    /// `approved`: for a CLI connect, the tunnels the user agreed to interrupt (nil: the user
    /// acted in the app).
    func connect(_ tunnel: Tunnel, source: String = "the app", approved: Set<UUID>? = nil) async throws {
        if tunnel.isOpenConnect { return try await connectOpenConnect(tunnel, source: source, approved: approved) }
        // Look the endpoints up first: once another tunnel's kill switch is being torn down, or
        // this one's starts, the system resolver may be blocked (audit Q2-M2).
        let endpoints = await resolvedEndpoints(tunnel)
        // What the CLI user approved was decided before the lookup: a tunnel that gained
        // on-demand or an active kill switch meanwhile isn't switched off unasked, as for
        // AnyConnect after its sign-in (review NEW-10).
        if let approved {
            let affected = tunnels.filter { $0 !== tunnel && ($0.hasOnDemandSetting || $0.isKillSwitchActive) }
            if !Set(affected.map(\.id)).isSubset(of: approved) {
                throw StoreError.invalid("Another tunnel with on-demand or the kill switch came up meanwhile; run the command again to approve switching")
            }
        }
        // One of our tunnels at a time. Another tunnel with on-demand on would be restarted by
        // macOS right away, so switching tunnels also turns its on-demand off.
        for other in tunnels where other !== tunnel {
            if other.manager.isOnDemandEnabled {
                try? await other.manager.loadFromPreferences()
                Self.setOnDemandEnabled(other.manager, false)
                try? await other.manager.saveToPreferences()
            }
            if other.isActive { other.manager.connection.stopVPNTunnel(); other.markStop() }
        }
        try await tunnel.manager.loadFromPreferences()  // NE rejects starts on a stale copy
        if !tunnel.manager.isEnabled {
            tunnel.manager.isEnabled = true
            try await tunnel.manager.saveToPreferences()
            try await tunnel.manager.loadFromPreferences()
        }
        var options: [String: NSObject] = [StartOption.source: source as NSString]
        if let until = Preferences.debugLoggingUntil { options[StartOption.debugLogging] = until.timeIntervalSince1970 as NSNumber }
        if let endpoints, !endpoints.isEmpty {
            options[StartOption.endpoints] = endpoints as NSDictionary
        }
        // Make sure the extension starts from the current configuration. If it isn't running,
        // this start launches it, and it waits for the hand-off below (StartOption.awaitHandOff).
        let wakesExtension: Bool
        switch await ExtensionSecrets.has(tunnel.engine, id: tunnel.id, revision: Self.revision(tunnel)) {
        case .notRunning:
            wakesExtension = true
            options[StartOption.awaitHandOff] = true as NSNumber
        case .failed(let message):
            throw ExtensionSecrets.Failure(errorDescription: message)
        case .no:
            try await handOff(tunnel)
            wakesExtension = false
        case .yes:
            pendingHandOff.remove(tunnel.id)
            wakesExtension = false
        }
        let start = tunnel.markStart()
        try tunnel.manager.connection.startVPNTunnel(options: options)
        tunnel.lastError = nil
        if wakesExtension { Task { await handOffAfterLaunch(tunnel, start: start) } }
    }

    /// An AnyConnect connect: sign in first (the user's forms or SSO; the current tunnel keeps
    /// running meanwhile, so a canceled sign-in changes nothing), then switch tunnels, hand the
    /// profile and the session to the OpenConnect extension, and start.
    private func connectOpenConnect(_ tunnel: Tunnel, source: String, approved: Set<UUID>?) async throws {
        guard var profile = tunnel.profile else { throw StoreError.invalid("The keychain item for this VPN is missing; delete and re-add it") }
        guard let signIn else { throw StoreError.invalid("Sign-in isn't available") }
        needsOpenConnect?()
        if let blocker = await openConnectBlocker?() { throw StoreError.invalid(blocker) }
        // Before the sign-in, so nobody approves a Duo push for a connect that can't start (issue
        // #5); the extension refuses both too.
        if let reason = profile.profileRoutesRefusal(allowed: Preferences.allowProfileRoutes) { throw StoreError.invalid(reason) }
        if let reason = profile.killSwitchRefusal(killSwitch: tunnel.proto?.includeAllNetworks == true) { throw StoreError.invalid(reason) }
        var revisionAtStart = Self.revision(tunnel)
        var session: AnyConnectSession
        do {
            session = try await signIn(tunnel, profile)
        } catch AnyConnectSignInError.untrustedServer(let host, let sha256, let reason) {
            // The user may pin the certificate after checking its fingerprint; then once more.
            // Only the profile's own gateway: a redirect target can't be pinned for it (S5-L7).
            guard host.lowercased() == profile.host.lowercased(), confirmTrust?(host, sha256, reason) == true else { throw AnyConnectSignInError.untrustedServer(host: host, sha256: sha256, reason: reason) }
            profile.serverCertificate = sha256
            try await update(tunnel, text: OpenConnectFile.serialize(profile))
            revisionAtStart = Self.revision(tunnel)  // our own edit, not one made during the sign-in
            session = try await signIn(tunnel, profile)
        }
        // The sign-in took minutes, maybe: re-check what was decided before it (S5B-M3).
        try? await tunnel.manager.loadFromPreferences()
        if Self.revision(tunnel) != revisionAtStart {
            throw StoreError.invalid("This VPN was edited during the sign-in; connect again to use the new settings")
        }
        if let approved {
            let affected = tunnels.filter { $0 !== tunnel && ($0.hasOnDemandSetting || $0.isKillSwitchActive) }
            if !Set(affected.map(\.id)).isSubset(of: approved) {
                throw StoreError.invalid("Another tunnel with on-demand or the kill switch came up during the sign-in; run the command again to approve switching")
            }
        }
        for other in tunnels where other !== tunnel {
            if other.manager.isOnDemandEnabled {
                try? await other.manager.loadFromPreferences()
                Self.setOnDemandEnabled(other.manager, false)
                try? await other.manager.saveToPreferences()
            }
            if other.isActive { other.manager.connection.stopVPNTunnel(); other.markStop() }
        }
        // Reconnecting (after an edit): the old session ends only now that the new one is in
        // hand, and before it is handed over (the extension's stop drops its session) (Q5-M8).
        if tunnel.isActive {
            tunnel.manager.connection.stopVPNTunnel()
            // Up to 12 s: the OpenConnect extension's stop can take 10 s (two 5 s goodbye waits),
            // and handing over while it still runs was racing its cleanup (review 2026-11-18).
            for _ in 0..<120 where tunnel.status != .disconnected {
                try? await Task.sleep(for: .milliseconds(100))
                tunnel.refreshStatus()
            }
        }
        try await tunnel.manager.loadFromPreferences()
        if !tunnel.manager.isEnabled {
            tunnel.manager.isEnabled = true
            try await tunnel.manager.saveToPreferences()
            try await tunnel.manager.loadFromPreferences()
        }
        var options: [String: NSObject] = [StartOption.source: source as NSString]
        if let until = Preferences.debugLoggingUntil { options[StartOption.debugLogging] = until.timeIntervalSince1970 as NSNumber }
        // The revision the sign-in was made for, not whatever is current now: an edit landing
        // after the check above gives the extension a different revision, and it refuses to start
        // the old session with the new profile (fails closed; S5C-M5).
        let revision = revisionAtStart
        // Binds the session to this attempt (decision 2-B): only this start may use it.
        guard let nonce = StartNonce.generate() else { throw StoreError.invalid("Could not generate a random value for this connection; try again") }
        session.startNonce = nonce
        options[StartOption.startNonce] = nonce as NSString
        var wakesExtension = false
        // The profile text for the backup route, read with the revision it belongs to (review
        // security-11 L3); an edit after this makes the extension refuse the mismatch.
        let profileText = tunnel.proto?.passwordReference.flatMap { try? ConfigKeychain.read($0) }
        // This session will carry the profile's Routes or DNSDomains (issue #5): either copy says
        // so, to be safe. Recorded right after each start below, in the same step.
        let startsWithRouting = profile.setsRoutingKeys || profileText.flatMap { OpenConnectFile.parse($0).profile }?.setsRoutingKeys == true
        #if WOMBAT_TEST_BACKUP_HANDOFF
        // Test builds only (scripts/build-signed.sh): hand over ONLY by provider message, as when
        // macOS left the extension without its XPC service.
        log.notice("Test build: handing \(tunnel.name, privacy: .public) over by provider message only")
        options[StartOption.awaitHandOff] = true as NSNumber
        let testStart = tunnel.markStart()
        let testEarlierRoutes = earlierSessionStillRoutes(tunnel)
        try tunnel.manager.connection.startVPNTunnel(options: options)
        markProfileRouting(tunnel, startsWithRouting, earlierStillRoutes: testEarlierRoutes)
        tunnel.lastError = nil
        Task { await providerHandOff(tunnel, start: testStart, session: session, revision: revision, profile: profileText) }
        return
        #endif
        switch await ExtensionSecrets.has(.openConnect, id: tunnel.id, revision: revision) {
        case .notRunning:
            wakesExtension = true
            options[StartOption.awaitHandOff] = true as NSNumber
        case .failed(let message):
            throw ExtensionSecrets.Failure(errorDescription: message)
        case .no:
            try await handOff(tunnel)
            try await ExtensionSecrets.storeSession(id: tunnel.id, revision: revision, session: session)
        case .yes:
            pendingHandOff.remove(tunnel.id)
            try await ExtensionSecrets.storeSession(id: tunnel.id, revision: revision, session: session)
        }
        let start = tunnel.markStart()
        let earlierRoutes = earlierSessionStillRoutes(tunnel)
        try tunnel.manager.connection.startVPNTunnel(options: options)
        markProfileRouting(tunnel, startsWithRouting, earlierStillRoutes: earlierRoutes)
        tunnel.lastError = nil
        if wakesExtension {
            Task { await handOffAfterLaunch(tunnel, start: start, session: session, revision: revision) }
            Task { await providerHandOff(tunnel, start: start, session: session, revision: revision, profile: profileText) }
        }
    }

    /// Records whether the session just started carries the profile's Routes or DNSDomains
    /// (`profileRoutingSessions`, issue #5). Called right after the start, with no await in between,
    /// so setAllowProfileRoutes() never sees the new session unmarked. A start without them clears
    /// the mark only if the earlier session was down just before it (`earlierSessionStillRoutes`):
    /// one still disconnecting (a reconnect waits at most 12 s) routes by the keys until it ends,
    /// so its mark stays, and the next start rewrites it. A start that throws leaves the mark as it was.
    private func markProfileRouting(_ tunnel: Tunnel, _ carries: Bool, earlierStillRoutes: Bool) {
        if carries {
            profileRoutingSessions.insert(tunnel.id)
        } else if !earlierStillRoutes, profileRoutingSessions.contains(tunnel.id) {
            profileRoutingSessions.remove(tunnel.id)
        }
    }

    /// A marked earlier session of this VPN is still up (live status), read right before a start.
    private func earlierSessionStillRoutes(_ tunnel: Tunnel) -> Bool {
        OpenConnectProfile.sessionStillRoutes(marked: profileRoutingSessions.contains(tunnel.id),
                                              status: Tunnel.ruleStatus(tunnel.manager.connection.status))
    }

    /// The backup hand-off (`ProviderHandOff`): the profile and this start's session as a provider
    /// message, for when the extension's XPC service is unreachable. macOS can leave a replaced
    /// extension without its service until the Mac restarts (2026-11-18), and then every connect
    /// failed. Runs beside the XPC route; the extension takes whichever arrives first and only
    /// for this start (its nonce). Sent only while the session is connecting, never to a stopped
    /// one (a message to a disconnected session relaunches the extension).
    private func providerHandOff(_ tunnel: Tunnel, start: (count: Int, at: Date), session: AnyConnectSession, revision: String, profile: String?) async {
        guard let profile,
              let message = ProviderHandOff(id: tunnel.id.uuidString, revision: revision, profile: profile, session: session).message() else { return }
        // Inside the extension's 10 s wait. A reply that doesn't decode (an extension from before
        // this route) ends it after a few tries instead of resending for the whole wait.
        let deadline = start.at.addingTimeInterval(9)
        var undecodable = 0
        while Date() < deadline, tunnel.startCount == start.count, undecodable < 3 {
            let connection = tunnel.manager.connection
            switch connection.status {
            case .connecting:
                guard let providerSession = connection as? NETunnelProviderSession else { return }
                let raw = await send(message, to: providerSession)
                if raw != nil, ProviderHandOffReply.decode(raw) == nil { undecodable += 1 }
                if let reply = ProviderHandOffReply.decode(raw) {
                    if reply.serviceMissing {
                        log.error("The OpenConnect extension's XPC service is missing")
                        extensionProblem = ExtensionService.missingMessage(engine: "OpenConnect")
                    }
                    if reply.isWorthRetrying {
                        break  // sent before the start's wait began: again in a moment (L1)
                    } else if let error = reply.error {
                        // "service works" is the normal answer: the XPC route carries it.
                        log.notice("Provider-message hand-off for \(tunnel.name, privacy: .public) not used: \(error, privacy: .public)")
                    } else {
                        tunnel.backupHandOffStart = start.count
                        log.notice("Handed \(tunnel.name, privacy: .public)'s sign-in over by provider message")
                    }
                    return
                }
            case .disconnected, .invalid:
                // Not started yet right after startVPNTunnel; given up once it has ended.
                if Date().timeIntervalSince(start.at) > 2 { return }
            default:
                return  // connected or stopping: nothing to hand over
            }
            try? await Task.sleep(for: .milliseconds(300))
        }
    }


    private static func revision(_ tunnel: Tunnel) -> String {
        tunnel.proto?.providerConfiguration?[ProviderConfigKey.revision] as? String ?? ""
    }

    /// Sends the tunnel's current configuration from the keychain to the extension.
    private func handOff(_ tunnel: Tunnel, retryInterruptions: Bool = true) async throws {
        guard let reference = tunnel.proto?.passwordReference, let text = try? ConfigKeychain.read(reference) else {
            throw StoreError.invalid("The keychain item for this tunnel is missing; delete and re-import it")
        }
        try await ExtensionSecrets.store(tunnel.engine, id: tunnel.id, text: text, revision: Self.revision(tunnel), retryInterruptions: retryInterruptions)
        pendingHandOff.remove(tunnel.id)
        log.notice("Handed \(tunnel.name, privacy: .public) to the extension")
    }

    /// The start just launched the extension: hand over as soon as it answers (it waits up to
    /// 10 s; the app a little longer, though that doesn't guarantee the app's result comes second:
    /// the extension's wait starts only once it is running, and `HandOffReport` joins the two in
    /// either order), then catch up on anything else that was waiting.
    private func handOffAfterLaunch(_ tunnel: Tunnel, start: (count: Int, at: Date), session: AnyConnectSession? = nil, revision: String? = nil) async {
        // Its own retries only, within 12 s of wall clock (security-8 L2).
        let outcome = await LaunchHandOff.run(attempts: 48, interval: .milliseconds(250), deadline: .seconds(12), deliver: {
            try await handOff(tunnel, retryInterruptions: false)
            // The revision the session was signed for, not whatever is current now (S5D-M1):
            // if the profile was edited meanwhile, the extension refuses the mismatch.
            // Not after a disconnect: the stop already ran, and nothing would drop the session.
            guard tunnel.startCount == start.count else { throw CancellationError() }
            if let session { try await ExtensionSecrets.storeSession(id: tunnel.id, revision: revision ?? Self.revision(tunnel), session: session) }
        }, isUnreachable: { ($0 as? ExtensionSecrets.Failure)?.unreachable == true },
        isCurrent: { tunnel.startCount == start.count }, tunnelIsUp: {
            // Asked now, not from the last notification, and not via refreshStatus(), which
            // would make the status observer miss the change. Only a session that connected
            // after this start counts: during a reconnect the old one may still be up (review
            // round 1, security L3).
            let connection = tunnel.manager.connection
            return TunnelErrorRules.isUp(since: start.at, connected: [.connected, .reasserting].contains(connection.status),
                                         connectedDate: connection.connectedDate)
        })
        switch outcome {
        case .delivered:
            await syncToExtension()
        case .failed(let message):
            tunnel.lastError = message
            tunnel.noteHandOff(.cause(message))
            announceFailure(tunnel, ExtensionSecrets.Failure(errorDescription: message))
        case .unreachableWhileUp:
            // It started from its own current copy (it refuses any other): not an error.
            // An error in the log (wombat doctor, sysdiagnose): edits can't reach it either.
            log.error("The extension did not answer within 12 s, but \(tunnel.name, privacy: .public) is up")
        case .superseded:
            log.notice("Hand-off for an earlier start of \(tunnel.name, privacy: .public) dropped")
        case .extensionNotRunning where tunnel.backupHandOffStart == start.count:
            // The sign-in went over by provider message; the XPC service is the missing part,
            // which the banner reports (review 2026-11-18, Fable 4).
            log.error("The extension's XPC service didn't answer within 12 s; the sign-in went over by provider message")
        case .extensionNotRunning:
            log.error("The extension did not start within 12 s")
            tunnel.noteHandOff(.unreachable("the \(tunnel.engine.name)'s service didn't answer Wombat for 12 s"))
            tunnel.lastError = TunnelErrorRules.errorAfterGivingUp(tunnel.lastError, notRunning: ExtensionSecrets.notRunningMessage(tunnel.engine))
            announceFailure(tunnel, ExtensionSecrets.Failure(errorDescription: tunnel.lastError))
        }
    }

    /// Looks up the tunnel's endpoint hostnames now, while nothing blocks the system resolver, so
    /// the extension can start with the kill switch on (see `StartOption.endpoints`). A name that
    /// doesn't resolve is left out; the extension then tries its own lookup or its cache.
    private func resolvedEndpoints(_ tunnel: Tunnel) async -> [String: [String]]? {
        guard !tunnel.isOpenConnect, let reference = tunnel.proto?.passwordReference,
              let text = try? ConfigKeychain.read(reference),
              let config = WgQuick.parse(text).configuration else { return nil }
        let hosts = Set(config.peers.compactMap(\.endpoint).filter(\.isHostname).map(\.hostString))
        var result: [String: [String]] = [:]
        await withTaskGroup(of: (String, [String]).self) { group in
            for host in hosts {
                group.addTask { (host, await EndpointLookup.addresses(for: host)) }
            }
            for await (host, addresses) in group where !addresses.isEmpty { result[host] = addresses }
        }
        return result
    }

    func disconnect(_ tunnel: Tunnel) async throws {
        // With on-demand on, the system would reconnect at once; turning it off is what the
        // user means by "disconnect" in the app. (CLI callers get an approval prompt first.)
        if tunnel.manager.isOnDemandEnabled {
            try await tunnel.manager.loadFromPreferences()
            Self.setOnDemandEnabled(tunnel.manager, false)
            try await tunnel.manager.saveToPreferences()
        }
        tunnel.manager.connection.stopVPNTunnel()
        // Turned off on purpose: an old failure no longer describes this tunnel, and a hand-off
        // still waiting for its start must not write one later.
        tunnel.markStop()
        tunnel.lastError = nil
    }

    func toggle(_ tunnel: Tunnel) async {
        do {
            if tunnel.isActive { try await disconnect(tunnel) } else { try await connect(tunnel) }
        } catch {
            // A cancel the user chose isn't a failure (A5-M6); a busy sign-in was brought forward.
            guard let text = TunnelErrorRules.shownError(for: error) else { return }
            tunnel.lastError = text
            announceFailure(tunnel, error)
        }
    }

    /// Stops and restarts a tunnel to apply a new configuration.
    func reconnect(_ tunnel: Tunnel) async {
        if tunnel.isOpenConnect {
            do { try await connect(tunnel) } catch AnyConnectSignInError.canceled {
                // Canceled: the VPN keeps running on its current session.
            } catch { tunnel.lastError = error.localizedDescription; announceFailure(tunnel, error) }
            return
        }
        tunnel.manager.connection.stopVPNTunnel()
        for _ in 0..<50 where tunnel.status != .disconnected {
            try? await Task.sleep(for: .milliseconds(100))
            tunnel.refreshStatus()
        }
        do { try await connect(tunnel) } catch { tunnel.lastError = error.localizedDescription; announceFailure(tunnel, error) }
    }

    // MARK: On-demand, protection

    func setOnDemand(_ tunnel: Tunnel, _ settings: Control.OnDemand) async throws {
        // Each AnyConnect connect needs the user to sign in, which macOS can't do on its own.
        if tunnel.isOpenConnect && settings.enabled {
            throw StoreError.invalid("AnyConnect VPNs can't connect on demand: each connect needs a sign-in")
        }
        if tunnel.isTailnet && settings.enabled {
            throw StoreError.invalid("Tailnets can't connect on demand yet")
        }
        try await tunnel.manager.loadFromPreferences()
        tunnel.manager.onDemandRules = settings.neRules()
        Self.setOnDemandEnabled(tunnel.manager, settings.enabled)
        // Rules only run for the enabled configuration.
        if settings.enabled { tunnel.manager.isEnabled = true }
        try await tunnel.manager.saveToPreferences()
        if settings.enabled {
            for other in tunnels where other !== tunnel && other.manager.isOnDemandEnabled {
                try? await other.manager.loadFromPreferences()
                Self.setOnDemandEnabled(other.manager, false)
                try? await other.manager.saveToPreferences()
            }
        }
        await reload()
    }

    /// Kill switch: route everything through the tunnel and block traffic while it's down.
    /// Without it, allowing the local network needs `enforceRoutes` (see
    /// `canAllowLANWithoutKillSwitch`), and only then: other tunnels keep the plain routing table.
    func setProtection(_ tunnel: Tunnel, _ protection: Control.Protection) async throws {
        // A tailnet is an overlay with no default route: the kill switch would cut the Mac off
        // (spike design 2.6; with exit nodes, later, it gets WireGuard's full-tunnel defaults).
        if tunnel.isTailnet && protection.killSwitch {
            throw StoreError.invalid("Tailnets don't have a kill switch yet")
        }
        try await tunnel.manager.loadFromPreferences()
        guard let proto = tunnel.proto else { return }
        // The kill switch would undo an AnyConnect profile's Routes (issue #5). Decided from the
        // saved profile, not the cached one, which lags behind an edit being saved. An unreadable
        // profile isn't refused: that would deny the stronger protection, and such a VPN can't
        // connect anyway.
        if tunnel.isOpenConnect,
           let reason = tunnel.savedText.flatMap({ OpenConnectFile.parse($0).profile })?.killSwitchRefusal(killSwitch: protection.killSwitch) {
            throw StoreError.invalid(reason)
        }
        // An edit with Routes is being saved (update()): the saved profile may not have them yet.
        if protection.killSwitch, routesSaves.contains(tunnel.id) {
            throw StoreError.invalid("The kill switch can't be on while Routes is being saved")
        }
        proto.includeAllNetworks = protection.killSwitch
        proto.excludeLocalNetworks = protection.allowLAN
        proto.enforceRoutes = !protection.killSwitch && protection.allowLAN && tunnel.canAllowLANWithoutKillSwitch
        var providerConfiguration = proto.providerConfiguration ?? [:]
        providerConfiguration[ProviderConfigKey.localDiscovery] = protection.effective.allowDiscovery
        proto.providerConfiguration = providerConfiguration
        try await tunnel.manager.saveToPreferences()
        await reload()
    }

    // MARK: Settings › General › Extra features

    /// The switch for AnyConnect profiles' own Routes and DNSDomains (issue #5). Turning it on
    /// always works. Turning it off is refused while a VPN's saved profile sets either key, or one
    /// is being saved with them (`profileRoutingSaves`): that VPN could then neither connect nor be
    /// saved. It is refused too while a VPN is connected on a session that started with them
    /// (`profileRoutingSessions`), which keeps routing by them until it ends, and while the VPNs
    /// aren't listed (before the first load, or after a failed one), when nothing can be told.
    /// Checked and set in one step on the main actor, so no save or start comes in between; the
    /// alert names the VPNs, and the switch stays on.
    func setAllowProfileRoutes(_ on: Bool) throws {
        if !on {
            // The saved profiles, not the cached ones, which lag behind an edit being saved.
            let using = tunnels.filter { $0.isOpenConnect && $0.savedText.flatMap({ OpenConnectFile.parse($0).profile })?.setsRoutingKeys == true }
            // Read live, and until it is down: a session that is disconnecting still routes.
            let connected = tunnels.filter {
                $0.isOpenConnect && OpenConnectProfile.sessionStillRoutes(marked: profileRoutingSessions.contains($0.id),
                                                                          status: Tunnel.ruleStatus($0.manager.connection.status))
            }
            if let reason = OpenConnectProfile.profileRoutesTurnOffRefusal(vpns: using.map(\.name) + profileRoutingSaves.map(\.name),
                                                                           connected: connected.map(\.name), listed: loaded && loadError == nil) {
                throw StoreError.invalid(reason)
            }
        }
        Preferences.allowProfileRoutes = on
        log.notice("Profile routes for AnyConnect turned \(on ? "on" : "off", privacy: .public)")
    }

    // MARK: Runtime data

    func fetchStats(_ tunnel: Tunnel) async -> RuntimeStats? {
        #if DEBUG
        if tunnel.demoStatus != nil { return tunnel.stats }
        #endif
        guard tunnel.status == .connected || tunnel.status == .reasserting,
              let session = tunnel.manager.connection as? NETunnelProviderSession,
              let reply = await send(tunnel.isTailnet ? .tailnetStatus : tunnel.isOpenConnect ? .openConnectStatus : .runtimeConfiguration, to: session) else { return nil }
        if tunnel.isTailnet {
            // Status, not counters: the tailnet card shows peers and the sign-in state.
            let status = TailnetStatus.decode(reply)
            let old = tunnel.tailnetStatus?.state
            if status != tunnel.tailnetStatus { tunnel.tailnetStatus = status }
            if let new = status?.state, new != old { announceTailnet(tunnel, state: new, from: old) }
            return nil
        }
        let stats: RuntimeStats
        if tunnel.isOpenConnect {
            guard let status = try? JSONDecoder().decode(OpenConnectStatus.self, from: reply) else { return nil }
            stats = RuntimeStats(openConnect: status)
        } else {
            stats = RuntimeStats.parse(uapi: String(decoding: reply, as: UTF8.self))
        }
        tunnel.stats = stats
        return stats
    }

    /// Copies the running extension's log onto the tunnel, where it outlives the tunnel. `force`
    /// asks even when the status already says disconnected: the extension may still be stopping.
    func keepRecentLog(_ tunnel: Tunnel, force: Bool = false) async {
        var fresh = await fetchRecentLog(tunnel, force: force)
        // The extension's copy doesn't have the lines the app wrote for this start (the end
        // reason, hand-off problems); a copy, including one in flight at the drop, must not erase them.
        fresh = AppLogMerge.merge(fresh: fresh, appLines: tunnel.appLogLines)
        // Unchanged lines aren't written back: every write redraws the Log tab (accessibility-10 M1).
        if !fresh.isEmpty, fresh != tunnel.recentLog { tunnel.recentLog = fresh }
    }

    /// Copies the log every second for 45 s after a start, or until the tunnel is down: a drop
    /// right after connecting keeps its lines (issue #1). No copy once it is down: a message to a
    /// disconnected session makes macOS launch the extension just to answer, with an empty log
    /// (device test, build 39); the drop reason is added by `noteEnd` instead.
    private func followLog(_ tunnel: Tunnel) {
        guard tunnel.logFollow == nil else { return }
        tunnel.logFollow = Task { [weak self] in
            for _ in 0..<45 {
                guard let self, !Task.isCancelled, tunnel.status != .disconnected else { break }
                await self.keepRecentLog(tunnel, force: true)
                try? await Task.sleep(for: .seconds(1))
            }
            tunnel.logFollow = nil
        }
    }

    func fetchRecentLog(_ tunnel: Tunnel, force: Bool = false) async -> [String] {
        guard let session = tunnel.manager.connection as? NETunnelProviderSession,
              force || tunnel.status != .disconnected, tunnel.status != .invalid,
              let reply = await send(.recentLog, to: session) else { return [] }
        return String(decoding: reply, as: UTF8.self).split(separator: "\n").map(String.init)
    }

    private func send(_ message: ProviderMessage, to session: NETunnelProviderSession) async -> Data? {
        await send(Data([message.rawValue]), to: session)
    }

    private func send(_ data: Data, to session: NETunnelProviderSession) async -> Data? {
        await withCheckedContinuation { continuation in
            do {
                try session.sendProviderMessage(data) { reply in
                    continuation.resume(returning: reply)
                }
            } catch {
                continuation.resume(returning: nil)
            }
        }
    }

    /// Polls counters once a second while at least one view shows them; never more than one
    /// round in flight.
    func watchStats(_ on: Bool) {
        statsWatchers = max(0, statsWatchers + (on ? 1 : -1))
        if statsWatchers > 0, statsTimer == nil {
            let timer = Timer(timeInterval: 1, repeats: true) { [weak self] _ in
                MainActor.assumeIsolated {
                    guard let self, !self.statsInFlight else { return }
                    self.statsInFlight = true
                    Task {
                        for t in self.tunnels where t.status == .connected { _ = await self.fetchStats(t) }
                        self.statsInFlight = false
                    }
                }
            }
            timer.tolerance = 0.2
            RunLoop.main.add(timer, forMode: .common)
            statsTimer = timer
            timer.fire()
        } else if statsWatchers == 0 {
            statsTimer?.invalidate()
            statsTimer = nil
        }
    }

    var activeTunnel: Tunnel? { tunnels.first { $0.isActive } }

    #if DEBUG
    func setDemoTunnels(_ demo: [Tunnel]) {
        tunnels = demo
        loaded = true
    }
    #endif
}

enum StoreError: LocalizedError {
    case invalid(String)
    var errorDescription: String? {
        switch self { case .invalid(let s): return s }
    }
}
