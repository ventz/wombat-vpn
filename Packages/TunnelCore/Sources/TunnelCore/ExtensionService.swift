import Foundation

/// Whether an extension's launchd job still has its Mach service (CLAUDE.md pitfall 43). When
/// macOS replaces a system extension it can create the new job WITHOUT its service; then nothing
/// the app sends reaches the extension until a restart or the next update with a higher build
/// number. The app can't repair it: sysextd answers a same-version activation with "already
/// active" and never offers a replacement (device test 2026-11-19), and turning the extension off
/// and on removes its VPNs (pitfall 41). So the app only says what still works and what fixes it.
public enum ExtensionService {
    public enum Lookup: Equatable, Sendable {
        case registered
        /// launchd's definite "unknown service".
        case missing
        /// The lookup failed some other way (a sandbox refusal, say): proves nothing.
        case unknown
    }

    /// The banner for an extension whose service is missing. `engine` is "WireGuard",
    /// "OpenConnect" or "Tailnet".
    public static func missingMessage(engine: String) -> String {
        let works: String
        switch engine {
        case "WireGuard": works = "Tunnels you haven't changed still connect, but new or edited tunnels can't reach it"
        case "OpenConnect": works = "AnyConnect VPNs still connect, but other changes can't reach it"
        default: works = "Changes can't reach it"
        }
        return "macOS didn't finish updating the Wombat \(engine) extension. \(works) until you restart the Mac or install the next Wombat update."
    }

    /// `OSSystemExtensionError.validationFailed`: the category (nesessionmanager for network
    /// extensions) refused the new extension. sysextd's text for it is just "extension category
    /// returned error".
    public static let validationFailedCode = 9
    public static let systemExtensionErrorDomain = "OSSystemExtensionErrorDomain"

    /// Whether this activation failure is the category's refusal (sysextd's "extension category
    /// returned error"). With a sound bundle, that means macOS's VPN daemon is out of file
    /// descriptors (seen 2026-12-07, 1.4.9/59 → 1.4.11/61 after 19 days of uptime:
    /// nesessionmanager held 2,532 descriptors to another app's URL-filter prefilter file, then
    /// "Failed to get a SecCodeRef: UNIX[Too many open files]", so it read no entitlements and
    /// reported "The value of the NetworkExtension key must be a non-empty dictionary").
    /// Only OSSystemExtensionErrorDomain counts (reviews 15: code 9 means other things elsewhere).
    public static func isValidationFailure(domain: String, code: Int, description: String) -> Bool {
        domain == systemExtensionErrorDomain
            && (code == validationFailedCode || description.localizedCaseInsensitiveContains("category returned error"))
    }

    /// What the app found when it checked its own bundled copy of the extension.
    public enum BundleCheck: Equatable, Sendable {
        /// Valid Developer ID signature from our team, with the system-extension entitlement.
        case sound
        /// Signature invalid, another signer, or the entitlement missing: this copy is at fault.
        case unsound
        /// Couldn't be checked (Debug build, unreadable bundle).
        case unknown
    }

    /// The banner text when activating or updating an extension fails. `replacing` = an older
    /// version of this extension stays installed. `fix` = the command the banner's Copy Command
    /// button copies (`wombat doctor --fix` by its full path). The sandboxed app can't read the
    /// system log to confirm the cause; `wombat doctor` can, and checks before it restarts.
    /// Restarting the daemon disconnects every VPN on the Mac, and a kill switch isn't known to
    /// hold meanwhile (reviews 15, M1): the text says so instead of "VPNs reconnect".
    public static func activationFailedMessage(domain: String, code: Int, description: String,
                                               replacing: Bool, bundle: BundleCheck = .unknown) -> String {
        let reason = oneLine(description)
        guard isValidationFailure(domain: domain, code: code, description: description) else { return reason }
        if bundle == .unsound {
            return "macOS refused the extension (\(reason)), and this copy of Wombat fails its own signing "
                + "check. Download Wombat again from wombat.vpetkov.net and replace it."
        }
        let cause = bundle == .sound
            ? "macOS's VPN service refused a correctly signed extension (\(reason)). It has most likely "
                + "run out of resources after a long uptime."
            : "macOS's VPN service refused the extension (\(reason)). This usually means the service has "
                + "run out of resources after a long uptime."
        let still = replacing ? " The previous version stays installed until then." : ""
        return cause + " Run “wombat doctor --fix” in Terminal (Copy Command copies it): it checks the "
            + "service and restarts it. Or restart the Mac. Restarting the service disconnects every VPN "
            + "on this Mac, and a kill switch may not block traffic until a VPN is connected again. "
            + "While it's open, Wombat then retries the update by itself and connects its WireGuard "
            + "and Tailnet VPNs again; AnyConnect VPNs need a new sign-in.\(still)"
    }

    /// macOS's text on one line, without control or direction characters, so it can't pass for
    /// Wombat's own instructions in the banner (reviews 15, L-03).
    static func oneLine(_ s: String) -> String {
        let cleaned = s.unicodeScalars.map { sc -> String in
            switch sc.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator: return " "
            default: return String(sc)
            }
        }.joined()
        let collapsed = cleaned.split(whereSeparator: { $0 == " " }).joined(separator: " ")
        return collapsed.count > 200 ? String(collapsed.prefix(200)) + "…" : collapsed
    }

    /// nesessionmanager's identity: launchd may reuse a pid, so the start time counts too.
    public struct DaemonIdentity: Equatable, Sendable {
        public let pid: Int32
        public let started: Int
        public init(pid: Int32, started: Int) { self.pid = pid; self.started = started }
    }

    /// Retry the activation once the daemon that refused it has been replaced. Only a change
    /// proves a restart: an unreadable or missing daemon (between the kill and launchd's
    /// relaunch) waits for the next look.
    public static func daemonRestarted(since baseline: DaemonIdentity?, now: DaemonIdentity?) -> Bool {
        guard let baseline, let now else { return false }
        return baseline != now
    }

    /// How often the app retries a refused activation by itself (reviews 15: M2 Fable, L4, L-02).
    public enum AutoRetry {
        /// Automatic retries per extension per launch; after that only Try Again.
        public static let maxPerLaunch = 2
        /// A refusal this soon after an automatic retry most likely reached a daemon that was
        /// still starting: retried once more without waiting for another restart (quality-15 M3).
        public static let quickRefusal: TimeInterval = 60
        /// Look every 3 s for the first 20 minutes, then every 30 s for as long as the banner shows.
        public static func pollInterval(after elapsed: TimeInterval) -> TimeInterval { elapsed < 1200 ? 3 : 30 }

        public enum Decision: Equatable, Sendable { case waitForRestart, retrySoon, stop }

        /// After a refusal: `retriesSoFar` automatic retries already made this launch;
        /// `sinceLastRetry` = time since the last automatic retry (nil: none yet).
        public static func afterRefusal(retriesSoFar: Int, sinceLastRetry: TimeInterval?) -> Decision {
            guard retriesSoFar < maxPerLaunch else { return .stop }
            if let since = sinceLastRetry, since < quickRefusal { return .retrySoon }
            return .waitForRestart
        }
    }
}

/// What `wombat doctor` reads about nesessionmanager: its "too many open files" log lines and
/// `lsof -F n` output. Pure, so the parsing is tested on real captured text.
public enum VPNDaemonEvidence {
    public static let imagePath = "/usr/libexec/nesessionmanager"
    /// The `log show` predicate: by executable path, so a same-named process of another account
    /// can't forge or hide the evidence (reviews 15, M3 Fable).
    public static let logPredicate = "processImagePath == \"\(imagePath)\" AND eventMessage CONTAINS \"Too many open files\""
    /// Below this many open files the daemon isn't treated as exhausted, whatever the log says
    /// (a VPN named "Too many open files" must not get it restarted). 2026-12-07: 2,532 at failure.
    public static let exhaustedFiles = 1000
    /// A path holding at least this many descriptors is named as the likely leak.
    public static let leakFiles = 50

    /// Errors logged by the RUNNING daemon (compact style "nesessionmanager[<pid>:<tid>]"): right
    /// after a restart the killed one's lines are still in the window (seen 2026-12-07).
    public static func errorCount(log: String, pid: Int32) -> Int {
        let tag = "nesessionmanager[\(pid):"
        return log.split(separator: "\n").filter {
            $0.contains(tag) && ($0.contains("UNIX[Too many open files]") || $0.contains("errno 24 - Too many open files"))
        }.count
    }

    /// `lsof -F n` output → open files per path ("n" lines; other field lines are ignored).
    public static func tally(lsof: String) -> [String: Int] {
        var counts: [String: Int] = [:]
        for l in lsof.split(separator: "\n") where l.hasPrefix("n") && l.count > 1 { counts[String(l.dropFirst()), default: 0] += 1 }
        return counts
    }

    /// The paths with at least `leakFiles` descriptors, most first, at most `limit`.
    public static func leaks(_ counts: [String: Int], limit: Int = 3) -> [(path: String, count: Int)] {
        counts.filter { $0.value >= leakFiles }
            .sorted { $0.value != $1.value ? $0.value > $1.value : $0.key < $1.key }
            .prefix(limit).map { ($0.key, $0.value) }
    }
}
