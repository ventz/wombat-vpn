import Foundation

// Issue #5: an AnyConnect profile's own split tunnel. `Routes` replaces the gateway's split
// routes and `DNSDomains` its split-DNS list; without them the gateway decides, as before. The
// override is applied to the gateway's settings before every OpenConnectNetworkPlan.make
// (make(_:profile:), on connect and on every reconnect), so make()'s validation, caps,
// DNS-server routes and leak protection all still apply. It is an extra feature, off unless
// turned on in Settings › General (`profileRoutesRefusal(allowed:)`).

extension OpenConnectFile {
    /// `Routes = 192.0.2.0/24, 2001:db8::/32`: comma-separated networks, like wg-quick AllowedIPs.
    /// A bare address is one host. Host bits, repeats and IPv4 that isn't plain decimal ("010",
    /// "0x7f", "/08") are errors, never normalized away; only the first problem is reported. IPv6
    /// keeps its usual forms (case, "::"), which name the same network.
    static func parseRoutes(_ value: String) -> Result<[IPAddressRange], Problem> {
        let entries = listItems(value)
        guard !entries.isEmpty else { return .failure(Problem(message: "Routes lists no networks")) }
        guard entries.count <= OpenConnectNetworkPlan.maxRoutes else {
            return .failure(Problem(message: "Routes lists more than \(OpenConnectNetworkPlan.maxRoutes) networks"))
        }
        var routes: [IPAddressRange] = []
        var seen: Set<IPAddressRange> = []
        for entry in entries {
            guard let range = IPAddressRange(entry) else {
                let hint = entry.contains(where: \.isWhitespace) ? " (separate networks with commas)" : ""
                return .failure(Problem(message: "Routes entry \"\(quoted(entry))\" is not a network such as 192.0.2.0/24\(hint)"))
            }
            // IPAddressRange reads "010" as 10, not octal 8, and "0x7f" as 127: the network could
            // differ from the one meant, and the file's text from what the review shows.
            guard range.family == .v6 || isPlainDecimal(entry) else {
                return .failure(Problem(message: "Routes entry \"\(quoted(entry))\" has a leading zero or a non-decimal number: write it in plain decimal, such as 192.0.2.0/24"))
            }
            guard range.network == range else {
                return .failure(Problem(message: "Routes entry \"\(quoted(entry))\" has host bits set: the network is \(range.network)"))
            }
            guard seen.insert(range).inserted else { return .failure(Problem(message: "Routes lists \(range) twice")) }
            routes.append(range)
        }
        return .success(routes)
    }

    /// `DNSDomains = example.edu, example.com`: comma-separated domain names, checked the way
    /// make() checks split DNS, so it never drops one the profile accepted, and without empty
    /// labels ("a..b"), which make() lets through.
    static func parseDNSDomains(_ value: String) -> Result<[String], Problem> {
        let entries = listItems(value)
        guard !entries.isEmpty else { return .failure(Problem(message: "DNSDomains lists no domains")) }
        guard entries.count <= OpenConnectNetworkPlan.maxDomains else {
            return .failure(Problem(message: "DNSDomains lists more than \(OpenConnectNetworkPlan.maxDomains) domains"))
        }
        var domains: [String] = []
        var seen: Set<String> = []
        for entry in entries {
            guard let domain = OpenConnectNetworkPlan.validDomain(entry), !domain.contains("..") else {
                return .failure(Problem(message: "DNSDomains entry \"\(quoted(entry))\" is not a domain name such as example.edu"))
            }
            guard seen.insert(domain).inserted else { return .failure(Problem(message: "DNSDomains lists \(domain) twice")) }
            domains.append(domain)
        }
        return .success(domains)
    }

    /// "a, b,,c," → ["a", "b", "c"], as WgQuick reads its lists.
    private static func listItems(_ value: String) -> [String] {
        value.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    /// "192.0.2.0/24": every number of an IPv4 entry, the prefix length too, is decimal digits
    /// without a leading zero ("0" itself is fine).
    private static func isPlainDecimal(_ entry: String) -> Bool {
        entry.split(omittingEmptySubsequences: false, whereSeparator: { $0 == "." || $0 == "/" })
            .allSatisfy { !$0.isEmpty && $0.allSatisfy(\.isASCIIDigit) && ($0 == "0" || $0.first != "0") }
    }

    /// A bad entry as a message quotes it: at most 64 characters.
    private static func quoted(_ entry: String) -> String { entry.count > 64 ? String(entry.prefix(63)) + "…" : entry }
}

extension OpenConnectIPInfo {
    /// The gateway's settings with the profile's routing in place of the gateway's lists
    /// (issue #5). Neither key: unchanged. Routes replaces the split includes AND excludes (and
    /// the gateway's truncation flag); DNSDomains replaces the split-DNS list. Addresses, DNS
    /// servers, search domains and MTU stay the gateway's. Applied before every make(), on
    /// connect and on every reconnect; applying it again changes nothing.
    public func applying(profile: OpenConnectProfile) -> OpenConnectIPInfo {
        var info = self
        if let routes = profile.routes {
            // Without DNSDomains, DNS stays as today (issue #5, point 4): the gateway's split DNS
            // only where it is in effect today, on the gateway's own split tunnel. On the
            // gateway's full tunnel it is ignored today, so every lookup goes to the tunnel's
            // DNS; Routes making the tunnel split must not narrow that. A gateway plan that
            // fails fails the real make() too, and clearing is the safe side.
            if profile.dnsDomains == nil, !routesFromProfile, (try? OpenConnectNetworkPlan.make(self))?.matchDomains == nil {
                info.splitDNS = []
                info.splitDNSTruncated = false
            }
            info.splitIncludes = routes.map(\.description)  // "addr/len": parseRoute needs the slash
            info.splitExcludes = []
            info.routesTruncated = false
            info.routesFromProfile = true
        }
        if let domains = profile.dnsDomains {
            info.splitDNS = domains
            info.splitDNSTruncated = false
        }
        return info
    }
}

extension OpenConnectNetworkPlan {
    /// The plan the extension applies, on connect and on every reconnect: the gateway's settings
    /// with the profile's routing in place of its lists. Without Routes or DNSDomains, exactly
    /// make(info).
    public static func make(_ info: OpenConnectIPInfo, profile: OpenConnectProfile) throws -> OpenConnectNetworkPlan {
        try make(info.applying(profile: profile))
    }

    /// All of IPv6 is routed into the tunnel behind the placeholder, so none of it leaves
    /// outside (the Log tab's "IPv6 kept inside the tunnel"). Not when the profile's Routes lists
    /// IPv6 networks the gateway can't carry: only those are blocked (blockedIPv6), and other
    /// IPv6 leaves outside.
    public var blocksAllIPv6: Bool { blockedIPv6 && ipv6Included.contains { $0.prefixLength == 0 } }

    /// Log-tab lines about the profile's routing in this plan: counts only, never the networks or
    /// domains themselves. None without Routes or DNSDomains.
    public func notes(for profile: OpenConnectProfile) -> [String] {
        var lines: [String] = []
        if let routes = profile.routes {
            lines.append("Routes from the profile (\(plural(routes.count, "network"))); the gateway's routes are ignored")
            if blockedIPv6, routes.contains(where: { $0.family == .v6 }) {
                lines.append("The gateway assigned no IPv6 address: the profile's IPv6 networks are blocked while connected")
            }
            if blockedIPv4, routes.contains(where: { $0.family == .v4 }) {
                lines.append("The gateway assigned no IPv4 address: the profile's IPv4 networks are blocked while connected")
            }
        }
        if let domains = profile.dnsDomains {
            if dnsServers.isEmpty {
                lines.append("The profile's DNSDomains has no effect: the gateway sent no DNS servers the tunnel carries")
            } else if let match = matchDomains {
                lines.append("Split DNS from the profile (\(plural(domains.count, "domain")))")
                // A search domain outside them completes a short name into a lookup outside the VPN.
                let outside = searchDomains.filter { search in !match.contains { search == $0 || search.hasSuffix("." + $0) } }.count
                if outside > 0 {
                    lines.append("\(plural(outside, "search domain")) from the gateway \(outside == 1 ? "is" : "are") outside DNSDomains: short names completed with \(outside == 1 ? "it" : "them") are looked up outside the VPN")
                }
            } else {
                lines.append(OpenConnectProfile.dnsDomainsFullTunnelNote)
            }
        }
        return lines
    }
}

extension OpenConnectStatus {
    /// With the profile's Routes: marks the routes as the profile's, and lists only the networks
    /// the tunnel carries. The routes of a blocked family are left out (as status() already does
    /// for blocked IPv6), and so are the /32 and /128 routes make() adds for DNS servers outside
    /// the list, unless the profile lists them; the dns line shows those servers. What leak
    /// protection adds is listed too, and marked as its own in `leakProtectionRoutes`.
    /// Without Routes: nothing changes.
    public mutating func recordProfile(_ profile: OpenConnectProfile, plan: OpenConnectNetworkPlan) {
        guard let listed = profile.routes else { return }
        let dnsHosts = Set(plan.dnsServers.compactMap { IPAddressRange($0) }).subtracting(listed)
        let carried = ((plan.blockedIPv4 ? [] : plan.ipv4Included) + (plan.blockedIPv6 ? [] : plan.ipv6Included))
            .filter { route in route.range.map { !dnsHosts.contains($0) } ?? true }
        func text(_ route: OpenConnectNetworkPlan.Route) -> String { "\(route.address)/\(route.prefixLength)" }
        routes = carried.prefix(64).map(text)
        // Not listed and not a DNS server's: a whole family make() took in for leak protection.
        let own = Set(listed)
        let added = carried.filter { route in route.range.map { !own.contains($0) } ?? false }.map(text)
        leakProtectionRoutes = added.isEmpty ? nil : added
        routesFromProfile = true
    }

    /// What `leakProtectionRoutes` are, for `wombat show`, the Overview and Save Diagnostics:
    /// "::/0 added to keep IPv6 inside the tunnel". nil without them.
    public var leakProtectionNote: String? {
        guard routesFromProfile == true, let added = leakProtectionRoutes, !added.isEmpty else { return nil }
        let families = Set(added.map { $0.contains(":") ? "IPv6" : "IPv4" }).sorted().joined(separator: " and ")
        return "\(added.joined(separator: ", ")) added to keep \(families) inside the tunnel"
    }

    /// `wombat show`'s routes value. Without routesFromProfile it is exactly today's text; with
    /// it, the profile's routes the tunnel carries (or "none") and where they came from, then
    /// what leak protection added. Never "all traffic" for the profile's: a list that counts as a
    /// full tunnel (0.0.0.0/1) can still leave the rest of the family outside.
    public var routesSummary: String {
        guard routesFromProfile == true else { return fullTunnel ? "all traffic" : routes.joined(separator: ", ") }
        let added = Set(leakProtectionRoutes ?? [])
        let own = routes.filter { !added.contains($0) }
        return (own.isEmpty ? "none" : own.joined(separator: ", ")) + " (from the profile; the gateway's routes are ignored)"
            + (leakProtectionNote.map { "; " + $0 } ?? "")
    }
}

extension OpenConnectProfile {
    /// The review and the Log tab say this the same way.
    static let dnsDomainsFullTunnelNote = "DNSDomains has no effect on a full tunnel: the VPN's DNS servers answer every lookup"

    /// The profile's Routes for a review, widest first (shortest prefix; the profile's order among
    /// equals), so a wide entry can't hide behind narrow ones: "0.0.0.0/1, 192.0.2.0/24 (+3 more)".
    /// nil without Routes.
    public func routesList(limit: Int) -> String? {
        guard let routes else { return nil }
        let widest = routes.enumerated().sorted { ($0.element.prefixLength, $0.offset) < ($1.element.prefixLength, $1.offset) }
        return Self.list(widest.map(\.element.description), limit: limit)
    }

    /// "example.edu, example.com (+1 more)", or nil without DNSDomains. A domain longer than 40
    /// characters is shown as "…" and its last 39 (bounds the CLI approval text): the end, the
    /// zone that matches, where a lookalike would differ.
    public func dnsDomainsList(limit: Int) -> String? {
        guard let dnsDomains else { return nil }
        return Self.list(dnsDomains.map { $0.count > 40 ? "…" + String($0.suffix(39)) : $0 }, limit: limit)
    }

    /// The CLI import approval's lines about Routes and DNSDomains, for before the user decides:
    /// what the routes do (always shown; under 400 characters), then the split DNS and the
    /// review's other warnings while they fit in `budget` characters, and "…and N more" for the
    /// rest. Empty without the keys, so a plain profile's dialog is unchanged.
    public func routingApprovalLines(budget: Int) -> [String] {
        let accept = "Only accept if you expected this."
        var first: String?
        var items: [String] = []
        if let routes {
            let coverage = RouteCoverage(routes)
            if coverage.isFullTunnel {
                first = "⚠︎ Its Routes sends \(coverage.fullTunnelShare) through the VPN, a full tunnel, in place of the gateway's routes; the kill switch can't be on. \(accept)"
            } else {
                func line(_ networks: String) -> String {
                    "⚠︎ It replaces the gateway's routes with its own: only \(networks) \(routes.count == 1 ? "goes" : "go") through the VPN; other traffic leaves without it, and the kill switch can't be on. \(accept)"
                }
                // The longest list that fits, widest first.
                first = (1...4).reversed().compactMap { routesList(limit: $0).map(line) }.first { $0.count <= budget }
                    ?? line("its own \(plural(routes.count, "network"))")
            }
        }
        if let domains = dnsDomainsList(limit: 2) {
            let dns = "⚠︎ On a split tunnel only lookups for \(domains) use the VPN's DNS servers; other names are looked up outside the VPN. \(accept)"
            if first == nil { first = dns } else { items.append(dns) }
        }
        guard let first else { return [] }
        // The review's other warnings; the lines above already say these three.
        let said: Set<String> = ["profile-routes", "kill-switch-unavailable", "profile-dns-domains"]
        items += ConfigReview.review(profile: self).filter { $0.level != .info && !said.contains($0.code) }
            .map { "⚠︎ " + ($0.message.count > 150 ? String($0.message.prefix(149)) + "…" : $0.message) }
        var lines = [first]
        var used = first.count
        for (index, item) in items.enumerated() {
            // Room is kept for "…and N more" while items remain after this one.
            let rest = items.count - index - 1
            let reserve = rest > 0 ? "…and \(rest) more".count + 1 : 0
            guard used + 1 + item.count + reserve <= budget else {
                let more = "…and \(items.count - index) more"
                if used + 1 + more.count <= budget { lines.append(more) }
                break
            }
            lines.append(item)
            used += 1 + item.count
        }
        return lines
    }

    private static func list(_ items: [String], limit: Int) -> String {
        let shown = max(1, limit)
        return items.prefix(shown).joined(separator: ", ") + (items.count > shown ? " (+\(items.count - shown) more)" : "")
    }
}

// MARK: The switch in Settings › General

extension OpenConnectProfile {
    /// Routes or DNSDomains is set: the profile chooses its own routing, which Wombat uses only
    /// with `profileRoutesSetting` turned on. By default the gateway decides, the stronger choice.
    public var setsRoutingKeys: Bool { routes != nil || dnsDomains != nil }

    /// The switch's name in Settings › General.
    public static let profileRoutesSetting = "Let AnyConnect profiles choose their own routes"

    /// The one refusal while the switch is off, for every way in: importing in the app or with
    /// `wombat import`, saving an edit, duplicating, restoring, connecting.
    public static let profileRoutesOffMessage = "The profile sets Routes or DNSDomains, which Wombat uses only with Settings › General › “\(profileRoutesSetting)” turned on."

    /// The extension's refusal. It can't read the app's settings, only what the app recorded when
    /// it saved the VPN (with the switch on), so the way out is to save it again.
    public static let profileRoutesNotRecordedMessage = "This VPN's profile sets Routes or DNSDomains, but Wombat didn't save the VPN with Settings › General › “\(profileRoutesSetting)” turned on. Turn it on and save the VPN again, or remove Routes and DNSDomains."

    /// Why this profile can't be added, saved or connected with the switch in `allowed`'s state, or
    /// nil. A profile without the keys never is. In the extension, `allowed` is what the app
    /// recorded in the VPN's configuration, and the refusal there is `profileRoutesNotRecordedMessage`.
    public func profileRoutesRefusal(allowed: Bool) -> String? { !allowed && setsRoutingKeys ? Self.profileRoutesOffMessage : nil }

    /// Turning the switch off while the app hasn't listed its VPNs (before the first load, or after a
    /// failed one): it can't tell whether one uses it.
    static let profileRoutesNotListedMessage = "Wombat hasn't loaded your VPNs yet, so it can't tell whether one of them uses this. Try again once they're listed."

    /// Why the switch can't be turned off, or nil. `vpns`: AnyConnect VPNs (their names) that set
    /// Routes or DNSDomains in their saved profiles, or are being saved with them, and could then
    /// neither connect nor be saved. `connected`: ones connected on a session that started with
    /// either key, which the extension keeps applying, on every reconnect too, until it ends.
    /// `listed`: the app has loaded its VPNs; until then it can't tell. Each name once.
    public static func profileRoutesTurnOffRefusal(vpns names: [String], connected: [String] = [], listed: Bool = true) -> String? {
        guard listed else { return profileRoutesNotListedMessage }
        let saved = uniqued(names)
        let running = uniqued(connected).filter { !saved.contains($0) }
        var sentences: [String] = []
        if !saved.isEmpty {
            sentences.append(saved.count == 1
                ? "The AnyConnect VPN \(namedList(saved)) sets Routes or DNSDomains in its profile. Remove them from the profile first (Config File, Edit…, then Advanced), then turn this off."
                : "The AnyConnect VPNs \(namedList(saved)) set Routes or DNSDomains in their profiles. Remove them from the profiles first (Config File, Edit…, then Advanced), then turn this off.")
        }
        if !running.isEmpty {
            sentences.append(running.count == 1
                ? "The AnyConnect VPN \(namedList(running)) is still connected with the Routes or DNSDomains its profile had when it connected. Disconnect it first, then turn this off."
                : "The AnyConnect VPNs \(namedList(running)) are still connected with the Routes or DNSDomains their profiles had when they connected. Disconnect them first, then turn this off.")
        }
        return sentences.isEmpty ? nil : sentences.joined(separator: " ")
    }

    /// Whether a VPN still runs on a session the app started with Routes or DNSDomains: `marked`
    /// at that start, and its live status (as `DisconnectReasonRule` mirrors it) not down yet. A
    /// session that is connecting, reasserting or disconnecting still routes by them.
    public static func sessionStillRoutes(marked: Bool, status: DisconnectReasonRule.Status) -> Bool {
        marked && [.connecting, .connected, .reasserting, .disconnecting].contains(status)
    }

    /// The restore banner's line for VPNs removed outside Wombat that the switch refused, or nil.
    /// A restore asks for no approval, so nothing showed these profiles in Wombat: it names each
    /// gateway it could read and doesn't present the switch as the fix.
    public static func restoreRefusal(_ refused: [(name: String, gateway: String?)]) -> String? {
        guard !refused.isEmpty else { return nil }
        let vpns = joinedList(refused.map { "“\($0.name)”" + ($0.gateway.map { " (gateway \($0))" } ?? "") })
        return refused.count == 1
            ? "Couldn't restore \(vpns): its profile sets Routes or DNSDomains, which Wombat uses only with Settings › General › “\(profileRoutesSetting)” turned on. Turn that on only if you set up this VPN yourself and know its gateway."
            : "Couldn't restore \(vpns): their profiles set Routes or DNSDomains, which Wombat uses only with Settings › General › “\(profileRoutesSetting)” turned on. Turn that on only if you set up these VPNs yourself and know their gateways."
    }

    private static func uniqued(_ names: [String]) -> [String] {
        var seen: Set<String> = []
        return names.filter { seen.insert($0).inserted }
    }

    /// “A”, “B” and “C”; past five, “A”, …, “E” and 3 more.
    private static func namedList(_ names: [String]) -> String { joinedList(names.map { "“\($0)”" }) }

    /// A, B and C; past five, A, …, E and 3 more.
    private static func joinedList(_ items: [String]) -> String {
        let shown = 5
        var listed = Array(items.prefix(shown))
        if items.count > shown { listed.append("\(items.count - shown) more") }
        return listed.count == 1 ? listed[0] : listed.dropLast().joined(separator: ", ") + " and " + listed[listed.count - 1]
    }

    /// One of the refusals about Routes and DNSDomains (the kill switch's or the switch's), which
    /// end with what to do: the CLI prints these whole, and cuts other errors from the app short.
    public static func isRoutingRefusal(_ error: String) -> Bool {
        [killSwitchConflict, profileRoutesOffMessage, profileRoutesNotRecordedMessage].contains { error.contains($0) }
    }
}

extension ConfigReview {
    /// Routes entries shorter than these get a `wide-route` warning: more than a /8 of IPv4, or a
    /// /16 of IPv6.
    static let widePrefixIPv4: UInt8 = 8
    static let widePrefixIPv6: UInt8 = 16

    /// Findings about an AnyConnect profile's own routing (issue #5), for the import review, the
    /// editor, the CLI approval and `wombat check`. None without Routes or DNSDomains. Labeled,
    /// so `.map(ConfigReview.review)` still means the WireGuard review.
    public static func review(profile: OpenConnectProfile) -> [Finding] {
        var out: [Finding] = []
        var counts: [String: Int] = [:]
        func add(_ level: Finding.Level, _ code: String, _ message: String) {
            counts[code, default: 0] += 1
            if counts[code]! <= maxPerCode { out.append(Finding(level: level, code: code, message: message)) }
        }

        let coverage = profile.routes.map(RouteCoverage.init)
        if let routes = profile.routes, let coverage {
            add(.warning, "profile-routes", coverage.isFullTunnel
                ? "Routes replaces the gateway's routes, including the networks the gateway keeps outside the VPN"
                : "Routes replaces the gateway's routes: only the listed networks go through the VPN, and other traffic leaves without it")
            add(.warning, "kill-switch-unavailable", OpenConnectProfile.killSwitchConflict)
            for route in routes where route.prefixLength < (route.family == .v4 ? widePrefixIPv4 : widePrefixIPv6) {
                add(.warning, "wide-route", "Routes entry \(route) is very wide (/\(route.prefixLength)): check that this much traffic should go through the VPN")
            }
            if coverage.isFullTunnel {
                // One family full: make() takes the other in too while connected, or blocks it.
                let other = coverage.routesMostIPv4 ? "IPv6" : "IPv4"
                let forced = coverage.routesMostIPv4 == coverage.routesMostIPv6 ? ""
                    : "; while connected, \(other) goes into the VPN too, or is blocked if the gateway assigns no \(other) address"
                add(.warning, "full-tunnel-routes",
                    "Routes covers \(coverage.fullTunnelShare): a full tunnel\(forced). Remove Routes and turn the kill switch on instead: it sends all traffic through the VPN too, and also blocks it while the VPN is down")
            } else if Set(routes.map(\.family)).count == 1 {
                let missing = routes[0].family == .v4 ? "IPv6" : "IPv4"
                add(.warning, "family-outside",
                    "Routes lists no \(missing) network: all \(missing) traffic stays outside the VPN, including to internal hosts that also have \(missing) addresses")
            }
        }
        if let domains = profile.dnsDomains {
            add(.warning, "profile-dns-domains",
                "DNSDomains replaces the gateway's split DNS: on a split tunnel only lookups for the listed domains go to the VPN's DNS servers, and other names are looked up outside the VPN, even where the gateway sent no split DNS")
            for domain in domains where !domain.contains(".") {
                add(.warning, "wide-dns-domain", "DNSDomains entry \(domain) is a top-level domain: every lookup under .\(domain) goes to the VPN's DNS servers")
            }
            if coverage?.isFullTunnel == true {
                add(.info, "dns-domains-ignored", OpenConnectProfile.dnsDomainsFullTunnelNote)
            }
        } else if coverage?.isFullTunnel == false {
            // DNS as applying(profile:) leaves it, while only the listed networks are tunneled.
            // At most 150 characters, so the CLI approval shows it whole.
            add(.warning, "routes-without-dns-domains",
                "Without DNSDomains, every lookup goes through the VPN to its DNS servers, even ones outside Routes, unless the gateway's split tunnel has split DNS")
        }

        // Only these repeat; in a fixed order.
        for code in ["wide-route", "wide-dns-domain"] where counts[code, default: 0] > maxPerCode {
            out.append(Finding(level: .warning, code: code, message: "…and \(counts[code, default: 0] - maxPerCode) more like this"))
        }
        let order: [Finding.Level: Int] = [.risk: 0, .warning: 1, .info: 2]
        return out.enumerated().sorted { (order[$0.element.level]!, $0.offset) < (order[$1.element.level]!, $1.offset) }.map(\.element)
    }
}

private extension RouteCoverage {
    /// "all of IPv4", "99.6% of internet IPv6", or both: the families a full tunnel covers, worded
    /// as ConfigReview words them for WireGuard.
    var fullTunnelShare: String {
        routesMostIPv4 && routesMostIPv6
            ? "\(Self.describe(ipv4)) of IPv4 and \(Self.describe(ipv6)) of internet IPv6"
            : routesMostIPv4 ? "\(Self.describe(ipv4)) of IPv4" : "\(Self.describe(ipv6)) of internet IPv6"
    }
}

/// "1 network", "2 networks".
private func plural(_ count: Int, _ noun: String) -> String { "\(count) \(noun)\(count == 1 ? "" : "s")" }
