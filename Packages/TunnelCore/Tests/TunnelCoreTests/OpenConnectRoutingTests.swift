import Foundation
import Testing
@testable import TunnelCore

// Issue #5: an AnyConnect profile's own Routes and DNSDomains, in place of the gateway's split
// lists. Documentation addresses and example.edu / example.com names only.

let routedServer = "[AnyConnect]\nServer = vpn.example.edu\n"

/// `routedServer` with the given Routes and DNSDomains values, parsed.
private func routedProfile(routes: String? = nil, dnsDomains: String? = nil) throws -> OpenConnectProfile {
    var text = routedServer
    if let routes { text += "Routes = \(routes)\n" }
    if let dnsDomains { text += "DNSDomains = \(dnsDomains)\n" }
    let result = OpenConnectFile.parse(text)
    return try #require(result.profile, "\(result.diagnostics)")
}

private let plainProfile = OpenConnectProfile(server: URL(string: "https://vpn.example.edu/")!)

/// What a gateway pushes: 203.0.113.5/24 and 2001:db8:5::5/64 when it assigns them. No split
/// includes means the gateway's full tunnel.
private func gateway(ipv4: Bool = true, ipv6: Bool = false, includes: [String] = [], excludes: [String] = [],
                     dns: [String] = [], splitDNS: [String] = [], domain: String? = nil) -> OpenConnectIPInfo {
    var info = OpenConnectIPInfo()
    if ipv4 {
        info.address = "203.0.113.5"
        info.netmask = "255.255.255.0"
    }
    if ipv6 {
        info.address6 = "2001:db8:5::5"
        info.netmask6 = "2001:db8:5::5/64"
    }
    info.splitIncludes = includes
    info.splitExcludes = excludes
    info.dns = dns
    info.splitDNS = splitDNS
    info.domain = domain
    return info
}

/// The plan the extension applies: the profile's routing over the gateway's settings.
private func routedPlan(_ info: OpenConnectIPInfo, _ profile: OpenConnectProfile) throws -> OpenConnectNetworkPlan {
    try OpenConnectNetworkPlan.make(info, profile: profile)
}

private func routeTexts(_ routes: [OpenConnectNetworkPlan.Route]) -> [String] { routes.map { "\($0.address)/\($0.prefixLength)" } }

@Suite struct OpenConnectRoutesParsingTests {
    let pin = String(repeating: "cd", count: 32)

    @Test func parsesRoutesAndDNSDomains() throws {
        let result = OpenConnectFile.parse(routedServer + "Routes = 192.0.2.0/24,, 198.51.100.7 ,2001:DB8::/32,  # office\nDNSDomains = Example.EDU, example.com\n")
        #expect(result.diagnostics.isEmpty, "\(result.diagnostics)")
        let p = try #require(result.profile)
        #expect(p.routes?.map(\.description) == ["192.0.2.0/24", "198.51.100.7/32", "2001:db8::/32"])
        #expect(p.dnsDomains == ["example.edu", "example.com"])
        #expect(p.refusesKillSwitch)
    }

    /// A list is longer than one field: the other keys' 256-character cap doesn't apply.
    @Test func listsAreNotCutAtTheFieldLength() throws {
        let routes = (1...40).map { "192.0.2.\($0)" }.joined(separator: ", ")
        #expect(routes.count > OpenConnectFile.maxFieldLength)
        #expect(try routedProfile(routes: routes).routes?.count == 40)
    }

    @Test func keyNamesAreCaseInsensitive() throws {
        let p = try #require(OpenConnectFile.parse(routedServer + "routes = 192.0.2.0/24\nDNSDOMAINS = example.edu").profile)
        #expect(p.routes == [IPAddressRange("192.0.2.0/24")!])
        #expect(p.dnsDomains == ["example.edu"])
    }

    /// A tunnel saved before issue #5 reads and writes exactly as before: the gateway decides.
    @Test func profileWithoutRoutingKeysIsUnchanged() throws {
        let saved = """
        [AnyConnect]
        Server = https://vpn.example.edu/staff
        Group = Staff
        Username = jdoe
        ClientCertificate = sha256:\(pin)
        ServerCertificate = sha256:\(pin)
        UserAgent = AnyConnect Darwin_i386 4.10.08029
        DTLS = off
        SingleSignOn = window

        """
        let p = try #require(OpenConnectFile.parse(saved).profile)
        #expect(p.routes == nil && p.dnsDomains == nil)
        #expect(!p.refusesKillSwitch)
        #expect(p == OpenConnectProfile(server: URL(string: "https://vpn.example.edu/staff")!, group: "Staff", username: "jdoe",
                                        clientCertificate: pin, serverCertificate: pin, userAgent: "AnyConnect Darwin_i386 4.10.08029",
                                        dtls: false, ssoInBrowser: false))
        #expect(OpenConnectFile.serialize(p) == saved)
    }

    @Test func routesAndDNSDomainsRoundTrip() throws {
        let p = try routedProfile(routes: "192.0.2.0/24, 198.51.100.7, 2001:DB8::/32", dnsDomains: "Example.EDU, example.com")
        #expect(OpenConnectFile.parse(OpenConnectFile.serialize(p)).profile == p)
        let written = ["Routes = 192.0.2.0/24, 198.51.100.7/32, 2001:db8::/32", "DNSDomains = example.edu, example.com"]
        #expect(OpenConnectFile.serialize(p).split(separator: "\n").suffix(2).map(String.init) == written)
        // After every existing key.
        let full = OpenConnectProfile(server: URL(string: "https://vpn.example.edu/staff")!, group: "Staff", username: "jdoe",
                                      clientCertificate: pin, serverCertificate: pin, userAgent: "AnyConnect", dtls: false,
                                      ssoInBrowser: false, routes: p.routes, dnsDomains: p.dnsDomains)
        let text = OpenConnectFile.serialize(full)
        #expect(text.split(separator: "\n").suffix(3).map(String.init) == ["SingleSignOn = window"] + written)
        #expect(OpenConnectFile.parse(text).profile == full)
    }

    @Test(arguments: [
        ("Routes = 192.0.2.0/24 198.51.100.0/24", "Routes entry \"192.0.2.0/24 198.51.100.0/24\" is not a network such as 192.0.2.0/24 (separate networks with commas)"),
        ("Routes = 192.0.2.5/24", "Routes entry \"192.0.2.5/24\" has host bits set: the network is 192.0.2.0/24"),
        ("Routes = 2001:db8::1/32", "has host bits set: the network is 2001:db8::/32"),
        ("Routes = 192.0.2.0/24, 192.0.2.0/24", "Routes lists 192.0.2.0/24 twice"),
        ("Routes = 192.0.2.10, 192.0.2.10/32", "Routes lists 192.0.2.10/32 twice"),
        ("Routes = 192.0.2.0/255.255.255.0", "Routes entry \"192.0.2.0/255.255.255.0\" is not a network such as 192.0.2.0/24"),
        ("Routes = 192.0.2.0/33", "not a network"),
        ("Routes = vpn.example.edu", "not a network"),
        ("Routes = ,", "Routes lists no networks"),
        ("Routes =", "Routes has no value"),
        ("Routes = 192.0.2.0/24\nRoutes = 198.51.100.0/24", "Routes is given twice"),
        // IPAddressRange reads these as 10.0.0.0/8 (not octal 8) and 127.0.0.0/8: refused instead.
        ("Routes = 010.0.0.0/8", "Routes entry \"010.0.0.0/8\" has a leading zero or a non-decimal number: write it in plain decimal, such as 192.0.2.0/24"),
        ("Routes = 0x7f.0.0.0/8", "Routes entry \"0x7f.0.0.0/8\" has a leading zero or a non-decimal number"),
        ("Routes = 10.0.0.0/08", "Routes entry \"10.0.0.0/08\" has a leading zero"),
        ("Routes = 192.0.2.0/24, 192.0.2.010", "Routes entry \"192.0.2.010\" has a leading zero"),
        ("Routes = 00.0.0.0/0", "has a leading zero"),
    ])
    func rejectsBadRoutes(line: String, message: String) {
        let result = OpenConnectFile.parse(routedServer + line)
        #expect(result.profile == nil)
        // Only the first problem, on the key's line.
        #expect(result.errors.count == 1, "\(result.errors)")
        #expect(result.errors.first?.line != nil)
        #expect(result.errors.contains { $0.message.contains(message) }, "\(result.errors)")
    }

    @Test(arguments: [
        ("*.example.edu", "DNSDomains entry \"*.example.edu\" is not a domain name such as example.edu"),
        ("exämple.edu", "not a domain"),
        ("-bad-.example.edu", "not a domain"),
        ("example.edu, EXAMPLE.edu", "DNSDomains lists example.edu twice"),
        (",", "DNSDomains lists no domains"),
        // An empty label is no domain, though validDomain (make()'s check) lets it through.
        ("corp..example.edu", "DNSDomains entry \"corp..example.edu\" is not a domain name such as example.edu"),
        ("example.edu, a..b", "DNSDomains entry \"a..b\" is not a domain name"),
    ])
    func rejectsBadDNSDomains(value: String, message: String) {
        let result = OpenConnectFile.parse(routedServer + "DNSDomains = \(value)")
        #expect(result.profile == nil)
        #expect(result.errors.count == 1, "\(result.errors)")
        #expect(result.errors.contains { $0.message.contains(message) }, "\(result.errors)")
    }

    /// Plain decimal IPv4 is taken as written ("0" itself is fine), so the file and the review
    /// say the same network. IPv6 keeps its usual forms: case, leading zeros in a group and "::"
    /// don't change which network it is.
    @Test func plainDecimalIPv4AndUsualIPv6AreAccepted() throws {
        let p = try routedProfile(routes: "0.0.0.0/0, 10.0.0.0/8, 100.64.0.0/10, 192.0.2.10, 2001:0DB8:0000::/32, ::/0")
        #expect(p.routes?.map(\.description) == ["0.0.0.0/0", "10.0.0.0/8", "100.64.0.0/10", "192.0.2.10/32", "2001:db8::/32", "::/0"])
        #expect(try routedProfile(dnsDomains: "Example.edu, example.com").dnsDomains == ["example.edu", "example.com"])
    }

    /// Round 16: what reads differently from what it carries, or names space no VPN route should,
    /// is refused, never rewritten.
    @Test(arguments: [
        "::ffff:10.0.0.0/104", "::ffff:a00:0/104", "2001:db8::/032", "127.0.0.0/8", "127.0.0.1", "224.0.0.0/4",
        "239.1.2.3", "240.0.0.0/4", "255.255.255.255", "0.0.0.0/8", "192.0.0.8", "::1", "::/128", "ff02::fb",
        "fd77:6f6d:6261:7400::1", "224.0.0.0/3", "::/127", "::/96", "::a00:0/104",
    ])
    func misleadingOrReservedRoutesAreRefused(entry: String) {
        let result = OpenConnectFile.parse(routedServer + "Routes = \(entry)\n")
        #expect(result.profile == nil)
        #expect(result.diagnostics.count == 1)
    }

    /// Wider entries that only contain reserved space stay fine.
    @Test func entriesContainingReservedSpaceAreAccepted() throws {
        #expect(try routedProfile(routes: "0.0.0.0/1, 192.0.0.0/24, fd77:6f6d:6261:7400::/64, 64:ff9b::/96").routes?.count == 4)
    }

    @Test(arguments: [".example.edu", "example.edu.", "..example.edu", "corp..example.edu"])
    func domainsWithStrayDotsAreRefused(entry: String) {
        #expect(OpenConnectFile.parse(routedServer + "DNSDomains = \(entry)\n").profile == nil)
    }

    @Test func capsRouteAndDomainCounts() throws {
        // Directly: 2049 entries don't fit in a 16 KB profile.
        let hosts = (1...2049).map { "2001:db8::\(String($0, radix: 16))/128" }
        #expect(throws: OpenConnectFile.Problem(message: "Routes lists more than 2048 networks")) {
            try OpenConnectFile.parseRoutes(hosts.joined(separator: ",")).get()
        }
        #expect(try OpenConnectFile.parseRoutes(hosts.dropLast().joined(separator: ",")).get().count == OpenConnectNetworkPlan.maxRoutes)
        let domains = (1...65).map { "d\($0).example.edu" }
        let result = OpenConnectFile.parse(routedServer + "DNSDomains = \(domains.joined(separator: ","))")
        #expect(result.profile == nil)
        #expect(result.errors.map(\.message) == ["DNSDomains lists more than 64 domains"])
        #expect(try routedProfile(dnsDomains: domains.dropLast().joined(separator: ",")).dnsDomains?.count == OpenConnectNetworkPlan.maxDomains)
    }

    @Test func badEntryIsQuotedShort() throws {
        let result = OpenConnectFile.parse(routedServer + "Routes = 192.0.2.0/24, \(String(repeating: "x", count: 80))")
        let message = try #require(result.errors.first?.message)
        let quoted = message.split(separator: "\"")[1]
        #expect(quoted.count <= 64)
        #expect(quoted.hasSuffix("…"))
        #expect(!message.contains("commas"))  // no space inside the entry: no hint
    }

    @Test func routesListAndDNSDomainsListTruncate() throws {
        let three = try routedProfile(routes: "192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24")
        #expect(three.routesList(limit: 2) == "192.0.2.0/24, 198.51.100.0/24 (+1 more)")
        #expect(three.routesList(limit: 3) == "192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24")
        // Widest first, so a wide entry can't hide behind narrow ones.
        let wide = try routedProfile(routes: "192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 192.0.2.128/25, 0.0.0.0/1")
        #expect(wide.routesList(limit: 2) == "0.0.0.0/1, 192.0.2.0/24 (+3 more)")
        let long = String(repeating: "a", count: 48) + ".example.edu"
        #expect(long.count == 60)
        let domains = try routedProfile(dnsDomains: "\(long), example.com, example.edu")
        #expect(domains.dnsDomainsList(limit: 2) == "…" + String(long.suffix(39)) + ", example.com (+1 more)")
        #expect(plainProfile.routesList(limit: 4) == nil)
        #expect(plainProfile.dnsDomainsList(limit: 4) == nil)
        #expect(domains.routesList(limit: 4) == nil)
        #expect(three.dnsDomainsList(limit: 4) == nil)
    }

    /// A long domain keeps its end, the zone that matches, where a lookalike would differ: a
    /// padded name can't pass for the start it copies.
    @Test func longDNSDomainShowsItsEnd() throws {
        let padded = "corp.example.edu." + String(repeating: "a", count: 30) + ".example.com"
        let shown = try #require(try routedProfile(dnsDomains: padded).dnsDomainsList(limit: 1))
        #expect(shown.hasPrefix("…") && shown.hasSuffix(".example.com"))
        #expect(!shown.contains("corp.example.edu"))
        #expect(shown.count <= 40)
    }

    /// The canonical text can be longer than the input ("/128" added, ", " for ","): a profile
    /// whose canonical text is over 16 KB is refused, so every accepted one writes out and reads
    /// back.
    @Test func canonicalTextStaysWithinTheSizeLimit() throws {
        func text(_ count: Int) -> String {
            routedServer + "Routes = " + (1...count).map { "2001:db8::\(String($0, radix: 16))" }.joined(separator: ",") + "\n"
        }
        #expect(text(874).utf8.count < OpenConnectFile.maxBytes)
        let refused = OpenConnectFile.parse(text(874))
        #expect(refused.profile == nil)
        #expect(refused.errors.map(\.line) == [3])
        #expect(refused.errors.first?.message == "Routes makes the profile longer than 16 KB once written out: list fewer networks")
        let accepted = try #require(OpenConnectFile.parse(text(873)).profile)
        let canonical = OpenConnectFile.serialize(accepted)
        #expect(canonical.utf8.count > text(873).utf8.count)
        #expect(canonical.utf8.count <= OpenConnectFile.maxBytes)
        #expect(OpenConnectFile.parse(canonical).profile == accepted)
    }

    /// The size error names only the keys the profile sets.
    @Test func sizeErrorNamesTheKeysThatAreSet() throws {
        // 64 domains of 253 characters, joined with ",": the canonical ", " adds 63 bytes.
        let domains = (0..<64).map { i in
            ["\(i)" + String(repeating: "a", count: 63 - "\(i)".count), String(repeating: "b", count: 63),
             String(repeating: "c", count: 63), String(repeating: "d", count: 61)].joined(separator: ".")
        }
        let dnsOnly = routedServer + "UserAgent = \(String(repeating: "x", count: 40))\nDNSDomains = \(domains.joined(separator: ","))\n"
        #expect(dnsOnly.utf8.count <= OpenConnectFile.maxBytes)
        let dnsRefused = OpenConnectFile.parse(dnsOnly)
        #expect(dnsRefused.profile == nil)
        #expect(dnsRefused.errors.map(\.line) == [4])
        #expect(dnsRefused.errors.first?.message == "DNSDomains makes the profile longer than 16 KB once written out: list fewer domains")

        let routes = (1...874).map { "2001:db8::\(String($0, radix: 16))" }.joined(separator: ",")
        let both = OpenConnectFile.parse(routedServer + "Routes = \(routes)\nDNSDomains = example.edu\n")
        #expect(both.profile == nil)
        #expect(both.errors.first?.message == "Routes and DNSDomains make the profile longer than 16 KB once written out: list fewer networks or domains")
    }

    /// The keys reach the extension in the profile text it already gets (no providerConfiguration
    /// key): a profile as large as accepted crosses the provider-message hand-off intact, though
    /// JSON escapes every "/" in it.
    @Test func routedProfileCrossesTheHandOff() throws {
        let routes = (1...872).map { "2001:db8::\(String($0, radix: 16))" }.joined(separator: ",")
        let p = try routedProfile(routes: routes, dnsDomains: "example.edu")
        #expect(OpenConnectFile.serialize(p).utf8.count > OpenConnectFile.maxBytes - 32)
        let nonce = try #require(StartNonce.generate())
        var session = AnyConnectSession(cookie: "ABC", host: "vpn.example.edu", port: 443, address: "192.0.2.1",
                                        serverCertificateSHA256: String(repeating: "a", count: 64))
        session.startNonce = nonce
        let id = UUID().uuidString, revision = UUID().uuidString
        let message = try #require(ProviderHandOff(id: id, revision: revision, profile: OpenConnectFile.serialize(p), session: session).message())
        let back = try #require(ProviderHandOff.parse(message))
        #expect(back.refusal(waiting: true, tunnelID: id, revision: revision, nonce: nonce) == nil)
        #expect(OpenConnectFile.parse(back.profile).profile == p)
    }
}

@Suite struct OpenConnectRoutingOverrideTests {
    @Test func applyingAProfileWithoutRoutingKeysChangesNothing() throws {
        let info = gateway(ipv6: true, includes: ["198.51.100.0/24"], excludes: ["198.51.100.128/25"], dns: ["198.51.100.53"], splitDNS: ["example.com"])
        #expect(info.applying(profile: plainProfile) == info)
        #expect(try routedPlan(info, plainProfile) == OpenConnectNetworkPlan.make(info))
        let full = gateway(dns: ["198.51.100.53"], splitDNS: ["example.com"])
        #expect(full.applying(profile: plainProfile) == full)
    }

    @Test func routesReplaceGatewayIncludesAndExcludes() throws {
        var info = gateway(includes: ["198.51.100.0/24"], excludes: ["203.0.113.0/24"])
        info.routesTruncated = true
        let applied = info.applying(profile: try routedProfile(routes: "192.0.2.0/24"))
        #expect(applied.routesFromProfile)
        #expect(applied.splitIncludes == ["192.0.2.0/24"])
        #expect(applied.splitExcludes.isEmpty && !applied.routesTruncated)
        let plan = try OpenConnectNetworkPlan.make(applied)
        #expect(routeTexts(plan.ipv4Included) == ["192.0.2.0/24"])
        #expect(plan.ipv4Excluded.isEmpty)
        #expect(plan.dropped.isEmpty)
        #expect(plan.ipv4Address == .init(address: "203.0.113.5", mask: "255.255.255.0", prefixLength: 24))
    }

    /// Without DNSDomains, Routes never narrows DNS: on the gateway's full tunnel every lookup
    /// goes to the tunnel's DNS today, and still does once Routes makes it split.
    @Test func gatewayFullTunnelMadeSplitKeepsAllLookupsInTheTunnel() throws {
        let info = gateway(dns: ["198.51.100.53"], splitDNS: ["example.com"])
        #expect(try OpenConnectNetworkPlan.make(info).matchDomains == nil)
        let plan = try routedPlan(info, routedProfile(routes: "192.0.2.0/24"))
        #expect(!plan.isFullTunnelIPv4 && !plan.isFullTunnelIPv6 && !plan.blockedIPv6)
        #expect(plan.matchDomains == nil)
    }

    @Test func gatewaySplitTunnelKeepsItsSplitDNSWithProfileRoutes() throws {
        let info = gateway(includes: ["198.51.100.0/24"], dns: ["198.51.100.53"], splitDNS: ["example.com"])
        #expect(try OpenConnectNetworkPlan.make(info).matchDomains == ["example.com"])
        #expect(try routedPlan(info, routedProfile(routes: "192.0.2.0/24")).matchDomains == ["example.com"])
    }

    /// Agreed point 5: an IPv4-only list keeps IPv6 outside, even when the gateway assigns IPv6
    /// (and pushes a full tunnel). The gateway's IPv6 address stays.
    @Test func ipv4OnlyRoutesKeepIPv6OutsideTheTunnel() throws {
        let plan = try routedPlan(gateway(ipv6: true), routedProfile(routes: "192.0.2.0/24"))
        #expect(plan.ipv6Address == .init(address: "2001:db8:5::5", mask: "64", prefixLength: 64))
        #expect(plan.ipv6Included.isEmpty)
        #expect(routeTexts(plan.ipv4Included) == ["192.0.2.0/24"])
        #expect(!plan.isFullTunnelIPv6 && !plan.isFullTunnelIPv4)
        #expect(!plan.blockedIPv6 && !plan.blockedIPv4)
        let split = try routedPlan(gateway(ipv6: true, dns: ["198.51.100.53"]), routedProfile(routes: "192.0.2.0/24", dnsDomains: "example.edu"))
        #expect(split.matchDomains == ["example.edu"])
    }

    @Test func ipv6DNSServerStaysReachableThroughTheTunnel() throws {
        let plan = try routedPlan(gateway(ipv6: true, dns: ["2001:db8:5::53"]), routedProfile(routes: "192.0.2.0/24"))
        #expect(plan.dnsServers == ["2001:db8:5::53"])
        #expect(routeTexts(plan.ipv6Included) == ["2001:db8:5::53/128"])
        #expect(!plan.isFullTunnelIPv6)
    }

    @Test func ipv6OnlyRoutesKeepIPv4Outside() throws {
        let plan = try routedPlan(gateway(ipv6: true, dns: ["198.51.100.53"]), routedProfile(routes: "2001:db8::/32"))
        #expect(plan.ipv4Address?.address == "203.0.113.5")
        #expect(routeTexts(plan.ipv4Included) == ["198.51.100.53/32"])
        #expect(routeTexts(plan.ipv6Included) == ["2001:db8::/32"])
        #expect(!plan.isFullTunnelIPv4 && !plan.isFullTunnelIPv6)
        #expect(!plan.blockedIPv4 && !plan.blockedIPv6)
    }

    /// A family the profile routes but the gateway gave no address is blocked behind the
    /// placeholder, never left outside the tunnel.
    @Test func profileFamilyWithoutGatewayAddressIsBlocked() throws {
        let plan = try routedPlan(gateway(dns: ["198.51.100.53", "2001:db8:5::53"]), routedProfile(routes: "192.0.2.0/24, 2001:db8::/32"))
        #expect(plan.blockedIPv6)
        // Only the listed IPv6 networks are held; other IPv6 leaves outside (agreed point 5).
        #expect(!plan.blocksAllIPv6)
        #expect(plan.ipv6Address?.address == OpenConnectNetworkPlan.placeholderIPv6)
        #expect(routeTexts(plan.ipv6Included) == ["2001:db8::/32"])
        #expect(plan.dnsServers == ["198.51.100.53"])
        #expect(routeTexts(plan.ipv4Included) == ["192.0.2.0/24", "198.51.100.53/32"])
        #expect(!plan.isFullTunnelIPv4 && !plan.blockedIPv4)
        let mirror = try routedPlan(gateway(ipv4: false, ipv6: true), routedProfile(routes: "192.0.2.0/24"))
        #expect(mirror.blockedIPv4)
        #expect(mirror.ipv4Address?.address == OpenConnectNetworkPlan.placeholderIPv4)
        #expect(routeTexts(mirror.ipv4Included) == ["192.0.2.0/24"])
        #expect(mirror.ipv6Included.isEmpty)
        #expect(!mirror.isFullTunnelIPv6 && !mirror.blockedIPv6)
    }

    @Test func dnsServersOutsideProfileRoutesGoThroughTheTunnel() throws {
        let plan = try routedPlan(gateway(dns: ["198.51.100.53"]), routedProfile(routes: "192.0.2.0/24"))
        #expect(routeTexts(plan.ipv4Included) == ["192.0.2.0/24", "198.51.100.53/32"])
    }

    @Test func fullProfileRoutesKeepLeakProtection() throws {
        let p = try routedProfile(routes: "0.0.0.0/1, 128.0.0.0/1")
        let v4 = try routedPlan(gateway(), p)
        #expect(v4.isFullTunnelIPv4 && v4.blockedIPv6 && v4.blocksAllIPv6)
        #expect(routeTexts(v4.ipv6Included) == ["::/0"])
        let both = try routedPlan(gateway(ipv6: true), p)
        #expect(routeTexts(both.ipv6Included) == ["::/0"])
        #expect(!both.blockedIPv6 && !both.blocksAllIPv6)
        #expect(both.ipv6Address?.address == "2001:db8:5::5")
        // The gateway's own full tunnel without IPv6, as before.
        #expect(try OpenConnectNetworkPlan.make(gateway()).blocksAllIPv6)
    }

    /// A list covering all IPv6 on a gateway without IPv6 is a full tunnel: the existing
    /// cross-family rule takes IPv4 in whole, not just the listed IPv4.
    @Test func fullIPv6ProfileRoutesForceIPv4IntoTheTunnel() throws {
        let plan = try routedPlan(gateway(), routedProfile(routes: "192.0.2.0/24, ::/0"))
        #expect(plan.blockedIPv6)
        #expect(plan.isFullTunnelIPv4)
        #expect(routeTexts(plan.ipv4Included) == ["0.0.0.0/0"])
    }

    @Test func reconnectWithoutIPv6BlocksTheProfileIPv6Networks() throws {
        let p = try routedProfile(routes: "192.0.2.0/24, 2001:db8::/32")
        let first = try routedPlan(gateway(ipv6: true), p)
        #expect(!first.blockedIPv6)
        #expect(routeTexts(first.ipv6Included) == ["2001:db8::/32"])
        #expect(first.ipv6Address?.address == "2001:db8:5::5")
        let reconnected = try routedPlan(gateway(), p)
        #expect(reconnected.blockedIPv6)
        #expect(reconnected.ipv6Address?.address == OpenConnectNetworkPlan.placeholderIPv6)
        #expect(routeTexts(reconnected.ipv6Included) == ["2001:db8::/32"])
        #expect(first.notes(for: p) != reconnected.notes(for: p))
        #expect(!first.notes(for: p).contains { $0.contains("blocked") })
        #expect(reconnected.notes(for: p).contains { $0.contains("IPv6 networks are blocked") })
    }

    @Test func ipv6OnlyRoutesWithDNSDomainsUseAnIPv4DNSServer() throws {
        let p = try routedProfile(routes: "2001:db8::/32", dnsDomains: "example.edu")
        let plan = try routedPlan(gateway(ipv6: true, dns: ["198.51.100.53"]), p)
        #expect(plan.dnsServers == ["198.51.100.53"])
        #expect(routeTexts(plan.ipv4Included) == ["198.51.100.53/32"])
        #expect(plan.matchDomains == ["example.edu"])
        #expect(!plan.isFullTunnelIPv4 && !plan.isFullTunnelIPv6)
        // An IPv4 DNS server on an IPv6-only tunnel isn't carried: with DNSDomains, refused (16c M4).
        #expect(throws: OpenConnectNetworkPlan.Failure.self) {
            try routedPlan(gateway(ipv4: false, ipv6: true, dns: ["198.51.100.53"]), p)
        }
    }

    @Test func dnsDomainsReplaceGatewaySplitDNS() throws {
        var info = gateway(includes: ["198.51.100.0/24"], dns: ["198.51.100.53"], splitDNS: ["example.com"])
        info.splitDNSTruncated = true
        let plan = try routedPlan(info, routedProfile(routes: "192.0.2.0/24", dnsDomains: "example.edu"))
        #expect(plan.matchDomains == ["example.edu"])
        #expect(plan.dropped.isEmpty)
    }

    @Test func dnsDomainsAloneKeepGatewayRoutes() throws {
        let info = gateway(includes: ["198.51.100.0/24"], excludes: ["198.51.100.128/25"], dns: ["198.51.100.53"], splitDNS: ["example.com"])
        let applied = info.applying(profile: try routedProfile(dnsDomains: "example.edu"))
        #expect(!applied.routesFromProfile)
        #expect(applied.splitIncludes == info.splitIncludes && applied.splitExcludes == info.splitExcludes)
        let plan = try OpenConnectNetworkPlan.make(applied)
        let gatewayPlan = try OpenConnectNetworkPlan.make(info)
        #expect(plan.ipv4Included == gatewayPlan.ipv4Included && plan.ipv4Excluded == gatewayPlan.ipv4Excluded)
        #expect(plan.matchDomains == ["example.edu"])
    }

    @Test func dnsDomainsHaveNoEffectOnFullTunnel() throws {
        let p = try routedProfile(dnsDomains: "example.edu")
        let plan = try routedPlan(gateway(dns: ["198.51.100.53"]), p)
        #expect(plan.isFullTunnelIPv4)
        #expect(plan.matchDomains == nil)
        #expect(plan.notes(for: p) == ["DNSDomains has no effect on a full tunnel: the VPN's DNS servers answer every lookup"])
    }

    /// Every reconnect's fresh gateway settings get the same override, and applying it again
    /// changes nothing.
    @Test func reconnectGetsTheSameOverride() throws {
        let p = try routedProfile(routes: "192.0.2.0/24, 2001:db8::/32", dnsDomains: "example.edu")
        let first = gateway(ipv6: true, includes: ["198.51.100.0/24"], excludes: ["198.51.100.128/25"], splitDNS: ["example.com"])
        let second = gateway(ipv6: true, includes: ["203.0.113.0/24", "2001:db8:7::/48"], excludes: ["192.0.2.0/25"])
        let a = first.applying(profile: p), b = second.applying(profile: p)
        #expect(a.splitIncludes == ["192.0.2.0/24", "2001:db8::/32"])
        #expect(a.splitIncludes == b.splitIncludes && a.splitExcludes == b.splitExcludes && a.splitDNS == b.splitDNS)
        #expect(try OpenConnectNetworkPlan.make(a) == OpenConnectNetworkPlan.make(b))
        #expect(a.applying(profile: p) == a)
        let routesOnly = try routedProfile(routes: "192.0.2.0/24")
        for info in [first, gateway(splitDNS: ["example.com"])] {
            let once = info.applying(profile: routesOnly)
            #expect(once.applying(profile: routesOnly) == once)
        }
    }

    // make(_:profile:) is what the extension calls on connect and on every reconnect.

    @Test func planForAProfileUsesItsRoutes() throws {
        let info = gateway(includes: ["198.51.100.0/24"], excludes: ["198.51.100.128/25"], dns: ["198.51.100.53"], splitDNS: ["example.com"])
        let p = try routedProfile(routes: "192.0.2.0/24", dnsDomains: "example.edu")
        let plan = try OpenConnectNetworkPlan.make(info, profile: p)
        #expect(routeTexts(plan.ipv4Included) == ["192.0.2.0/24", "198.51.100.53/32"])
        #expect(plan.ipv4Excluded.isEmpty)
        #expect(plan.matchDomains == ["example.edu"])
        #expect(try plan != OpenConnectNetworkPlan.make(info))
    }

    @Test func planForAProfileWithoutRoutingKeysIsTheGatewaysPlan() throws {
        for info in [gateway(includes: ["198.51.100.0/24"], excludes: ["198.51.100.128/25"], dns: ["198.51.100.53"], splitDNS: ["example.com"]),
                     gateway(ipv6: true, dns: ["198.51.100.53"], splitDNS: ["example.com"]),
                     gateway(ipv4: false, ipv6: true, includes: ["2001:db8::/32"])] {
            #expect(try OpenConnectNetworkPlan.make(info, profile: plainProfile) == OpenConnectNetworkPlan.make(info))
        }
    }

    /// A reconnect's settings with other gateway routes still get the profile's.
    @Test func planForAReconnectKeepsTheProfileRoutes() throws {
        let p = try routedProfile(routes: "192.0.2.0/24")
        let connected = try OpenConnectNetworkPlan.make(gateway(includes: ["198.51.100.0/24"]), profile: p)
        let reconnect = gateway(ipv6: true, includes: ["203.0.113.0/24", "2001:db8:7::/48"], excludes: ["192.0.2.0/25"])
        let reconnected = try OpenConnectNetworkPlan.make(reconnect, profile: p)
        #expect(routeTexts(connected.ipv4Included) == ["192.0.2.0/24"])
        #expect(routeTexts(reconnected.ipv4Included) == ["192.0.2.0/24"])
        #expect(reconnected.ipv4Excluded.isEmpty && reconnected.ipv6Included.isEmpty)
        #expect(try routeTexts(OpenConnectNetworkPlan.make(reconnect).ipv4Included) == ["203.0.113.0/24"])
    }

    @Test func routesFromProfileDefaultsOff() throws {
        #expect(!OpenConnectIPInfo().routesFromProfile)
        // vpnc-script's rule is unchanged for the gateway: no IPv6 includes means all of IPv6.
        let plan = try OpenConnectNetworkPlan.make(gateway(ipv6: true))
        #expect(routeTexts(plan.ipv6Included) == ["::/0"])
        #expect(routeTexts(plan.ipv4Included) == ["0.0.0.0/0"])
    }

    /// Without the profile's Routes, a gateway's includes for a family it gave no address change
    /// nothing, as before (issue #5 is opt-in): no blocking, no placeholder.
    @Test func gatewayRoutesForAFamilyWithoutAnAddressAreUnchanged() throws {
        let v4 = try OpenConnectNetworkPlan.make(gateway(includes: ["198.51.100.0/24", "2001:db8::/32"]))
        #expect(!v4.blockedIPv6 && v4.ipv6Address == nil && v4.ipv6Included.isEmpty)
        #expect(routeTexts(v4.ipv4Included) == ["198.51.100.0/24"])
        let v6 = try OpenConnectNetworkPlan.make(gateway(ipv4: false, ipv6: true, includes: ["192.0.2.0/24", "2001:db8::/32"]))
        #expect(!v6.blockedIPv4 && v6.ipv4Address == nil && v6.ipv4Included.isEmpty)
        #expect(routeTexts(v6.ipv6Included) == ["2001:db8::/32"])
    }

    @Test func notesDescribeTheProfileRouting() throws {
        let p = try routedProfile(routes: "192.0.2.0/24, 2001:db8::/32")
        let notes = try routedPlan(gateway(), p).notes(for: p)
        #expect(notes.first == "Routes from the profile (2 networks); the gateway's routes are ignored")
        #expect(notes.contains("The gateway assigned no IPv6 address: the profile's IPv6 networks are blocked while connected"))
        // DNSDomains without a DNS server the tunnel carries: refused, never looked up outside (16c M4).
        let withDomains = try routedProfile(routes: "192.0.2.0/24, 2001:db8::/32", dnsDomains: "example.edu")
        #expect(throws: OpenConnectNetworkPlan.Failure(description: OpenConnectProfile.dnsDomainsWithoutServersMessage)) {
            try routedPlan(gateway(), withDomains)
        }
        let full = try routedProfile(routes: "0.0.0.0/1, 128.0.0.0/1", dnsDomains: "example.edu")
        #expect(try routedPlan(gateway(dns: ["198.51.100.53"]), full).notes(for: full).contains { $0.contains("full tunnel") })
        // Search domains outside DNSDomains are left out (16b), and the Log tab says so.
        let search = gateway(dns: ["198.51.100.53"], domain: "example.com")
        let narrow = try routedProfile(routes: "192.0.2.0/24", dnsDomains: "example.edu")
        let narrowNotes = try routedPlan(search, narrow).notes(for: narrow)
        #expect(narrowNotes == [
            "Routes from the profile (1 network); the gateway's routes are ignored",
            "Split DNS from the profile (1 domain)",
            "1 search domain from the gateway is outside DNSDomains and left out, so short names aren't completed with it into lookups outside the VPN",
        ])
        let covering = try routedProfile(routes: "192.0.2.0/24", dnsDomains: "example.com, example.edu")
        #expect(try !routedPlan(search, covering).notes(for: covering).contains { $0.contains("search domain") })
        let subdomain = gateway(dns: ["198.51.100.53"], domain: "staff.example.edu")
        #expect(try !routedPlan(subdomain, narrow).notes(for: narrow).contains { $0.contains("search domain") })
        #expect(try routedPlan(search, plainProfile).notes(for: plainProfile).isEmpty)
    }
}

@Suite struct OpenConnectProfileReviewTests {
    @Test func noFindingsWithoutRoutingKeys() {
        #expect(ConfigReview.review(profile: plainProfile).isEmpty)
    }

    @Test func routesSayTheKillSwitchCantBeOnAndWhy() throws {
        let findings = ConfigReview.review(profile: try routedProfile(routes: "192.0.2.0/24, 2001:db8::/32"))
        #expect(findings.map(\.code) == ["profile-routes", "routes-local-override", "kill-switch-unavailable", "routes-without-dns-domains"])
        #expect(findings.allSatisfy { $0.level == .warning })
        #expect(findings.first?.message == "Routes replaces the gateway's routes: only the listed networks go through the VPN, and other traffic leaves without it")
        let killSwitch = try #require(findings.first { $0.code == "kill-switch-unavailable" })
        #expect(killSwitch.message == OpenConnectProfile.killSwitchConflict)
        #expect(killSwitch.message.contains("can't be on") && killSwitch.message.contains("Routes or DNSDomains"))
        #expect(findings[1].message.contains("TunnelVision"))
        // The reason alone: a new profile's kill switch is already off, so no "turn it off".
        #expect(!killSwitch.message.contains("Turn the kill switch off"))
    }

    /// Covering prefixes from 0.0.0.0, 128.0.0.0 or :: only: they name no organization's network.
    @Test(arguments: [
        ("0.0.0.0/1", true), ("0.0.0.0/7", true), ("8.0.0.0/8", false), ("198.51.100.0/24", false),
        ("2001:db8::/32", false), ("::/15", true), ("::/16", false),
    ])
    func wideRoutesWarn(route: String, wide: Bool) throws {
        let findings = ConfigReview.review(profile: try routedProfile(routes: route))
        let finding = findings.first { $0.code == "wide-route" }
        #expect((finding != nil) == wide)
        if wide { #expect(finding?.level == .warning) }
        if route == "0.0.0.0/1" {
            #expect(finding?.message == "Routes entry 0.0.0.0/1 is very wide (/1): check that this much traffic should go through the VPN")
        }
    }

    @Test func fullTunnelRoutesWarn() throws {
        let findings = ConfigReview.review(profile: try routedProfile(routes: "0.0.0.0/1, 128.0.0.0/1"))
        let full = try #require(findings.first { $0.code == "full-tunnel-routes" })
        #expect(full.level == .risk)  // `wombat check --strict` fails on it (round 16)
        #expect(findings.first == full)
        #expect(findings.contains { $0.code == "routes-local-override" })  // half of IPv4 is still outside (16c M3)
        #expect(full.message.contains("all of IPv4") && full.message.contains("IPv6 goes into the VPN too"))
        #expect(!findings.contains { $0.code == "family-outside" })
        let routes = try #require(findings.first { $0.code == "profile-routes" })
        #expect(!routes.message.contains("other traffic leaves"))
        // An IPv6 full list names IPv4 as the forced family; with both families full, neither.
        let v6 = ConfigReview.review(profile: try routedProfile(routes: "192.0.2.0/24, ::/0"))
        #expect(v6.first { $0.code == "full-tunnel-routes" }?.message.contains("IPv4 goes into the VPN too") == true)
        let both = ConfigReview.review(profile: try routedProfile(routes: "0.0.0.0/0, ::/0"))
        let bothFull = try #require(both.first { $0.code == "full-tunnel-routes" })
        #expect(bothFull.message.hasPrefix("Routes covers all of IPv4 and all of internet IPv6: a full tunnel. "))
    }

    @Test func singleFamilyRoutesWarnTheOtherFamilyIsOutside() throws {
        let v4 = ConfigReview.review(profile: try routedProfile(routes: "192.0.2.0/24"))
        let outside = try #require(v4.first { $0.code == "family-outside" })
        #expect(outside.level == .warning)
        #expect(outside.message.contains("IPv6") && outside.message.contains("internal hosts"))
        let v6 = ConfigReview.review(profile: try routedProfile(routes: "2001:db8::/32"))
        #expect(v6.first { $0.code == "family-outside" }?.message.hasPrefix("Routes lists no IPv4 network") == true)
        let both = ConfigReview.review(profile: try routedProfile(routes: "192.0.2.0/24, 2001:db8::/32"))
        #expect(!both.contains { $0.code == "family-outside" })
    }

    @Test func dnsDomainsWarnAndAreIgnoredOnFullTunnelRoutes() throws {
        let alone = ConfigReview.review(profile: try routedProfile(dnsDomains: "example.edu"))
        // DNSDomains alone refuses the kill switch too (round 16, Fable M1).
        #expect(alone.map(\.code) == ["kill-switch-unavailable", "profile-dns-domains"])
        #expect(alone.allSatisfy { $0.level == .warning })
        #expect(alone.last?.message.contains("other names are looked up outside the VPN") == true)
        let split = ConfigReview.review(profile: try routedProfile(routes: "192.0.2.0/24", dnsDomains: "example.edu"))
        #expect(split.contains { $0.code == "profile-dns-domains" })
        #expect(!split.contains { $0.code == "dns-domains-ignored" })
        let full = ConfigReview.review(profile: try routedProfile(routes: "0.0.0.0/1, 128.0.0.0/1", dnsDomains: "example.edu"))
        let ignored = try #require(full.first { $0.code == "dns-domains-ignored" })
        #expect(ignored.level == .info)
        #expect(full.last == ignored)  // after the warnings
        // The review and the Log tab word it the same way.
        #expect(ignored.message == "DNSDomains has no effect on a full tunnel: the VPN's DNS servers answer every lookup")
    }

    @Test func linkLocalRoutesAndSharedSuffixesWarn() throws {
        let link = ConfigReview.review(profile: try routedProfile(routes: "169.254.0.0/16, 192.0.2.0/24"))
        #expect(link.contains { $0.code == "link-local-route" && $0.level == .warning })
        for domain in ["co.uk", "github.io", "in-addr.arpa", "home.arpa", "local"] {
            let found = ConfigReview.review(profile: try routedProfile(dnsDomains: domain))
            #expect(found.contains { $0.code == "wide-dns-domain" }, "\(domain)")
        }
        #expect(!ConfigReview.review(profile: try routedProfile(dnsDomains: "example.edu")).contains { $0.code == "wide-dns-domain" })
    }

    /// The profile's DNSDomains only route lookups; the gateway's split DNS keeps today's behavior.
    @Test func profileDNSDomainsAreMatchOnly() throws {
        var info = OpenConnectIPInfo()
        info.address = "10.1.2.3"; info.netmask = "255.255.255.0"; info.dns = ["10.1.0.53"]
        info.splitIncludes = ["10.0.0.0/255.0.0.0"]; info.splitDNS = ["corp.example"]
        #expect(try OpenConnectNetworkPlan.make(info).matchDomainsNoSearch == false)
        let plan = try OpenConnectNetworkPlan.make(info, profile: try routedProfile(dnsDomains: "example.edu"))
        #expect(plan.matchDomains == ["example.edu"])
        #expect(plan.matchDomainsNoSearch)
    }

    /// 16b: the gateway's search domains outside the profile's DNSDomains are left out, and its
    /// DNS servers in reserved space get no host route.
    @Test func searchDomainsOutsideDNSDomainsAndReservedDNSServersAreLeftOut() throws {
        var info = OpenConnectIPInfo()
        info.address = "10.1.2.3"; info.netmask = "255.255.255.0"
        info.dns = ["10.1.0.53", "127.0.0.1", "224.0.0.251", "255.255.255.255"]
        info.domain = "corp.example.edu other.example"
        info.splitIncludes = ["10.0.0.0/255.0.0.0"]
        let plan = try OpenConnectNetworkPlan.make(info, profile: try routedProfile(dnsDomains: "example.edu"))
        #expect(plan.searchDomains == ["corp.example.edu"])
        #expect(plan.searchDomainsLeftOut == 1)
        #expect(plan.dnsServers == ["10.1.0.53"])
        #expect(routeTexts(plan.ipv4Included).allSatisfy { !$0.hasPrefix("127.") && !$0.hasPrefix("224.") && !$0.hasPrefix("255.") })
        let gatewayOnly = try OpenConnectNetworkPlan.make(info)
        #expect(gatewayOnly.searchDomains == ["corp.example.edu", "other.example"])  // unchanged without the profile's keys
        #expect(gatewayOnly.dnsServers == ["10.1.0.53"])
    }

    @Test func wideRouteFindingsAreCapped() throws {
        let routes = (1...5).flatMap { ["0.0.0.0/\($0)", "128.0.0.0/\($0)"] }.joined(separator: ", ")
        let wide = ConfigReview.review(profile: try routedProfile(routes: routes)).filter { $0.code == "wide-route" }
        #expect(wide.filter { $0.message.hasPrefix("Routes entry") }.count == ConfigReview.maxPerCode)
        #expect(wide.last?.message == "…and 5 more like this")
    }

    /// The one rule every kill-switch path applies.
    @Test(arguments: [
        ("192.0.2.0/24", nil, true, true),
        ("192.0.2.0/24", "example.edu", true, true),
        ("192.0.2.0/24", nil, false, false),
        (nil, "example.edu", true, true),
        (nil, "example.edu", false, false),
        (nil, nil, true, false),
        (nil, nil, false, false),
    ] as [(String?, String?, Bool, Bool)])
    func killSwitchRefusal(routes: String?, dnsDomains: String?, killSwitch: Bool, refused: Bool) throws {
        let p = try routedProfile(routes: routes, dnsDomains: dnsDomains)
        #expect(p.killSwitchRefusal(killSwitch: killSwitch) == (refused ? OpenConnectProfile.killSwitchRefusalMessage : nil))
        #expect(p.refusesKillSwitch == (routes != nil || dnsDomains != nil))
    }

    /// A refusal answers someone who has the kill switch on, or asks for it: the reason, then what
    /// to do about it.
    @Test func killSwitchRefusalSaysWhyAndWhatToDo() {
        let message = OpenConnectProfile.killSwitchRefusalMessage
        #expect(message.hasPrefix(OpenConnectProfile.killSwitchConflict + " "))
        #expect(message.hasSuffix("Turn the kill switch off to use them, or remove Routes and DNSDomains to use the kill switch."))
    }

    /// Routes without DNSDomains: lookups follow the gateway's split DNS, or all go to the VPN's
    /// DNS servers, and those are reached through the VPN even outside Routes. Said before the
    /// user decides, like the other routing warnings.
    @Test func routesWithoutDNSDomainsSayWhereLookupsGo() throws {
        let p = try routedProfile(routes: "192.0.2.0/24, 2001:db8::/32")
        let finding = try #require(ConfigReview.review(profile: p).first { $0.code == "routes-without-dns-domains" })
        #expect(finding.level == .warning)
        #expect(finding.message == "Without DNSDomains, every lookup goes through the VPN to its DNS servers, even ones outside Routes, unless the gateway's split tunnel has split DNS")
        // Whole, not cut at the approval's 150 characters.
        #expect(p.routingApprovalLines(budget: 1000).contains("⚠︎ " + finding.message))
        // Not with DNSDomains, on a full-tunnel list (the VPN's DNS answers every lookup), or without Routes.
        for other in [try routedProfile(routes: "192.0.2.0/24", dnsDomains: "example.edu"), try routedProfile(routes: "0.0.0.0/1, 128.0.0.0/1"),
                      try routedProfile(dnsDomains: "example.edu"), plainProfile] {
            #expect(!ConfigReview.review(profile: other).contains { $0.code == "routes-without-dns-domains" })
        }
    }

    @Test func topLevelDNSDomainWarns() throws {
        let findings = ConfigReview.review(profile: try routedProfile(dnsDomains: "example, example.edu"))
        #expect(findings.filter { $0.code == "wide-dns-domain" }.map(\.message)
            == ["DNSDomains entry example is a top-level domain: every lookup under .example goes to the VPN's DNS servers"])
    }

    @Test func approvalLinesForAPlainProfileAreEmpty() {
        #expect(plainProfile.routingApprovalLines(budget: 500) == [])
    }

    /// Widest first, so eight narrow entries can't push a wide one out of the dialog.
    @Test func approvalLinesShowWideRoutesFirst() throws {
        let subnets = ["192.0.2", "198.51.100"].flatMap { net in [0, 64, 128, 192].map { "\(net).\($0)/26" } }
        let lines = try routedProfile(routes: (subnets + ["0.0.0.0/2"]).joined(separator: ", ")).routingApprovalLines(budget: 700)
        let first = try #require(lines.first)
        #expect(first.contains("only 0.0.0.0/2, 192.0.2.0/26"))
        #expect(first.contains("other traffic leaves without it"))
        #expect(first.contains("the kill switch can't be on"))
        #expect(lines.dropFirst().contains { $0.contains("Routes entry 0.0.0.0/2 is very wide") })
    }

    @Test func approvalLinesSayFullTunnelInsteadOfOtherTrafficLeaves() throws {
        let lines = try routedProfile(routes: "0.0.0.0/1, 128.0.0.0/1").routingApprovalLines(budget: 700)
        #expect(lines.first?.hasPrefix("⚠︎ Its Routes sends all of IPv4 through the VPN, a full tunnel") == true)
        #expect(!lines.contains { $0.contains("other traffic leaves") })
    }

    /// The dialog's text stays inside its budget, whatever the profile.
    @Test(arguments: [150, 400, 700])
    func approvalLinesStayWithinTheBudget(budget: Int) throws {
        let routes = (1...2048).map { IPAddressRange("2001:db8::\(String($0, radix: 16))")! }
        let domains = (0..<64).map { i in
            String(repeating: "a", count: 63 - String(i).count) + "\(i)." + String(repeating: "b", count: 63) + "."
                + String(repeating: "c", count: 63) + "." + String(repeating: "d", count: 61)
        }
        #expect(domains.allSatisfy { $0.count == 253 && OpenConnectNetworkPlan.validDomain($0) == $0 })
        let p = OpenConnectProfile(server: URL(string: "https://vpn.example.edu/")!, routes: routes, dnsDomains: domains)
        let lines = p.routingApprovalLines(budget: budget)
        let first = try #require(lines.first)
        #expect(first.count <= 400)
        #expect(lines.joined(separator: "\n").count <= max(budget, first.count))
        if budget == 150 {
            #expect(first.contains("its own 2048 networks"))
        } else {
            #expect(first.contains("only 2001:db8::1/128, "))
            #expect(lines.count > 1)
        }
        if budget == 700 {
            #expect(lines.contains { $0.hasPrefix("⚠︎ On a split tunnel only lookups for ") })
            #expect(lines.contains { $0.contains("Routes lists no IPv4 network") })
        }
    }
}

@Suite struct OpenConnectStatusProfileTests {
    /// What the extension's status() fills in before recordProfile.
    func gatewayStatus(_ plan: OpenConnectNetworkPlan) -> OpenConnectStatus {
        var s = OpenConnectStatus()
        s.dnsServers = plan.dnsServers
        s.fullTunnel = plan.isFullTunnelIPv4 || plan.isFullTunnelIPv6
        s.routes = (plan.ipv4Included + (plan.blockedIPv6 ? [] : plan.ipv6Included)).prefix(64).map { "\($0.address)/\($0.prefixLength)" }
        return s
    }

    @Test func decodesStatusFromAnOlderExtension() throws {
        let json = #"{"rxBytes":1,"txBytes":2,"dnsServers":["198.51.100.53"],"routes":["192.0.2.0/24"],"fullTunnel":false,"gateway":"vpn.example.edu"}"#
        let s = try JSONDecoder().decode(OpenConnectStatus.self, from: Data(json.utf8))
        #expect(s.routesFromProfile == nil)
        #expect(s.routes == ["192.0.2.0/24"])
        #expect(s.routesSummary == "192.0.2.0/24")
    }

    @Test func gatewayStatusEncodesWithoutProfileKeys() throws {
        let plain = String(decoding: try JSONEncoder().encode(OpenConnectStatus()), as: UTF8.self)
        #expect(!plain.contains("routesFromProfile"))
        #expect(!plain.contains("leakProtectionRoutes"))
        var s = OpenConnectStatus()
        s.routesFromProfile = true
        s.leakProtectionRoutes = ["::/0"]
        let data = try JSONEncoder().encode(s)
        #expect(String(decoding: data, as: UTF8.self).contains("\"routesFromProfile\":true"))
        #expect(try JSONDecoder().decode(OpenConnectStatus.self, from: data) == s)
    }

    @Test func routesSummaryNamesTheProfile() {
        // The gateway's: exactly today's `wombat show` text.
        var s = OpenConnectStatus()
        #expect(s.routesSummary == "")
        s.routes = ["192.0.2.0/24", "198.51.100.0/24"]
        #expect(s.routesSummary == "192.0.2.0/24, 198.51.100.0/24")
        s.fullTunnel = true
        #expect(s.routesSummary == "all traffic")
        s.routesFromProfile = false
        #expect(s.routesSummary == "all traffic")
        // The profile's: listed even when they count as a full tunnel, since a list the user wrote
        // can cover half a family and leave the rest outside.
        s.routesFromProfile = true
        #expect(s.routesSummary == "192.0.2.0/24, 198.51.100.0/24 (from the profile; the gateway's routes are ignored)")
        s.fullTunnel = false
        #expect(s.routesSummary == "192.0.2.0/24, 198.51.100.0/24 (from the profile; the gateway's routes are ignored)")
        s.routes = []
        #expect(s.routesSummary == "none (from the profile; the gateway's routes are ignored)")
        // Leak protection's routes are listed after the profile's, as what they are.
        s.routes = ["0.0.0.0/1", "::/0"]
        s.leakProtectionRoutes = ["::/0"]
        #expect(s.leakProtectionNote == "::/0 added to keep IPv6 inside the tunnel")
        #expect(s.routesSummary == "0.0.0.0/1 (from the profile; the gateway's routes are ignored); ::/0 added to keep IPv6 inside the tunnel")
        s.routesFromProfile = nil
        #expect(s.leakProtectionNote == nil)
        #expect(s.routesSummary == "0.0.0.0/1, ::/0")
    }

    /// 0.0.0.0/1 counts as a full IPv4 tunnel (and takes IPv6 in), but 128.0.0.0/1 still leaves
    /// outside: `wombat show` lists what the tunnel carries rather than "all traffic", and says
    /// the IPv6 is leak protection's, not the profile's.
    @Test func halfFamilyProfileRoutesAreListedNotCalledAllTraffic() throws {
        let p = try routedProfile(routes: "0.0.0.0/1")
        let plan = try routedPlan(gateway(ipv6: true), p)
        #expect(plan.isFullTunnelIPv4)
        var s = gatewayStatus(plan)
        #expect(s.fullTunnel)
        s.recordProfile(p, plan: plan)
        #expect(s.routes == ["0.0.0.0/1", "::/0"])
        #expect(s.leakProtectionRoutes == ["::/0"])
        #expect(s.routesSummary == "0.0.0.0/1 (from the profile; the gateway's routes are ignored); ::/0 added to keep IPv6 inside the tunnel")
    }

    /// Whatever family make() takes in whole for leak protection is marked as such, never as the
    /// profile's, and a family the profile lists whole is the profile's.
    @Test func leakProtectionRoutesAreNotCalledTheProfiles() throws {
        // ::/0 is a full IPv6 tunnel, so all IPv4 goes in too, in place of 192.0.2.0/24.
        let p = try routedProfile(routes: "192.0.2.0/24, ::/0")
        let plan = try routedPlan(gateway(ipv6: true), p)
        var s = gatewayStatus(plan)
        s.recordProfile(p, plan: plan)
        // 192.0.2.0/24 still goes through the VPN, inside 0.0.0.0/0, so it is listed as the profile's.
        #expect(s.routes == ["192.0.2.0/24", "::/0", "0.0.0.0/0"])
        #expect(s.leakProtectionRoutes == ["0.0.0.0/0"])
        #expect(s.routesSummary == "192.0.2.0/24, ::/0 (from the profile; the gateway's routes are ignored); 0.0.0.0/0 added to keep IPv4 inside the tunnel")

        let full = try routedProfile(routes: "0.0.0.0/0, ::/0")
        let fullPlan = try routedPlan(gateway(ipv6: true), full)
        var listed = gatewayStatus(fullPlan)
        listed.recordProfile(full, plan: fullPlan)
        #expect(listed.leakProtectionRoutes == nil)
        #expect(listed.routesSummary == "0.0.0.0/0, ::/0 (from the profile; the gateway's routes are ignored)")

        // No IPv6 address: the IPv6 is blocked, not carried, so nothing is listed for it.
        let half = try routedProfile(routes: "0.0.0.0/1")
        let blockedPlan = try routedPlan(gateway(), half)
        #expect(blockedPlan.blocksAllIPv6)
        var blocked = gatewayStatus(blockedPlan)
        blocked.recordProfile(half, plan: blockedPlan)
        #expect(blocked.leakProtectionRoutes == nil)
        #expect(blocked.routesSummary == "0.0.0.0/1 (from the profile; the gateway's routes are ignored)")
    }

    /// `wombat show` lists only the profile networks the tunnel carries: not a blocked family's,
    /// and not the host routes make() adds for DNS servers (the dns line shows those).
    @Test func recordProfileListsOnlyTheCarriedProfileNetworks() throws {
        let v4 = try routedProfile(routes: "192.0.2.0/24")
        let blocked = try routedPlan(gateway(ipv4: false, ipv6: true), v4)
        #expect(blocked.blockedIPv4)
        var s = gatewayStatus(blocked)
        #expect(s.routes.contains("192.0.2.0/24"))
        s.recordProfile(v4, plan: blocked)
        #expect(!s.routes.contains("192.0.2.0/24"))
        #expect(s.routesFromProfile == true)
        #expect(s.routesSummary == "none (from the profile; the gateway's routes are ignored)")

        let dnsPlan = try routedPlan(gateway(ipv6: true, dns: ["203.0.113.53", "2001:db8:5::53"]), v4)
        var withDNS = gatewayStatus(dnsPlan)
        #expect(withDNS.routes == ["192.0.2.0/24", "203.0.113.53/32", "2001:db8:5::53/128"])
        withDNS.recordProfile(v4, plan: dnsPlan)
        #expect(withDNS.routes == ["192.0.2.0/24"])
        #expect(withDNS.leakProtectionRoutes == nil)
        #expect(withDNS.dnsServers == ["203.0.113.53", "2001:db8:5::53"])

        let listed = try routedProfile(routes: "192.0.2.0/24, 203.0.113.53")
        let listedPlan = try routedPlan(gateway(dns: ["203.0.113.53"]), listed)
        var kept = gatewayStatus(listedPlan)
        kept.recordProfile(listed, plan: listedPlan)
        #expect(kept.routes == ["192.0.2.0/24", "203.0.113.53/32"])

        let gatewayPlan = try OpenConnectNetworkPlan.make(gateway(includes: ["198.51.100.0/24"], dns: ["203.0.113.53"]))
        var untouched = gatewayStatus(gatewayPlan)
        let before = untouched
        untouched.recordProfile(plainProfile, plan: gatewayPlan)
        #expect(untouched == before)
        #expect(untouched.routesFromProfile == nil)
    }
}
