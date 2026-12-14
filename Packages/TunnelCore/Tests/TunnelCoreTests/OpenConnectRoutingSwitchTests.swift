import Foundation
import Testing
@testable import TunnelCore

// Issue #5: a profile's own Routes and DNSDomains are an extra feature, off unless turned on in
// Settings › General. Documentation addresses and example.edu names only.

/// `routedServer` with the given Routes and DNSDomains values, parsed.
private func profile(routes: String? = nil, dnsDomains: String? = nil) throws -> OpenConnectProfile {
    var text = routedServer
    if let routes { text += "Routes = \(routes)\n" }
    if let dnsDomains { text += "DNSDomains = \(dnsDomains)\n" }
    let result = OpenConnectFile.parse(text)
    return try #require(result.profile, "\(result.diagnostics)")
}

@Suite struct OpenConnectRoutingSwitchTests {
    @Test(arguments: [
        (nil, nil, false),
        ("192.0.2.0/24", nil, true),
        (nil, "example.edu", true),
        ("192.0.2.0/24, 2001:db8::/32", "example.edu", true),
    ] as [(String?, String?, Bool)])
    func setsRoutingKeys(routes: String?, dnsDomains: String?, sets: Bool) throws {
        #expect(try profile(routes: routes, dnsDomains: dnsDomains).setsRoutingKeys == sets)
    }

    /// The one rule for every way in (import, the CLI, editor saves, duplicate, restore, connect):
    /// only a profile that sets a key is refused, and only with the switch off.
    @Test(arguments: [
        (nil, nil, false, false),
        (nil, nil, true, false),
        ("192.0.2.0/24", nil, false, true),
        ("192.0.2.0/24", nil, true, false),
        (nil, "example.edu", false, true),
        (nil, "example.edu", true, false),
        ("192.0.2.0/24", "example.edu", false, true),
        ("192.0.2.0/24", "example.edu", true, false),
    ] as [(String?, String?, Bool, Bool)])
    func profileRoutesRefusal(routes: String?, dnsDomains: String?, allowed: Bool, refused: Bool) throws {
        let p = try profile(routes: routes, dnsDomains: dnsDomains)
        #expect(p.profileRoutesRefusal(allowed: allowed) == (refused ? OpenConnectProfile.profileRoutesOffMessage : nil))
    }

    /// The switch is separate from the kill switch rule: DNSDomains alone still allows the kill
    /// switch, Routes still refuses it, whatever the switch says.
    @Test func switchLeavesTheKillSwitchRuleAlone() throws {
        #expect(try profile(dnsDomains: "example.edu").killSwitchRefusal(killSwitch: true) == nil)
        #expect(try profile(routes: "192.0.2.0/24").killSwitchRefusal(killSwitch: true) == OpenConnectProfile.killSwitchRefusalMessage)
    }

    @Test func offMessageNamesBothKeysAndWhereTheSwitchIs() {
        #expect(OpenConnectProfile.profileRoutesSetting == "Let AnyConnect profiles choose their own routes")
        #expect(OpenConnectProfile.profileRoutesOffMessage
            == "The profile sets Routes or DNSDomains, which Wombat uses only with Settings › General › “Let AnyConnect profiles choose their own routes” turned on.")
    }

    /// The extension can't read the app's settings: it sees only what the app recorded when it saved
    /// the VPN, so its message says to save it again rather than only to turn the switch on.
    @Test func extensionMessageSaysToSaveAgain() {
        let message = OpenConnectProfile.profileRoutesNotRecordedMessage
        #expect(message.contains("Routes or DNSDomains"))
        #expect(message.contains("Settings › General › “\(OpenConnectProfile.profileRoutesSetting)”"))
        #expect(message.contains("save the VPN again"))
        #expect(message.contains("remove Routes and DNSDomains"))
    }

    @Test func turningOffIsAllowedWithoutVPNsThatUseIt() {
        #expect(OpenConnectProfile.profileRoutesTurnOffRefusal(vpns: []) == nil)
    }

    /// Names the VPNs, as the user named them, and says what to do first.
    @Test func turningOffIsRefusedNamingTheVPNs() {
        #expect(OpenConnectProfile.profileRoutesTurnOffRefusal(vpns: ["Work"])
            == "The AnyConnect VPN “Work” sets Routes or DNSDomains in its profile. Remove them from the profile first (Config File, Edit…, then Advanced), then turn this off.")
        #expect(OpenConnectProfile.profileRoutesTurnOffRefusal(vpns: ["Work", "Lab"])
            == "The AnyConnect VPNs “Work” and “Lab” set Routes or DNSDomains in their profiles. Remove them from the profiles first (Config File, Edit…, then Advanced), then turn this off.")
        #expect(OpenConnectProfile.profileRoutesTurnOffRefusal(vpns: ["Work", "Lab", "Home"])?
            .hasPrefix("The AnyConnect VPNs “Work”, “Lab” and “Home” set ") == true)
    }

    /// A VPN both saved with the keys and being saved again is named once; a long list is cut.
    @Test func turningOffNamesEachVPNOnceAndCutsALongList() {
        #expect(OpenConnectProfile.profileRoutesTurnOffRefusal(vpns: ["Work", "Work"])
            == OpenConnectProfile.profileRoutesTurnOffRefusal(vpns: ["Work"]))
        let many = (1...8).map { "VPN \($0)" }
        #expect(OpenConnectProfile.profileRoutesTurnOffRefusal(vpns: many)?
            .hasPrefix("The AnyConnect VPNs “VPN 1”, “VPN 2”, “VPN 3”, “VPN 4”, “VPN 5” and 3 more set ") == true)
    }

    /// A VPN still connected on a session that started with the keys, whose saved profile no longer
    /// has them (the reconnect after the edit was canceled): the extension keeps the profile from
    /// its start, on every reconnect too, so the switch stays on until that VPN disconnects.
    @Test func turningOffIsRefusedWhileAVPNIsConnectedWithThem() {
        #expect(OpenConnectProfile.profileRoutesTurnOffRefusal(vpns: [], connected: ["Work"])
            == "The AnyConnect VPN “Work” is still connected with the Routes or DNSDomains its profile had when it connected. Disconnect it first, then turn this off.")
        #expect(OpenConnectProfile.profileRoutesTurnOffRefusal(vpns: [], connected: ["Work", "Lab"])
            == "The AnyConnect VPNs “Work” and “Lab” are still connected with the Routes or DNSDomains their profiles had when they connected. Disconnect them first, then turn this off.")
    }

    /// A VPN that both still sets the keys and is connected with them is named once, with what to
    /// do first; others that are only connected follow.
    @Test func savedAndConnectedVPNsAreEachNamedOnce() throws {
        #expect(OpenConnectProfile.profileRoutesTurnOffRefusal(vpns: ["Work"], connected: ["Work"])
            == OpenConnectProfile.profileRoutesTurnOffRefusal(vpns: ["Work"]))
        let saved = try #require(OpenConnectProfile.profileRoutesTurnOffRefusal(vpns: ["Work"]))
        let connected = try #require(OpenConnectProfile.profileRoutesTurnOffRefusal(vpns: [], connected: ["Lab"]))
        #expect(OpenConnectProfile.profileRoutesTurnOffRefusal(vpns: ["Work"], connected: ["Work", "Lab", "Lab"]) == saved + " " + connected)
    }

    /// Before the app has listed its VPNs (or when listing them failed), it can't tell whether one
    /// uses the keys: turning off waits, whatever the lists say.
    @Test func turningOffWaitsUntilTheVPNsAreListed() {
        #expect(OpenConnectProfile.profileRoutesTurnOffRefusal(vpns: [], listed: false)
            == "Wombat hasn't loaded your VPNs yet, so it can't tell whether one of them uses this. Try again once they're listed.")
        #expect(OpenConnectProfile.profileRoutesTurnOffRefusal(vpns: ["Work"], connected: ["Lab"], listed: false)
            == OpenConnectProfile.profileRoutesTurnOffRefusal(vpns: [], listed: false))
        #expect(OpenConnectProfile.profileRoutesTurnOffRefusal(vpns: [], connected: [], listed: true) == nil)
    }

    /// A VPN marked when its session started with the keys counts until macOS reports it down: a
    /// session that is connecting, reasserting or disconnecting still routes by its start's profile.
    /// An unmarked one never counts.
    @Test(arguments: [
        (.connecting, true), (.connected, true), (.reasserting, true), (.disconnecting, true),
        (.disconnected, false), (.other, false),
    ] as [(DisconnectReasonRule.Status, Bool)])
    func aMarkedSessionCountsUntilItIsDown(status: DisconnectReasonRule.Status, counts: Bool) {
        #expect(OpenConnectProfile.sessionStillRoutes(marked: true, status: status) == counts)
        #expect(!OpenConnectProfile.sessionStillRoutes(marked: false, status: status))
    }

    /// The restore banner's line for VPNs removed outside Wombat that the switch refused: nobody
    /// has reviewed these profiles in Wombat, so it names each gateway and asks to turn the switch
    /// on only for VPNs the user knows, worded for one or several.
    @Test func restoreRefusalNamesEachGateway() {
        #expect(OpenConnectProfile.restoreRefusal([]) == nil)
        #expect(OpenConnectProfile.restoreRefusal([(name: "Work", gateway: "vpn.example.edu")])
            == "Couldn't restore “Work” (gateway vpn.example.edu): its profile sets Routes or DNSDomains, which Wombat uses only with Settings › General › “Let AnyConnect profiles choose their own routes” turned on. Turn that on only if you set up this VPN yourself and know its gateway.")
        #expect(OpenConnectProfile.restoreRefusal([(name: "Work", gateway: "vpn.example.edu"), (name: "Lab", gateway: "lab.example.edu:8443")])
            == "Couldn't restore “Work” (gateway vpn.example.edu) and “Lab” (gateway lab.example.edu:8443): their profiles set Routes or DNSDomains, which Wombat uses only with Settings › General › “Let AnyConnect profiles choose their own routes” turned on. Turn that on only if you set up these VPNs yourself and know their gateways.")
        // A profile that couldn't be read for its gateway is named alone; a long list is cut.
        #expect(OpenConnectProfile.restoreRefusal([(name: "Work", gateway: nil)])?.hasPrefix("Couldn't restore “Work”: its profile sets ") == true)
        let many = (1...7).map { (name: "VPN \($0)", gateway: Optional("vpn\($0).example.edu")) }
        #expect(OpenConnectProfile.restoreRefusal(many)?
            .hasPrefix("Couldn't restore “VPN 1” (gateway vpn1.example.edu), “VPN 2” (gateway vpn2.example.edu), “VPN 3” (gateway vpn3.example.edu), “VPN 4” (gateway vpn4.example.edu), “VPN 5” (gateway vpn5.example.edu) and 2 more: their profiles set ") == true)
    }

    /// The CLI prints these refusals whole (it cuts other errors from the app to 64 characters),
    /// also when something is put in front of them.
    @Test func cliPrintsTheRoutingRefusalsWhole() {
        for message in [OpenConnectProfile.profileRoutesOffMessage, OpenConnectProfile.profileRoutesNotRecordedMessage,
                        OpenConnectProfile.killSwitchRefusalMessage, OpenConnectProfile.killSwitchConflict] {
            #expect(OpenConnectProfile.isRoutingRefusal(message))
            #expect(OpenConnectProfile.isRoutingRefusal("Cannot start: " + message))
        }
        #expect(!OpenConnectProfile.isRoutingRefusal("No tunnel named \"Work\""))
        #expect(!OpenConnectProfile.isRoutingRefusal("The kill switch can't be on while Routes is being saved"))
    }
}
