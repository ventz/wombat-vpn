import Combine
import NetworkExtension
import SwiftUI
import TunnelCore

/// The Connection tab: when the tunnel connects (on-demand rules) and how it protects traffic
/// (kill switch, local network). These are macOS settings, not part of the .conf file.
struct ConnectionTab: View {
    @ObservedObject var tunnel: Tunnel
    @EnvironmentObject private var store: TunnelStore
    @State private var rules = Control.OnDemand(enabled: false)
    @State private var protection = Control.Protection(killSwitch: false, allowLAN: true)
    @State private var newSSID = ""
    @State private var error: String?
    @State private var applying = false

    var body: some View {
        if tunnel.isTailnet {
            // Spike: a tailnet has no on-demand or kill switch yet (both refused by the store).
            Form {
                Section {
                    Text("A tailnet connects only when you connect it from Wombat, the menu bar or `wombat up`. It carries tailnet addresses only, so there is no kill switch.")
                } header: {
                    Text("Connection")
                }
            }
            .formStyle(.grouped)
        } else {
            settingsForm
        }
    }

    private var settingsForm: some View {
        Form {
            if tunnel.isOpenConnect {
                Section {
                    Text("You sign in each time an AnyConnect VPN connects (password, Okta, Duo, or single sign-on), so macOS can't connect it on its own. Connect it from Wombat, the menu bar or `wombat up`.")
                } header: {
                    Text("When to connect")
                }
            } else {
                Section {
                    Toggle("Connect automatically", isOn: $rules.enabled)
                    Toggle("On Wi-Fi", isOn: $rules.onWiFi).disabled(!rules.enabled)
                    Toggle("On Ethernet", isOn: $rules.onEthernet).disabled(!rules.enabled)
                } header: {
                    Text("When to connect")
                } footer: {
                    Text("macOS keeps the tunnel up on these networks, even while Wombat is closed. Turning the tunnel off by hand also turns this off.")
                }

                Section {
                    ForEach(rules.trustedSSIDs, id: \.self) { ssid in
                        HStack {
                            Label(ssid, systemImage: "wifi")
                            Spacer()
                            Button(role: .destructive) { rules.trustedSSIDs.removeAll { $0 == ssid } } label: {
                                Image(systemName: "minus.circle")
                            }
                            .buttonStyle(.borderless)
                            .accessibilityLabel("Remove \(ssid)")
                        }
                    }
                    HStack {
                        TextField("Wi-Fi network name", text: $newSSID)
                            .onSubmit(addSSID)
                        Button("Add", action: addSSID).disabled(newSSID.trimmingCharacters(in: .whitespaces).isEmpty)
                    }
                } header: {
                    Text("Except on these Wi-Fi networks")
                } footer: {
                    Text("The tunnel disconnects on these networks, such as home or office. Wi-Fi names are not authenticated: anyone can broadcast the same name, so only trust networks where a disconnected tunnel is acceptable.")
                }
                .disabled(!rules.enabled)
            }

            Section {
                Toggle("Kill switch", isOn: $protection.killSwitch)
                    // Off only: never on together with the profile's Routes (issue #5), and the
                    // reason sits right below rather than leaving an unexplained disabled switch.
                    .disabled(routesRefuseKillSwitch && !protection.killSwitch)
                    .accessibilityHint(routesRefuseKillSwitch ? killSwitchWithRoutes : "")
                if routesRefuseKillSwitch {
                    Text(killSwitchWithRoutes)
                        .font(.caption).foregroundStyle(.secondary)
                }
                Toggle("Allow local network", isOn: Binding(get: { protection.allowLAN }, set: { on in
                    protection.allowLAN = on
                    if !on { protection.allowDiscovery = false }  // never "on" while it can't apply
                }))
                    .disabled(!protection.killSwitch && !tunnel.canAllowLANWithoutKillSwitch)
                // Kill switch exception for Bonjour (issue #2): off by default, and shown only once
                // the local network is allowed (discovery is useless if the devices can't be
                // reached). Hidden rather than dimmed, so there is no unexplained disabled switch
                // (accessibility-11 M2).
                if protection.killSwitch && protection.allowLAN {
                    Toggle("Allow device discovery (AirPlay, printers)", isOn: $protection.allowDiscovery)
                        .padding(.leading, 20)
                        .accessibilityHint("Part of Allow local network.")
                }
            } header: {
                Text("Protection")
            } footer: {
                if routesRefuseKillSwitch && !protection.killSwitch {
                    // Not "takes effect with the kill switch on": this VPN can't have it (round 16, a11y M4).
                    Text(tunnel.profile?.routes != nil
                         ? "With the profile's Routes, traffic outside the listed networks already leaves without the VPN, local addresses included, so this switch doesn't apply."
                         : "This switch takes effect with the kill switch on, which this VPN can't have while its profile sets DNSDomains.")
                } else if !protection.killSwitch && !tunnel.canAllowLANWithoutKillSwitch {
                    Text("Without the kill switch, macOS sends traffic for your local network outside the tunnel unless the tunnel routes that network itself. This switch takes effect with the kill switch on.")
                } else {
                    VStack(alignment: .leading, spacing: 6) {
                        if tunnel.isActive {
                            Text("Changes here take effect the next time the tunnel connects.")
                        }
                        Text(!protection.allowLAN
                             ? "With the kill switch on, traffic goes only through the tunnel, also while it reconnects. Allowing the local network reaches local addresses such as a NAS or printer by IP."
                             : Self.lanRisk)
                        if protection.killSwitch && protection.allowLAN {
                            Text(protection.allowDiscovery
                                 ? Self.discoveryRisk
                                 : "The kill switch also holds Bonjour discovery, so AirPlay devices and printers don't show up. Allow device discovery to let it through.")
                        }
                    }
                }
            }

            if let error {
                ErrorLabel(error)
            }
        }
        .formStyle(.grouped)
        .onAppear(perform: load)
        // Changes made elsewhere (the CLI, another tunnel's switch, System Settings) replace the
        // manager; show them instead of writing stale values back later (audit Q2-M6).
        .onReceive(tunnel.objectWillChange) { _ in
            DispatchQueue.main.async { if !applying { load() } }
        }
        .onChange(of: rules) { _, value in
            guard value != Control.OnDemand(manager: tunnel.manager) else { return }
            Task { await apply { try await store.setOnDemand(tunnel, value) } }
        }
        .onChange(of: protection) { old, value in
            // The footer's risk text changes silently for VoiceOver: say it when a switch turns
            // on (accessibility-11 M3).
            if !old.allowLAN, value.allowLAN, value.killSwitch || tunnel.canAllowLANWithoutKillSwitch {
                AccessibilityNotification.Announcement(Self.lanRisk).post()
            } else if !old.allowDiscovery, value.allowDiscovery {
                AccessibilityNotification.Announcement(Self.discoveryRisk).post()
            }
            guard value != Control.Protection(proto: tunnel.proto) else { return }
            Task {
                // Turning the kill switch off asks for Touch ID or the password, as from the CLI:
                // a click is easy to fake for a process with accessibility access (WOM-06).
                if old.killSwitch, !value.killSwitch,
                   !(await Authenticator.confirm(reason: "turn off the kill switch for “\(tunnel.name)”")) {
                    load()
                    return
                }
                await apply { try await store.setProtection(tunnel, value) }
            }
        }
    }

    /// The AnyConnect profile sets Routes or DNSDomains, which the kill switch can't be on with (issue #5).
    private var routesRefuseKillSwitch: Bool { tunnel.isOpenConnect && tunnel.profile?.refusesKillSwitch == true }
    /// Why, and the way out from where the switch is: normally off (and disabled), or on when it
    /// was set outside Wombat or by an older version.
    private var killSwitchWithRoutes: String {
        protection.killSwitch ? OpenConnectProfile.killSwitchRefusalMessage
            : OpenConnectProfile.killSwitchConflict + " To use the kill switch, remove Routes and DNSDomains from the profile (Config File, Edit…, then Advanced)."
    }

    private static let lanRisk = "Traffic to local addresses bypasses the tunnel, so a NAS or printer is reachable by IP, but on an untrusted Wi-Fi network it lets the network redirect some traffic (TunnelVision, LocalNet)."
    private static let discoveryRisk = "Bonjour discovery also bypasses the kill switch, so AirPlay devices and printers show up. Devices on this network can see this Mac's Bonjour services too."

    private func load() {
        rules = Control.OnDemand(manager: tunnel.manager)
        protection = Control.Protection(proto: tunnel.proto)
    }

    private func addSSID() {
        let ssid = newSSID.trimmingCharacters(in: .whitespaces)
        guard !ssid.isEmpty, !rules.trustedSSIDs.contains(ssid) else { return }
        rules.trustedSSIDs.append(ssid)
        newSSID = ""
    }

    private func apply(_ work: () async throws -> Void) async {
        applying = true
        defer { applying = false; load() }
        do {
            try await work()
            error = nil
        } catch {
            self.error = error.localizedDescription
            load()
        }
    }
}

/// The tunnel's recent engine log. Lines stay after the tunnel goes down (that is when the
/// reason matters), refreshing can be paused to read without the view jumping, and Copy Log
/// confirms itself (audits A-M4, A-L8).
struct LogTab: View {
    @ObservedObject var tunnel: Tunnel
    @EnvironmentObject private var store: TunnelStore
    @State private var paused = false
    @State private var copied = false
    /// Every second: a connection the gateway ends right away lasts about that long (issue #1).
    /// The store also copies the log at every status change, so a drop keeps its lines.
    @State private var timer = Timer.publish(every: 1, tolerance: 0.25, on: .main, in: .common).autoconnect()

    private var lines: [String] { tunnel.recentLog }
    /// Each line keeps its id as the log scrolls (accessibility-10 M1): ids by position made every
    /// row's text change under the VoiceOver cursor once the buffer was full. A line is its own id
    /// (it starts with a millisecond timestamp), numbered when it repeats.
    private var rows: [(id: String, text: String)] {
        var seen: [String: Int] = [:]
        return lines.map { line in
            let n = seen[line, default: 0]
            seen[line] = n + 1
            return (n == 0 ? line : "\(line)#\(n)", line)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            if lines.isEmpty {
                ContentUnavailableView("No log yet", systemImage: "text.alignleft",
                                       description: Text("The tunnel's recent log appears here once it starts, and stays after it stops, until Wombat quits. For more detail, turn on Settings › Troubleshooting › Debug logging.")
                                        .accessibilityLabel("The tunnel's recent log appears here once it starts, and stays after it stops, until Wombat quits. For more detail, turn on Debug logging in Settings, under Troubleshooting."))
            } else {
                ScrollViewReader { proxy in
                    List(rows, id: \.id) { row in
                        LogLineRow(text: row.text)
                    }
                    .listStyle(.plain)
                    // The last line, not the count: a full buffer keeps its count as it scrolls.
                    .onChange(of: rows.last?.id) { _, last in
                        if !paused, let last { proxy.scrollTo(last, anchor: .bottom) }
                    }
                }
            }
            Divider()
            HStack {
                Text("Stream everything: ").foregroundStyle(.secondary)
                Text("wombat logs -f").font(.callout.monospaced()).textSelection(.enabled)
                Spacer()
                Toggle("Pause", isOn: $paused)
                    .toggleStyle(.button)
                    .help("Stop refreshing so you can read and select lines")
                Button(copied ? "Copied" : "Copy Log") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(lines.joined(separator: "\n"), forType: .string)
                    copied = true
                    NSAccessibility.post(element: NSApp as Any, notification: .announcementRequested,
                                         userInfo: [.announcement: "Log copied", .priority: NSAccessibilityPriorityLevel.medium.rawValue])
                    Task { try? await Task.sleep(for: .seconds(2)); copied = false }
                }
                .disabled(lines.isEmpty)
                Button("Save Diagnostics…") { Diagnostics.save(store, tunnel: tunnel) }
                    .help("Saves this VPN's settings and log, with versions, to a text file for a problem report (no keys, passwords or session cookies)")
            }
            .font(.callout)
            .padding(10)
        }
        .task { await refresh() }
        .onReceive(timer) { _ in Task { await refresh() } }
    }

    private func refresh() async {
        guard !paused else { return }
        // An empty answer means the tunnel is down: keepRecentLog keeps what was there.
        await store.keepRecentLog(tunnel)
    }
}

/// One Log tab line, with an info button for lines that look like errors but usually aren't
/// (`LogLineNote`; user, 2026-12-16: "worth calling out ... since I am sure others will ask").
private struct LogLineRow: View {
    let text: String
    @State private var showingNote = false

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Text(text)
                .font(.caption.monospaced())
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
            if let note = LogLineNote.note(for: text) {
                Button { showingNote.toggle() } label: {
                    Image(systemName: "info.circle")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.borderless)
                .help(note)
                .accessibilityLabel("About this line")
                .accessibilityHint(note)
                .popover(isPresented: $showingNote, arrowEdge: .leading) {
                    Text(note)
                        .font(.callout)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(width: 320, alignment: .leading)
                        .padding(12)
                }
            }
        }
    }
}
