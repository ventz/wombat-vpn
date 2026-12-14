import ServiceManagement
import SwiftUI
import TunnelCore

enum SettingsTab: String, CaseIterable {
    case general, updates, troubleshooting, commandLine, about
}

struct SettingsView: View {
    @State private var tab = SettingsTab.general

    var body: some View {
        TabView(selection: $tab) {
            GeneralSettings().tabItem { Label("General", systemImage: "gearshape") }.tag(SettingsTab.general)
            UpdatesSettings().tabItem { Label("Updates", systemImage: "arrow.down.circle") }.tag(SettingsTab.updates)
            TroubleshootingSettings().tabItem { Label("Troubleshooting", systemImage: "stethoscope") }.tag(SettingsTab.troubleshooting)
            CommandLineSettings().tabItem { Label("Command Line", systemImage: "terminal") }.tag(SettingsTab.commandLine)
            AboutSettings().tabItem { Label("About", systemImage: "info.circle") }.tag(SettingsTab.about)
        }
        .frame(width: 580, height: 560)
        #if DEBUG
        // Demo captures (DemoMode) switch tabs.
        .onReceive(NotificationCenter.default.publisher(for: DemoMode.settingsTabNotification)) { note in
            if let next = note.object as? SettingsTab { tab = next }
        }
        #endif
    }
}

private struct GeneralSettings: View {
    @State private var launchAtLogin = SMAppService.mainApp.status == .enabled
    /// Set while the switch is put back after a failure, so that change isn't acted on (and the
    /// error it explains isn't cleared by it; quality-3).
    @State private var revertingLaunchAtLogin = false
    @State private var error: String?
    @AppStorage(Preferences.Key.showInDock) private var showInDock = true
    @AppStorage(Preferences.Key.showInMenuBar) private var showInMenuBar = true
    @AppStorage(Preferences.Key.menuBarShowsName) private var menuBarShowsName = false
    @AppStorage(Preferences.Key.menuBarIcon) private var menuBarIcon = "shield"
    @AppStorage(Preferences.Key.menuBarColored) private var menuBarColored = true
    @AppStorage(Preferences.Key.confirmQuit) private var confirmQuit = true
    @AppStorage(Preferences.Key.openWindowAtLaunch) private var openWindowAtLaunch = true
    @AppStorage(Preferences.Key.notifyOnChange) private var notifyOnChange = false
    /// Read here, changed only through the store, which may refuse to turn it off.
    @AppStorage(Preferences.Key.allowProfileRoutes) private var allowProfileRoutes = false
    @EnvironmentObject private var store: TunnelStore
    /// Why the switch stayed on (the VPNs that still use it), for the alert.
    @State private var profileRoutesRefusal: String?

    /// NSAlert with Cancel as the default (Return) button, as for Delete: this weakens protection
    /// (round 16, Fable L1).
    private static func confirmProfileRoutes() -> Bool {
        let alert = NSAlert()
        alert.messageText = "Let AnyConnect profiles choose their own routes and DNS domains?"
        alert.informativeText = OpenConnectProfile.profileRoutesTurnOnWarning
        alert.alertStyle = .warning
        alert.addButton(withTitle: "Cancel")
        let turnOn = alert.addButton(withTitle: "Turn On")
        turnOn.keyEquivalent = ""
        return alert.runModal() == .alertSecondButtonReturn
    }

    var body: some View {
        Form {
            Section {
                Toggle("Open Wombat at login", isOn: $launchAtLogin)
                    .onChange(of: launchAtLogin) { _, on in
                        if revertingLaunchAtLogin { revertingLaunchAtLogin = false; return }
                        do {
                            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
                            error = nil
                        } catch {
                            self.error = error.localizedDescription
                            let actual = SMAppService.mainApp.status == .enabled
                            if actual != launchAtLogin {
                                revertingLaunchAtLogin = true
                                launchAtLogin = actual
                            }
                        }
                    }
                Toggle("Open the main window when Wombat starts", isOn: $openWindowAtLaunch)
            } footer: {
                Text("Tunnels and on-demand rules run in the system and don't need the app. Turn off the window to start quietly in the menu bar.")
            }
            Section {
                Toggle("Show in the Dock", isOn: $showInDock)
                    // At least one of Dock and menu bar stays on, or there'd be no way back in.
                    .disabled(showInDock && !showInMenuBar)
                    .onChange(of: showInDock) { _, _ in Preferences.applyDockPolicy(activate: true) }
                Toggle("Show in the menu bar", isOn: $showInMenuBar)
                    .disabled(showInMenuBar && !showInDock)
                    .onChange(of: showInMenuBar) { _, _ in Preferences.applyDockPolicy(activate: true) }
                Picker("Menu bar icon", selection: $menuBarIcon) {
                    Text("Shield").tag("shield")
                    Text("Wombat W").tag("w")
                }
                .disabled(!showInMenuBar)
                Toggle("Color the menu bar icon (green when connected, red when not)", isOn: $menuBarColored)
                    .disabled(!showInMenuBar)
                Toggle("Show the connected tunnel's name in the menu bar", isOn: $menuBarShowsName)
                    .disabled(!showInMenuBar)
            } header: {
                Text("Appearance")
            } footer: {
                Text("Wombat keeps at least one of the two, so you can always get back to it. Opening the app again in Finder also shows the window.")
            }
            Section {
                Toggle("Ask before quitting", isOn: $confirmQuit)
            } header: {
                Text("Quitting")
            } footer: {
                Text("Tunnels keep running when Wombat quits; the menu bar item and the wombat tunnel commands come back when you open it again.")
            }
            Section("Notifications") {
                Toggle("Notify when a tunnel connects, disconnects or fails", isOn: $notifyOnChange)
                    .onChange(of: notifyOnChange) { _, on in
                        guard on else { return }
                        Task {
                            if !(await Preferences.requestNotificationPermission()) {
                                notifyOnChange = false
                                error = "Notifications are off for Wombat in System Settings › Notifications."
                            }
                        }
                    }
            }
            // Issue #5: features that trade protection for flexibility, off unless turned on here.
            Section {
                Toggle(OpenConnectProfile.profileRoutesSetting, isOn: Binding(get: { allowProfileRoutes }, set: { on in
                    // On: only after a confirmation says what it trades away.
                    if on, !Self.confirmProfileRoutes() { return }
                    do { try store.setAllowProfileRoutes(on) } catch { profileRoutesRefusal = error.localizedDescription }
                }))
            } header: {
                Text("Extra features")
            } footer: {
                Text("Off by default. With it on, an AnyConnect profile's Routes and DNSDomains decide which networks and names use the VPN, in place of the gateway's, and the kill switch can't be on for such a VPN. See [Your own split tunnel](https://github.com/ventz/wombat-vpn/blob/main/docs/OPENCONNECT.md#your-own-split-tunnel-optional).")
            }
            if let error { ErrorLabel(error) }
        }
        .formStyle(.grouped)
        .alert("Can't turn this off yet", isPresented: Binding(get: { profileRoutesRefusal != nil }, set: { if !$0 { profileRoutesRefusal = nil } })) {
            Button("OK") {}
        } message: {
            Text(profileRoutesRefusal ?? "")
        }
    }
}

/// Updates on their own tab (user, 2026-11-12: out of General, not shared with troubleshooting).
private struct UpdatesSettings: View {
    var body: some View {
        Form { UpdatesSection() }
            .formStyle(.grouped)
    }
}

/// The network extensions, debug logging and Save Diagnostics: everything for fixing a problem
/// (user, 2026-11-12: its own tab, out of General).
private struct TroubleshootingSettings: View {
    @EnvironmentObject private var installer: ExtensionInstaller
    @EnvironmentObject private var openConnectInstaller: OpenConnectInstaller
    @EnvironmentObject private var store: TunnelStore

    var body: some View {
        Form {
            Section("Network extensions") {
                LabeledContent("WireGuard", value: Self.statusText(installer.state))
                Button("Reinstall WireGuard Extension") { installer.activate() }
                // Activated only once there is an AnyConnect VPN (quality-6 L1).
                if openConnectInstaller.state != .unknown || store.tunnels.contains(where: \.isOpenConnect) {
                    LabeledContent("AnyConnect (OpenConnect)", value: Self.statusText(openConnectInstaller.state))
                    Button("Reinstall AnyConnect Extension") { openConnectInstaller.activate() }
                }
                if installer.state == .needsApproval || openConnectInstaller.state == .needsApproval {
                    Button("Open System Settings") { SystemSettingsLink.openNetworkExtensions() }
                        .help("Opens Network Extensions in System Settings, where Wombat's extensions are turned on")
                }
            }
            DiagnosticsSection()
        }
        .formStyle(.grouped)
    }

    private static func statusText(_ state: ExtensionInstaller.State) -> String {
        switch state {
        case .active: return "Active"
        case .activating: return "Activating…"
        case .needsApproval: return "Waiting for approval in System Settings"
        case .requiresApplicationsFolder: return "Move the app to /Applications"
        case .failed(let message): return "Failed: \(message)"
        case .unknown: return "Unknown"
        }
    }
}

/// Debug logging and Save Diagnostics, for problem reports (issue #1, 2026-11-05).
private struct DiagnosticsSection: View {
    @EnvironmentObject private var store: TunnelStore
    /// Observed so the section redraws when the switch (or the banner's Turn Off) changes it.
    @AppStorage(Preferences.Key.debugLoggingUntil) private var until: Double = 0

    /// Moved on at the deadline, so the switch flips back when debug logging turns itself off
    /// (accessibility-10 L1; a TimelineView would take the Section out of the Form's grouping).
    @State private var now = Date()
    private var deadline: Date? { DebugLoggingDeadline.effective(stored: until, now: now) }
    private var isOn: Bool { deadline != nil }

    var body: some View {
        Section {
            Toggle("Debug logging", isOn: Binding(get: { isOn }, set: { Preferences.setDebugLogging($0) }))
            if let deadline {
                LabeledContent("Turns off", value: deadline.formatted(date: .abbreviated, time: .shortened))
            }
            Button("Save Diagnostics…") { Diagnostics.save(store) }
                .help("Saves versions, extension states, each VPN's settings and its last log to a text file, without keys, passwords or session cookies")
        } header: {
            Text("Diagnostics")
        } footer: {
            Text("Debug logging applies from the next connect: AnyConnect VPNs log every header and keepalive, and every tunnel keeps a longer log in its Log tab. It turns itself off after \(Preferences.debugLoggingHours) hours, and a connection made with it stops adding detail then. Logs never include keys, passwords or session cookies, and the kept log is gone when Wombat quits. Save Diagnostics makes a file to attach to a problem report.")
        }
        .task(id: until) {
            now = Date()
            let wait = until - now.timeIntervalSince1970
            if wait > 0 { try? await Task.sleep(for: .seconds(wait + 1)) }
            now = Date()
        }
    }
}

private struct UpdatesSection: View {
    @ObservedObject private var updates = UpdaterModel.shared

    var body: some View {
        Section {
            if updates.updatesEnabled {
                Picker("When a new version is out", selection: Binding(get: { updates.alertMode }, set: { updates.setAlertMode($0) })) {
                    ForEach(UpdateAlertMode.allCases) { Text($0.title).tag($0) }
                }
                LabeledContent("Last checked") {
                    Text(updates.lastUpdateCheckDate.map { $0.formatted(date: .abbreviated, time: .shortened) } ?? "Never")
                }
                Button(updates.availableUpdate.map { "Update to Wombat \($0.version)…" } ?? "Check Now") { updates.checkForUpdates() }
                    .disabled(!updates.canCheckForUpdates)
            } else {
                Text("This build doesn't update itself (a development build, or a fork without its own feed).")
                    .foregroundStyle(.secondary)
            }
        }
    }
}

private struct CommandLineSettings: View {
    private static let linkPath = "/usr/local/bin/wombat"
    private var cliPath: String { Bundle.main.bundlePath + "/Contents/Helpers/wombat" }
    /// Single-quoted for the shell, with any ' in the path escaped (F-15, WOM-17). `mkdir` because
    /// /usr/local/bin doesn't exist on an Apple silicon Mac until something (usually Homebrew's
    /// installer) creates it; it is already on the default PATH (/etc/paths).
    private var installCommand: String {
        "sudo mkdir -p /usr/local/bin && sudo ln -sf '\(cliPath.replacingOccurrences(of: "'", with: "'\\''"))' \(Self.linkPath)"
    }

    private enum LinkState: Equatable {
        case installed(String), notInstalled
        case elsewhere(String)
    }

    @State private var state: LinkState?
    @State private var copied = false
    private var isInstalled: Bool { if case .installed = state { true } else { false } }

    /// The sandbox lets the app read the link (verified 2026-10-16) but not write it: the install
    /// needs an admin password, so it stays a command the user runs in Terminal. The Homebrew
    /// cask links the CLI into Homebrew's bin instead, so that counts as installed too.
    private func readLink() -> LinkState {
        let ours = URL(fileURLWithPath: cliPath).resolvingSymlinksInPath().path
        var other: String?
        for path in [Self.linkPath, "/opt/homebrew/bin/wombat"] {
            let fm = FileManager.default
            guard let dest = try? fm.destinationOfSymbolicLink(atPath: path) else {
                if path == Self.linkPath, fm.fileExists(atPath: path) { other = path }
                continue
            }
            let resolved = URL(fileURLWithPath: dest, relativeTo: URL(fileURLWithPath: (path as NSString).deletingLastPathComponent))
                .standardizedFileURL.resolvingSymlinksInPath().path
            if resolved == ours { return .installed(path) }
            if path == Self.linkPath { other = dest }
        }
        return other.map(LinkState.elsewhere) ?? .notInstalled
    }

    var body: some View {
        Form {
            Section {
                Text("The wombat command controls tunnels from the terminal and scripts: status, connect, import, lint configs, generate keys, stream logs.")
                LabeledContent("Status") { status }
                if case .elsewhere(let dest) = state {
                    Text("\(Self.linkPath) runs \(dest), not this copy of Wombat. Run the command below to point it here.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                if !isInstalled {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Install")
                        Text(installCommand)
                            .font(.callout.monospaced())
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(8)
                            .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 6))
                    }
                    HStack {
                        Button(copied ? "Copied" : "Copy Install Command", systemImage: copied ? "checkmark" : "doc.on.doc") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(installCommand, forType: .string)
                            copied = true
                        }
                        Button("Open Terminal", systemImage: "terminal") {
                            NSWorkspace.shared.open(URL(fileURLWithPath: "/System/Applications/Utilities/Terminal.app"))
                        }
                    }
                    Text("Paste the command into Terminal and enter your Mac's password. It links \(Self.linkPath) to the copy inside Wombat, creating /usr/local/bin first, since a new Mac doesn't have it. That folder is already on your PATH, and this page updates once the link is there.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            } footer: {
                Text("From the command line, adding, deleting or renaming a tunnel, switching away from a protected one, and anything that lowers protection ask for your approval here; exporting keys and turning the kill switch off ask for Touch ID.")
            }
            Section("Examples") {
                ForEach(["wombat status", "wombat up home", "wombat show home", "wombat check wg0.conf", "wombat logs -f"], id: \.self) {
                    Text($0).font(.callout.monospaced()).textSelection(.enabled)
                }
            }
        }
        .formStyle(.grouped)
        .task {
            // Polls while the page is open, so it turns green as soon as the command has run.
            while !Task.isCancelled {
                state = readLink()
                try? await Task.sleep(for: .seconds(2))
            }
        }
        .task(id: copied) {
            guard copied else { return }
            try? await Task.sleep(for: .seconds(2))
            copied = false
        }
    }

    @ViewBuilder private var status: some View {
        switch state {
        case .installed(let path):
            Label("Installed at \(path)", systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green)
        case .elsewhere:
            Label("Points to another copy", systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
        case .notInstalled:
            Label("Not installed", systemImage: "circle.dashed")
                .foregroundStyle(.secondary)
        case nil:
            Text("Checking…").foregroundStyle(.secondary)
        }
    }
}

/// Makes it obvious that Wombat is open source: name, version, license and where the code lives.
private struct AboutSettings: View {
    static let repository = URL(string: "https://github.com/ventz/wombat-vpn")!
    private var version: String {
        let info = Bundle.main.infoDictionary
        return "\(info?["CFBundleShortVersionString"] as? String ?? "?") (\(info?["CFBundleVersion"] as? String ?? "?"))"
    }

    var body: some View {
        Form {
            Section {
                HStack(spacing: 14) {
                    Image(nsImage: NSApp.applicationIconImage)
                        .resizable()
                        .frame(width: 56, height: 56)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Wombat").font(.title2.weight(.semibold)).accessibilityAddTraits(.isHeader)
                        Text("A native, free and open-source WireGuard® client for macOS.")
                            .foregroundStyle(.secondary)
                    }
                }
                LabeledContent("Version", value: version)
                LabeledContent("License") {
                    HStack(spacing: 4) {
                        Link("MIT", destination: Self.repository.appendingPathComponent("blob/main/LICENSE"))
                            .underline()  // a link by shape, not only by color (accessibility-3 L5)
                        Text("© Ventz Petkov")
                    }
                }
                LabeledContent("Source code") {
                    Link("github.com/ventz/wombat-vpn", destination: Self.repository)
                }
                LabeledContent("Report a problem") {
                    Link("GitHub Issues", destination: Self.repository.appendingPathComponent("issues"))
                }
            } footer: {
                Text("© 2026 Ventz Petkov. Free and open source under the MIT License: use, change and share it.")
            }
            Section("Credits") {
                ForEach(Credits.engines, id: \.self) { Text($0) }
                ForEach(Credits.trademarks, id: \.self) {
                    Text($0).font(.callout).foregroundStyle(.secondary)
                }
            }
        }
        .formStyle(.grouped)
    }
}
