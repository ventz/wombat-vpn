import AppKit
import Darwin
import Foundation
import TunnelCore

// wombat: command-line control for Wombat. Tunnel commands go to the running app over its
// control socket (the app owns the VPN configurations); key and lint commands run offline.

setvbuf(stdout, nil, _IOLBF, 0)

enum Exit: Int32 {
    case ok = 0, failure = 1, usage = 2, unreachable = 3
}

struct Usage: Error { let message: String }

let usage = """
wombat: control Wombat tunnels from the terminal

Tunnels (talk to the app; it starts in the background if needed):
  wombat status [name] [--json]        Show tunnels and their state (alias: list, ls)
  wombat up <name>                     Connect (alias: connect); AnyConnect VPNs sign in in the app
  wombat down [name]                   Disconnect one tunnel, or all (alias: disconnect)
  wombat toggle <name>                 Connect or disconnect
  wombat show [name] [--json]          Live peers, handshakes and transfer, like `wg show`
  wombat import <file|-> [--name N]    Add a tunnel (.conf) or AnyConnect VPN (.anyconnect); approve in the app
  wombat export <name> [--with-keys]   Print the config; keys need Touch ID or your password
  wombat rename <name> <new-name>
  wombat delete <name>                 Asks for approval in the app
  wombat ondemand <name> on|off [--no-wifi|--wifi] [--no-ethernet|--ethernet]
  wombat ondemand <name> trust|untrust <wifi-name>
  wombat killswitch <name> on|off [--allow-lan] [--allow-discovery]
  wombat log <name>                    Recent log lines from the tunnel's current or last run

Diagnostics:
  wombat logs [-f] [--last 1h]         Unified log for the app and extension (log stream/show)
  wombat routes                        Routes through tunnel interfaces (utun*)
  wombat dns                           Which resolvers macOS uses now, and whether they're tunneled
  wombat doctor [--fix]                Check the install, extension, app and socket; --fix restarts
                                       macOS's VPN daemon when it's out of file descriptors (sudo)
  wombat diagnostics [name] [--hide-servers] [-o FILE] [--last 30m]
                                       A report for a problem report: versions, settings, logs (no secrets)

Offline tools (no app needed):
  wombat check <file>... [--strict] [--json]   Lint wg-quick, AmneziaWG and .anyconnect files; exit 1 on errors
  wombat genkey | wombat pubkey | wombat genpsk Key tools, compatible with `wg`
  wombat completion install [zsh|bash|fish]    Set up Tab completion for your shells (--dry-run shows what)
  wombat completion status | uninstall         Show or remove what install set up
  wombat completion zsh|bash|fish              Print a shell completion script
  wombat install-skill [--dir DIR]             Teach coding agents (Claude Code) to use wombat

App:
  wombat start | stop                  Launch or quit the app (tunnels keep running when it quits)
  wombat version

Exit codes: 0 ok, 1 failed, 2 usage error, 3 cannot reach the app.
"""

// MARK: Arguments

struct Args {
    var positional: [String] = []
    var flags: Set<String> = []
    var options: [String: String] = [:]

    init(_ raw: [String], valueOptions: Set<String> = ["--name", "--last", "--dir", "-o", "--output"]) throws {
        var i = 0
        while i < raw.count {
            let a = raw[i]
            if valueOptions.contains(a) {
                guard i + 1 < raw.count else { throw Usage(message: "\(a) needs a value") }
                options[a] = raw[i + 1]
                i += 2
                continue
            }
            if a.hasPrefix("-"), a != "-" { flags.insert(a) } else { positional.append(a) }
            i += 1
        }
    }

    var json: Bool { flags.contains("--json") }
    func has(_ f: String...) -> Bool { f.contains { flags.contains($0) } }
}

// MARK: Output

func printErr(_ s: String) { FileHandle.standardError.write(Data((s + "\n").utf8)) }

let useColor = isatty(STDOUT_FILENO) != 0 && ProcessInfo.processInfo.environment["NO_COLOR"] == nil
func paint(_ s: String, _ code: String) -> String { useColor ? "\u{1B}[\(code)m\(s)\u{1B}[0m" : s }
func bold(_ s: String) -> String { paint(s, "1") }
func dim(_ s: String) -> String { paint(s, "2") }

func statusMark(_ status: String) -> String {
    switch status {
    case "connected": return paint("●", "32")
    case "connecting", "reasserting", "disconnecting": return paint("◐", "33")
    case "invalid": return paint("✕", "31")
    default: return dim("○")
    }
}

func printJSON<T: Encodable>(_ value: T) {
    let encoder = JSONEncoder()
    encoder.dateEncodingStrategy = .iso8601
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    if let data = try? encoder.encode(value) { print(String(decoding: data, as: UTF8.self)) }
}

/// Strips control and bidi characters from names before printing: a tunnel name came from a
/// file somebody else may have written, and must not move the cursor or recolor the terminal.
func safe(_ s: String) -> String { TunnelName.sanitize(s) }

// MARK: Talking to the app

enum Client {
    static var socketPath: String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return "\(home)/Library/Group Containers/\(AppIdentity.appGroup)/\(Control.socketName)"
    }

    /// Retries only when the app couldn't be reached at all. Once a request was sent it is never
    /// sent again: it may already be waiting for the user's approval or have run (Q2-H2).
    static func send(_ request: Control.Request, timeout: Int = 15, launch: Bool = true) throws -> Control.Response {
        do { return try once(request, timeout: timeout) } catch is NotListening {}
        guard launch else { throw Unreachable() }
        try startApp()
        for _ in 0..<50 {
            usleep(200_000)
            do { return try once(request, timeout: timeout) } catch is NotListening { continue }
        }
        throw Unreachable()
    }

    /// Nothing accepted the connection (the app isn't running yet).
    struct NotListening: Error {}
    /// The socket's owner is not the Wombat app; nothing was sent.
    struct NotWombat: Error, CustomStringConvertible {
        let reason: String
        var description: String { "The control socket is not served by Wombat (\(reason)); nothing was sent" }
    }

    struct Unreachable: Error {}
    /// Sent, but no answer in time (an approval left open, or a stuck app). Not retried.
    struct NoReply: Error, CustomStringConvertible {
        var description: String { "Wombat did not answer in time (an approval may still be open in the app); the request was not sent again" }
    }

    static func startApp() throws {
        guard NSWorkspace.shared.urlForApplication(withBundleIdentifier: AppIdentity.appBundleID) != nil else {
            printErr("Wombat.app is not installed (bundle \(AppIdentity.appBundleID)).")
            throw Unreachable()
        }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        p.arguments = ["-g", "-b", AppIdentity.appBundleID]
        try p.run()
        p.waitUntilExit()
    }

    private static func once(_ request: Control.Request, timeout: Int) throws -> Control.Response {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Unreachable() }
        defer { close(fd) }
        var tv = timeval(tv_sec: timeout, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let path = socketPath
        guard path.utf8.count < MemoryLayout.size(ofValue: address.sun_path) else { throw Unreachable() }
        withUnsafeMutableBytes(of: &address.sun_path) { buffer in
            _ = path.withCString { strlcpy(buffer.baseAddress!.assumingMemoryBound(to: CChar.self), $0, buffer.count) }
        }
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard connected == 0 else { throw NotListening() }
        // Whoever owns the socket would receive the request, which can carry a private key.
        if let reason = PeerCheck.rejectReason(fd, requirement: CodeSigning.app, expected: "the Wombat app") {
            throw NotWombat(reason: reason)
        }
        var data = try Control.encode(request)
        data.append(0x0A)
        try data.withUnsafeBytes { raw in
            var offset = 0
            while offset < raw.count {
                let n = write(fd, raw.baseAddress! + offset, raw.count - offset)
                guard n > 0 else { throw Unreachable() }
                offset += n
            }
        }
        var reply = Data()
        var buffer = [UInt8](repeating: 0, count: 16 * 1024)
        while reply.count <= Control.maxMessageBytes * 2 {
            let n = read(fd, &buffer, buffer.count)
            if n <= 0 { break }
            reply.append(buffer, count: n)
            if reply.last == 0x0A { break }
        }
        guard !reply.isEmpty else { throw NoReply() }
        return try Control.decode(Control.Response.self, from: reply)
    }
}

/// Sends a request and turns a failed response into an error message + exit code.
/// The default covers the app's 120 s approval window: down, up, ondemand, killswitch, rename,
/// import and delete can all wait for the user. Read-only requests answer at once anyway.
func call(_ request: Control.Request, timeout: Int = 135) throws -> Control.Response {
    try requireCurrentApp(before: request)
    let response = try Client.send(request, timeout: timeout)
    guard response.ok else {
        // The refusals about a profile's Routes and DNSDomains (issue #5: the kill switch, and the
        // switch for them in the app's Settings) end with why and what to do, so they are cleaned
        // like a log line rather than cut like a name (`safe` keeps 64 characters). Every other
        // error is printed as before.
        let error = response.error.map { OpenConnectProfile.isRoutingRefusal($0) ? TunnelName.line($0) : safe($0) }
        printErr("wombat: \(error ?? "request failed")")
        exit(Exit.failure.rawValue)
    }
    return response
}

/// Refuses to drive a Wombat app older than this CLI. The socket check proves the app is ours,
/// not which version: an older notarized Wombat started by any same-user process would take the
/// socket, and its approvals lack later fixes (review NEW-10). `wombat doctor` reports it too.
func requireCurrentApp(before request: Control.Request) throws {
    guard request.command != .version, !appVersionChecked else { return }
    let mine = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
    let app = try Client.send(Control.Request(.version), timeout: 15).version ?? ""
    if AppVersion.isOlder(app, than: mine) {
        printErr("wombat: the Wombat app (\(safe(app))) is older than this command (\(mine)); update the app, or use the wombat inside it")
        exit(Exit.failure.rawValue)
    }
    appVersionChecked = true
}

nonisolated(unsafe) var appVersionChecked = false

func requireName(_ args: Args, _ index: Int = 0, _ what: String = "tunnel name") throws -> String {
    guard args.positional.count > index else { throw Usage(message: "missing \(what)") }
    return args.positional[index]
}

// MARK: Commands

func printTunnels(_ tunnels: [Control.TunnelSummary]) {
    if tunnels.isEmpty { print("No tunnels. Import one with: wombat import wg0.conf"); return }
    let width = min(32, tunnels.map { safe($0.name).count }.max() ?? 8)
    for t in tunnels {
        var line = "\(statusMark(t.status)) \(bold(safe(t.name).padding(toLength: width, withPad: " ", startingAt: 0)))  \(t.status)"
        if let since = t.connectedSince { line += dim("  since \(since.formatted(date: .omitted, time: .shortened))") }
        if t.onDemand { line += dim("  on-demand") }
        // Switched on, but another VPN configuration is the enabled one (review SEC-7).
        else if t.onDemandRules?.enabled == true { line += dim("  on-demand (paused: another VPN took over)") }
        if t.protection?.killSwitch == true { line += dim("  kill-switch") }
        if t.protocol == "amneziawg" { line += dim("  amneziawg") }
        if t.protocol == "anyconnect" { line += dim("  anyconnect") }
        if let e = t.endpoint { line += dim("  \(e)") }
        print(line)
    }
}

func cmdStatus(_ args: Args) throws {
    let r = try call(Control.Request(.status, name: args.positional.first))
    if args.json { printJSON(r.tunnels ?? []) } else { printTunnels(r.tunnels ?? []) }
}

func cmdUpDown(_ args: Args, up: Bool) throws {
    let name = up ? try requireName(args) : args.positional.first
    // An AnyConnect VPN signs in first (the window opens in Wombat), which can take a while.
    if up, let t = try? Client.send(Control.Request(.status, name: name), timeout: 5).tunnels?.first, t.protocol == "anyconnect",
       !["connected", "connecting"].contains(t.status) {
        printErr("Sign in to \(safe(t.endpoint ?? "the gateway")) in Wombat…")
    }
    let r = try call(Control.Request(up ? .up : .down, name: name), timeout: up ? 330 : 135)
    if args.json { printJSON(r.tunnels ?? []) } else { printTunnels(r.tunnels ?? []) }
}

func cmdToggle(_ args: Args) throws {
    let name = try requireName(args)
    let status = try call(Control.Request(.status, name: name)).tunnels?.first?.status ?? "disconnected"
    try cmdUpDown(args, up: !["connected", "connecting", "reasserting"].contains(status))
}

func cmdShow(_ args: Args) throws {
    var names = args.positional
    let tunnels = try call(Control.Request(.status)).tunnels ?? []
    if names.isEmpty {
        names = tunnels.filter { $0.status == "connected" }.map(\.name)
        if names.isEmpty { print("No connected tunnels."); return }
    }
    let amnezia = Set(tunnels.filter { $0.protocol == "amneziawg" }.map(\.name))
    var all: [String: RuntimeStats] = [:]
    for name in names {
        let r = try call(Control.Request(.stats, name: name))
        guard let stats = r.stats else { continue }
        if args.json { all[name] = stats; continue }
        print("\(paint("tunnel", "32;1")): \(bold(safe(name)))")
        if amnezia.contains(name) { print("  \(bold("protocol")): amneziawg") }
        if let oc = stats.openConnect {
            print("  \(bold("protocol")): anyconnect (openconnect)")
            if let g = oc.gateway { print("  \(bold("gateway")): \(safe(g))") }
            for a in [oc.ipv4, oc.ipv6].compactMap({ $0 }) { print("  \(bold("address")): \(a)") }
            print("  \(bold("routes")): \(oc.routesSummary)")
            if !oc.dnsServers.isEmpty { print("  \(bold("dns")): \(oc.dnsServers.joined(separator: ", "))") }
            print("  \(bold("transport")): \(oc.transport ?? "TLS")\(oc.cipher.map { " (\(safe($0)))" } ?? "")")
            print("  \(bold("transfer")): \(Format.bytes(oc.rxBytes)) received, \(Format.bytes(oc.txBytes)) sent")
        }
        if let port = stats.listenPort { print("  \(bold("listening port")): \(port)") }
        for p in stats.peers {
            print("")
            print("\(paint("peer", "33;1")): \(paint(p.publicKey, "33"))")
            if let e = p.endpoint { print("  \(bold("endpoint")): \(e)") }
            print("  \(bold("allowed ips")): \(p.allowedIPs.isEmpty ? "(none)" : p.allowedIPs.joined(separator: ", "))")
            print("  \(bold("latest handshake")): \(Format.handshakeAge(p.lastHandshake))")
            print("  \(bold("transfer")): \(Format.bytes(p.rxBytes)) received, \(Format.bytes(p.txBytes)) sent")
            if let k = p.persistentKeepalive { print("  \(bold("persistent keepalive")): every \(k) seconds") }
        }
        print("")
    }
    if args.json { printJSON(all) }
}

/// Reads at most maxBytes + 1, whatever the file claims its size is (it can grow between a
/// size check and the read), and only from regular files or stdin (audit WOM-11).
/// A command-line path as it may be printed: control and invisible format characters (escape
/// sequences, bidi overrides) are replaced, as for tunnel names (review SEC-11).
func shown(_ path: String) -> String {
    String(String.UnicodeScalarView(path.unicodeScalars.map {
        $0.properties.generalCategory == .control || $0.properties.generalCategory == .format ? "?" : $0
    }))
}

func readInput(_ path: String) throws -> String {
    let limit = WgQuick.maxBytes
    let handle: FileHandle
    if path == "-" {
        handle = .standardInput
    } else {
        let expanded = (path as NSString).expandingTildeInPath
        var info = stat()
        guard stat(expanded, &info) == 0 else { throw Usage(message: "\(shown(path)): no such file") }
        guard (info.st_mode & S_IFMT) == S_IFREG else { throw Usage(message: "\(shown(path)) is not a regular file") }
        guard let h = FileHandle(forReadingAtPath: expanded) else { throw Usage(message: "\(shown(path)): cannot open") }
        handle = h
    }
    defer { if path != "-" { try? handle.close() } }
    var data = Data()
    while data.count <= limit, let chunk = try handle.read(upToCount: 64 * 1024), !chunk.isEmpty {
        data.append(chunk)
    }
    guard data.count <= limit, let text = String(data: data, encoding: .utf8) else {
        throw Usage(message: "\(shown(path)) is not a UTF-8 text file under \(limit / 1024) KB")
    }
    return text
}

func cmdImport(_ args: Args) throws {
    let path = try requireName(args, 0, "file (or - for stdin)")
    let text = try readInput(path)
    if OpenConnectFile.looksLikeProfile(text) {
        let parsed = OpenConnectFile.parse(text)
        guard parsed.profile != nil else {
            for d in parsed.diagnostics { printErr("\(shown(path)): \(d)") }
            exit(Exit.failure.rawValue)
        }
    } else {
        let parsed = WgQuick.parse(text)
        guard parsed.configuration != nil else {
            for d in parsed.diagnostics { printErr("\(shown(path)): \(d)") }
            exit(Exit.failure.rawValue)
        }
    }
    let name = args.options["--name"] ?? (path == "-" ? "Tunnel" : TunnelName.from(fileName: (path as NSString).lastPathComponent))
    printErr("Waiting for approval in Wombat…")
    let r = try call(Control.Request(.import, name: name, config: text), timeout: 300)
    if args.json { printJSON(r) ; return }
    printTunnels(r.tunnels ?? [])
    for f in r.findings ?? [] where f.level != .info { printErr("\(f.level.rawValue): \(f.message)") }
}

func cmdExport(_ args: Args) throws {
    let name = try requireName(args)
    let withKeys = args.has("--with-keys")
    if withKeys { printErr("Confirm with Touch ID or your password in Wombat…") }
    var request = Control.Request(.export, name: name)
    request.includeSecrets = withKeys
    let r = try call(request, timeout: withKeys ? 120 : 15)
    print(r.config ?? "", terminator: "")
}

func cmdRename(_ args: Args) throws {
    var request = Control.Request(.rename, name: try requireName(args))
    request.newName = try requireName(args, 1, "new name")
    printErr("Waiting for approval in Wombat…")
    printTunnels(try call(request).tunnels ?? [])
}

func cmdDelete(_ args: Args) throws {
    let name = try requireName(args)
    printErr("Waiting for approval in Wombat…")
    _ = try call(Control.Request(.delete, name: name), timeout: 300)
    print("Deleted \(safe(name)).")
}

func cmdOnDemand(_ args: Args) throws {
    let name = try requireName(args)
    let action = try requireName(args, 1, "on, off, trust or untrust")
    let current = try call(Control.Request(.status, name: name)).tunnels?.first
    var rules = current?.onDemandRules ?? Control.OnDemand(enabled: false)
    switch action {
    case "on":
        rules.enabled = true
        if args.has("--no-wifi") { rules.onWiFi = false }
        if args.has("--no-ethernet") { rules.onEthernet = false }
        if args.has("--wifi") { rules.onWiFi = true }
        if args.has("--ethernet") { rules.onEthernet = true }
    case "off":
        rules.enabled = false
    case "trust":
        let ssid = try requireName(args, 2, "Wi-Fi name")
        if !rules.trustedSSIDs.contains(ssid) { rules.trustedSSIDs.append(ssid) }
    case "untrust":
        let ssid = try requireName(args, 2, "Wi-Fi name")
        rules.trustedSSIDs.removeAll { $0 == ssid }
    default:
        throw Usage(message: "ondemand: expected on, off, trust or untrust")
    }
    var request = Control.Request(.onDemand, name: name)
    request.onDemand = rules
    // Changes that lower protection, or switch off another tunnel, ask in the app (quality-6 L6).
    if action != "untrust" { printErr("Waiting for Wombat (approve there if it asks)…") }
    let r = try call(request)
    if args.json { printJSON(r.tunnels ?? []); return }
    let t = r.tunnels?.first?.onDemandRules ?? rules
    print("on-demand: \(t.enabled ? "on" : "off")  wifi: \(t.onWiFi ? "yes" : "no")  ethernet: \(t.onEthernet ? "yes" : "no")")
    if !t.trustedSSIDs.isEmpty { print("trusted wi-fi: \(t.trustedSSIDs.map(safe).joined(separator: ", "))") }
}

func cmdKillSwitch(_ args: Args) throws {
    let name = try requireName(args)
    let state = try requireName(args, 1, "on or off")
    guard state == "on" || state == "off" else { throw Usage(message: "killswitch: expected on or off") }
    var request = Control.Request(.protection, name: name)
    // Same default as the app for full tunnels: the local network stays blocked unless asked
    // for (TunnelVision / LocalNet; audit Q2-M3). --block-lan is still accepted.
    // --allow-discovery (Bonjour/AirPlay through the kill switch, issue #2) needs the local
    // network allowed, so it implies --allow-lan; with the kill switch off it has no effect.
    let discovery = args.has("--allow-discovery")
    if discovery && state == "off" { throw Usage(message: "killswitch: --allow-discovery is a kill switch exception; with the kill switch off, discovery already works") }
    let allowLAN = args.has("--allow-lan") || discovery
    request.protection = Control.Protection(killSwitch: state == "on", allowLAN: allowLAN, allowDiscovery: discovery)
    if state == "off" { printErr("Confirm with Touch ID or your password in Wombat…") }
    else if allowLAN { printErr("Waiting for Wombat (approve there if it asks)…") }
    let r = try call(request)
    let p = r.tunnels?.first?.protection
    var line = "kill switch: \(p?.killSwitch == true ? "on" : "off")  local network: \(p?.allowLAN == false ? "blocked" : "allowed")"
    if p?.killSwitch == true, p?.allowLAN == true { line += "  discovery: \(p?.allowDiscovery == true ? "allowed" : "blocked")" }
    print(line)
}

func cmdLog(_ args: Args) throws {
    let r = try call(Control.Request(.log, name: try requireName(args)))
    // Cleaned again here: a log line can hold gateway text, and a terminal acts on escapes.
    for line in r.log ?? [] { print(TunnelName.line(line)) }
}

/// The app's Save Diagnostics report, plus what only macOS saw: nesessionmanager's public
/// lines about these VPNs (starts, stops and why: superseded, the extension exited), which no
/// Wombat log has. The app can't read the system log (sandbox); the CLI can.
func cmdDiagnostics(_ args: Args) throws {
    let hide = args.has("--hide-servers")
    var request = Control.Request(.diagnostics, name: args.positional.first)
    request.hideServers = hide
    let r = try call(request)
    var text = r.report ?? ""
    let names = r.vpnNames ?? []
    if !names.isEmpty {
        let last = args.options["--last"] ?? "30m"
        // nesessionmanager names a session "NESMVPNSession[Primary Tunnel:<name>:<UUID>…]": match
        // ":<name>:", not the bare name, so a short name doesn't pull in other apps' lines.
        let quoted = names.map { name in
            let escaped = name.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
            return "eventMessage CONTAINS \":\(escaped):\""
        }
        let result = run("/usr/bin/log", ["show", "--last", last, "--info", "--style", "compact", "--predicate",
                                          "process == \"nesessionmanager\" AND (\(quoted.joined(separator: " OR ")))"])
        var lines = result.status == 0
            ? result.output.split(separator: "\n").map(String.init).filter { !$0.hasPrefix("Timestamp") }.suffix(400).map { LogScrubber.scrub($0) }
            : ["(could not read the system log: /usr/bin/log exited with \(result.status))"]
        if hide {
            var hider = ServerHider(servers: r.servers ?? [], vpnNames: names)
            lines = lines.map { hider.hide($0) }
        }
        text += "\nmacOS VPN sessions (nesessionmanager, last \(last), \(lines.count) line(s)\(hide ? "; placeholders numbered separately from the sections above" : "")):\n"
        text += (lines.isEmpty ? ["    (none)"] : lines.map { "    \($0)" }).joined(separator: "\n") + "\n"
    }
    guard let path = args.options["-o"] ?? args.options["--output"] else { return print(text, terminator: "") }
    let url = URL(fileURLWithPath: (path as NSString).expandingTildeInPath)
    // 0600 from the start: unless hidden, the report names your servers.
    do { try PrivateFile.write(Data(text.utf8), to: url.path) } catch {
        printErr("wombat: \(error.localizedDescription)")
        exit(Exit.failure.rawValue)
    }
    print("Wrote \(url.path)\(hide ? "" : " (it names your servers; add --hide-servers before posting it publicly)")")
}

// MARK: Offline

func cmdCheck(_ args: Args) throws {
    guard !args.positional.isEmpty else { throw Usage(message: "check: give one or more files (or -)") }
    struct FileReport: Encodable {
        let file: String
        let valid: Bool
        /// "wireguard", "amneziawg" or "anyconnect"; nil when the file doesn't parse.
        var `protocol`: String?
        let diagnostics: [String]
        let findings: [Finding]
    }
    var reports: [FileReport] = []
    var failed = false
    for path in args.positional {
        let text: String
        do { text = try readInput(path) } catch let e as Usage {
            reports.append(FileReport(file: path, valid: false, diagnostics: [e.message], findings: []))
            failed = true
            continue
        }
        if OpenConnectFile.looksLikeProfile(text) {
            let profile = OpenConnectFile.parse(text)
            // Routes and DNSDomains (issue #5), including that the kill switch can't be on with Routes.
            let findings = profile.profile.map(ConfigReview.review(profile:)) ?? []
            if profile.profile == nil || (args.has("--strict") && findings.contains { $0.level == .risk }) { failed = true }
            reports.append(FileReport(file: path, valid: profile.profile != nil, protocol: profile.profile == nil ? nil : "anyconnect",
                                      diagnostics: profile.diagnostics.map(\.description), findings: findings))
            continue
        }
        let result = WgQuick.parse(text)
        let findings = result.configuration.map(ConfigReview.review) ?? []
        let valid = result.configuration != nil
        if !valid || (args.has("--strict") && findings.contains { $0.level == .risk }) { failed = true }
        reports.append(FileReport(file: path, valid: valid, protocol: result.configuration?.protocolName,
                                  diagnostics: result.diagnostics.map(\.description), findings: findings))
    }
    if args.json {
        printJSON(reports)
    } else {
        for r in reports {
            print("\(r.valid ? paint("✓", "32") : paint("✕", "31")) \(bold(shown(r.file)))\(r.protocol.map { $0 == "wireguard" ? "" : dim("  \($0)") } ?? "")")
            for d in r.diagnostics { print("  \(d.hasPrefix("error") ? paint(d, "31") : paint(d, "33"))") }
            for f in r.findings {
                let label = f.level == .risk ? paint("risk", "31") : f.level == .warning ? paint("warning", "33") : dim("info")
                print("  \(label): \(f.message)")
            }
        }
    }
    if failed { exit(Exit.failure.rawValue) }
}

func cmdPubkey() throws {
    let input = String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self)
        .trimmingCharacters(in: .whitespacesAndNewlines)
    guard let key = WireGuardKey(base64: input) else {
        printErr("wombat pubkey: expected a base64 private key on stdin")
        exit(Exit.failure.rawValue)
    }
    print(KeyPair.publicKey(for: key).base64)
}

// MARK: Diagnostics

@discardableResult
func run(_ path: String, _ arguments: [String], capture: Bool = true) -> (status: Int32, output: String) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: path)
    p.arguments = arguments
    let pipe = Pipe()
    if capture { p.standardOutput = pipe; p.standardError = pipe }
    do { try p.run() } catch { return (127, "") }
    let data = capture ? pipe.fileHandleForReading.readDataToEndOfFile() : Data()
    p.waitUntilExit()
    return (p.terminationStatus, String(decoding: data, as: UTF8.self))
}

func cmdLogs(_ args: Args) -> Never {
    let predicate = "subsystem == \"\(AppIdentity.logSubsystem)\""
    var arguments: [String]
    if args.has("-f", "--follow") {
        arguments = ["stream", "--level", "debug", "--style", "compact", "--predicate", predicate]
    } else {
        arguments = ["show", "--last", args.options["--last"] ?? "1h", "--debug", "--style", "compact", "--predicate", predicate]
    }
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/log")
    p.arguments = arguments
    do { try p.run() } catch { printErr("wombat: cannot run /usr/bin/log"); exit(Exit.failure.rawValue) }
    signal(SIGINT, SIG_IGN)  // let `log` handle Ctrl-C and exit cleanly
    p.waitUntilExit()
    exit(p.terminationStatus)
}

func cmdRoutes() {
    let out = run("/usr/sbin/netstat", ["-rn"]).output
    let lines = out.split(separator: "\n")
    var printed = false
    for line in lines {
        let s = String(line)
        if s.hasPrefix("Internet") || s.hasPrefix("Destination") { print(bold(s)); continue }
        if s.split(separator: " ", omittingEmptySubsequences: true).last?.hasPrefix("utun") == true {
            print(s)
            printed = true
        }
    }
    if !printed { print(dim("No routes through utun interfaces. Is a tunnel connected?")) }
}

/// Reads `scutil --dns` and reports which resolvers are bound to tunnel interfaces. With a full
/// tunnel, the first resolver should be the tunnel's; a non-tunnel default resolver is a leak.
func cmdDNS() {
    let out = run("/usr/sbin/scutil", ["--dns"]).output
    let sections = out.components(separatedBy: "\nresolver #").dropFirst()
    var defaultResolver: (servers: [String], interface: String?)?
    print(bold("Resolvers (scutil --dns, first section):"))
    for section in sections {
        if section.contains("DNS configuration (for scoped queries)") { break }
        let lines = section.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
        let servers = lines.filter { $0.hasPrefix("nameserver[") }.compactMap { $0.split(separator: ":", maxSplits: 1).last.map { $0.trimmingCharacters(in: .whitespaces) } }
        let domain = lines.first { $0.hasPrefix("domain ") }?.split(separator: ":", maxSplits: 1).last.map { $0.trimmingCharacters(in: .whitespaces) }
        let interface = lines.first { $0.hasPrefix("if_index") }.flatMap { $0.split(separator: "(").last?.dropLast().description }
        guard !servers.isEmpty else { continue }
        let tunneled = interface?.hasPrefix("utun") == true
        print("  \(tunneled ? paint("tunnel", "32") : dim("local "))  \(servers.joined(separator: ", "))\(domain.map { "  for \($0)" } ?? "  (default)")\(interface.map { "  via \($0)" } ?? "")")
        if domain == nil, defaultResolver == nil { defaultResolver = (servers, interface) }
    }
    let netstat = run("/usr/sbin/netstat", ["-rn", "-f", "inet"]).output
    let defaultViaTunnel = netstat.split(separator: "\n").contains { $0.hasPrefix("default") && $0.contains("utun") }
        || netstat.split(separator: "\n").contains { ($0.hasPrefix("0/1") || $0.hasPrefix("128.0/1")) && $0.contains("utun") }
    print("")
    if defaultViaTunnel {
        print("Default route goes through a tunnel. DNS queries to the servers above leave through it too, unless a resolver is scoped to another interface.")
    } else {
        print("Default route does not go through a tunnel (split tunnel or disconnected): only queries for tunnel-scoped domains use the tunnel.")
    }
}

func cmdDoctor(_ args: Args) {
    func line(_ ok: Bool?, _ title: String, _ detail: String = "") {
        let mark = ok == nil ? paint("–", "33") : ok! ? paint("✓", "32") : paint("✕", "31")
        print("\(mark) \(title)\(detail.isEmpty ? "" : dim("  \(detail)"))")
    }
    let appURL = NSWorkspace.shared.urlForApplication(withBundleIdentifier: AppIdentity.appBundleID)
    line(appURL != nil, "App installed", appURL?.path ?? "bundle \(AppIdentity.appBundleID) not found")
    if let appURL { line(appURL.path.hasPrefix("/Applications/"), "App is in /Applications", "network extensions only activate from there") }
    let running = !NSRunningApplication.runningApplications(withBundleIdentifier: AppIdentity.appBundleID).isEmpty
    line(running, "App running", running ? "" : "wombat start")
    let ext = run("/usr/bin/systemextensionsctl", ["list"]).output
    // After an update the old build stays listed ("terminated waiting to uninstall on reboot")
    // next to the new one, so prefer the active line.
    let extLines = ext.split(separator: "\n").filter { $0.contains(AppIdentity.extensionBundleID) }
    let extLine = (extLines.first { $0.contains("activated enabled") } ?? extLines.first).map(String.init)
    line(extLine?.contains("activated enabled"), "Network extension", extLine?.trimmingCharacters(in: .whitespaces) ?? "not installed; open the app")
    // The OpenConnect extension is installed only once there is an AnyConnect VPN.
    let ocLines = ext.split(separator: "\n").filter { $0.contains(AppIdentity.openConnectExtensionBundleID) }
    let ocLine = (ocLines.first { $0.contains("activated enabled") } ?? ocLines.first).map(String.init)
    line(ocLine == nil ? nil : ocLine!.contains("activated enabled"), "OpenConnect extension (AnyConnect)",
         ocLine?.trimmingCharacters(in: .whitespaces) ?? "not installed (only needed for AnyConnect VPNs)")
    line(FileManager.default.fileExists(atPath: Client.socketPath), "Control socket", Client.socketPath)
    // macOS's VPN daemon can run out of file descriptors after weeks of uptime; it then fails
    // extension validation with a misleading "NetworkExtension key must be a non-empty
    // dictionary" and breaks other VPNs' on-demand too. Only restarting it helps. The daemon is
    // identified by uid, parent, path and start time (`VPNDaemonProcess`), the log by path, and
    // only the running daemon's lines count (the killed one's stay in the window; 2026-12-07).
    let daemon = VPNDaemonProcess.identity()
    var exhausted = 0
    if let daemon {
        let recent = run("/usr/bin/log", ["show", "--last", "1h", "--style", "compact", "--predicate",
                                          VPNDaemonEvidence.logPredicate]).output
        exhausted = VPNDaemonEvidence.errorCount(log: recent, pid: daemon.pid)
        line(exhausted == 0, "macOS VPN daemon (nesessionmanager)",
             exhausted == 0 ? "no file-descriptor errors in the last hour"
                 : "out of file descriptors (\(exhausted) errors in the last hour): run `wombat doctor --fix` or restart the Mac")
    } else {
        line(nil, "macOS VPN daemon (nesessionmanager)", "not running or not identifiable; macOS starts it on demand")
    }
    if let r = try? Client.send(Control.Request(.version), launch: false) {
        let mine = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?"
        line(r.version == mine, "App answers", "app \(r.version ?? "?"), cli \(mine)")
    } else {
        line(false, "App answers", "no reply on the socket")
    }
    if args.has("--fix") { fixVPNDaemon(daemon: daemon, logErrors: exhausted) }
}

/// `wombat doctor --fix`: shows what fills nesessionmanager up, then restarts exactly that
/// process, with the user's own sudo in their own terminal (no helper, no sudoers: CLAUDE.md
/// constraint 5). The app retries a refused extension update by itself once the daemon has
/// restarted, and connects its VPNs again. Reviews 15: the daemon is pinned by pid AND start time
/// and re-checked right before the kill (M-02, L1); `lsof` is the evidence that decides, since
/// a log line can be forged by a VPN's name (L1/L3 Fable); paths are sanitized (L2).
/// 2026-12-07: 2,532 descriptors to another app's URL-filter prefilter file after 19 days.
func fixVPNDaemon(daemon: ExtensionService.DaemonIdentity?, logErrors: Int) -> Never {
    print("")
    guard let daemon else {
        printErr("wombat: nesessionmanager isn't running or can't be identified; nothing to restart.")
        exit(Exit.failure.rawValue)
    }
    // The log only says where to look (the last hour; a banner may be older): lsof decides.
    if logErrors == 0 { print("No file-descriptor errors in the last hour; checking its open files anyway.") }
    guard isatty(STDIN_FILENO) != 0, isatty(STDOUT_FILENO) != 0 else {
        printErr("wombat: --fix needs a terminal (sudo asks for your password). Or restart the Mac.")
        exit(Exit.failure.rawValue)
    }
    print("Checking which files macOS's VPN daemon has open needs sudo, which asks for your password.")
    guard run("/usr/bin/sudo", ["-v"], capture: false).status == 0 else {
        printErr("wombat: sudo failed; nothing was restarted.")
        exit(Exit.failure.rawValue)
    }
    // Don't leave sudo open in this terminal (`exit` skips `defer`, so every exit goes through this).
    func done(_ code: Exit) -> Never { _ = run("/usr/bin/sudo", ["-k"]); exit(code.rawValue) }
    let pid = String(daemon.pid)
    let lsof = run("/usr/bin/sudo", ["-n", "/usr/sbin/lsof", "-n", "-P", "-F", "n", "-p", pid])
    let counts = VPNDaemonEvidence.tally(lsof: lsof.output)
    let total = counts.values.reduce(0, +)
    // lsof exits 1 with output when some files can't be described; no output at all is a failure.
    guard total > 0, VPNDaemonProcess.identity() == daemon else {
        printErr("wombat: couldn't list nesessionmanager's open files (lsof exited \(lsof.status)); nothing was restarted.")
        done(.failure)
    }
    print("nesessionmanager (pid \(pid)) has \(total) open files.")
    let leaks = VPNDaemonEvidence.leaks(counts)
    for leak in leaks {
        let shown = TunnelName.line(leak.path)
        print("  \(leak.count) × \(shown.count > 160 ? String(shown.prefix(160)) + "…" : shown)")
    }
    guard total >= VPNDaemonEvidence.exhaustedFiles else {
        print("That isn't enough to run out of file descriptors, so it wasn't restarted. If an extension")
        print("update still fails, restart the Mac.")
        done(.failure)
    }
    if !leaks.isEmpty {
        print("One file opened that often usually points at the app or extension leaking it (macOS's")
        print("daemon does the opening for it). Report it to that app's developer.")
    }
    print("")
    print("Restarting it disconnects every VPN on this Mac, from any app. VPNs with on demand come")
    print("back by themselves; connect the others again. Until a VPN is connected again, its kill")
    print("switch may not block traffic. While it's open, Wombat retries a refused update and connects")
    print("its WireGuard and Tailnet VPNs again; AnyConnect VPNs need a new sign-in.")
    print("Restart it now? [y/N] ", terminator: "")
    guard let answer = readLine(), ["y", "yes"].contains(answer.lowercased()) else {
        print("Not restarted.")
        done(.failure)
    }
    // The same process that was examined, or nothing (pid reuse, a restart meanwhile).
    guard VPNDaemonProcess.identity() == daemon else {
        print("nesessionmanager has changed since it was examined (it restarted?); nothing was restarted. Run `wombat doctor` again.")
        done(.failure)
    }
    guard run("/usr/bin/sudo", ["-n", "/bin/kill", "-TERM", pid], capture: false).status == 0 else {
        printErr("wombat: couldn't restart nesessionmanager.")
        done(.failure)
    }
    for _ in 0..<20 {
        usleep(500_000)
        if let now = VPNDaemonProcess.identity(), now != daemon {
            print("Restarted (pid \(now.pid)). If Wombat is open and was waiting to install an update, it retries by itself (or click Try Again).")
            done(.ok)
        }
    }
    if VPNDaemonProcess.identity() == daemon {
        print("It didn't stop. Restart the Mac instead.")
    } else {
        print("Stopped; macOS hasn't started it again yet. It normally does within a few seconds; if not, restart the Mac.")
    }
    done(.failure)
}

/// Tunnel names for shell completion, one sanitized name per line; never launches the app
/// (Q2-L1). `--state` adds a tab and the state. After a command, only the tunnels it applies
/// to: `up`/`connect` the ones not connected, `down`/`disconnect` the connected ones (all, when
/// none match). From the app when it's running (2 s cap), else from macOS (SystemTunnels.swift).
func cmdNames(_ args: Args) {
    var tunnels: [(name: String, status: String)]
    if let r = try? Client.send(Control.Request(.list), timeout: 2, launch: false) {
        tunnels = (r.tunnels ?? []).map { ($0.name, $0.status) }
    } else {
        tunnels = SystemTunnels.list().map { ($0.name, $0.status) }
    }
    let live: Set = ["connected", "connecting", "reasserting"]
    let wanted: ((String) -> Bool)? = switch args.positional.first {
    case "up", "connect": { !live.contains($0) }
    case "down", "disconnect": { live.contains($0) }
    default: nil
    }
    if let wanted, tunnels.contains(where: { wanted($0.status) }) { tunnels = tunnels.filter { wanted($0.status) } }
    for t in tunnels { print(args.has("--state") ? "\(safe(t.name))\t\(safe(t.status))" : safe(t.name)) }
}

/// Prints a completion script, or sets them up (CompletionSetup.swift). The scripts live in
/// completions/ in the repository and ship in the app at Contents/Resources/completions, where
/// the Homebrew cask and `completion install` link them from. Tunnel names come from `wombat _names`.
func cmdCompletion(_ args: Args) throws {
    if let action = args.positional.first, ["install", "uninstall", "status"].contains(action) {
        try CompletionSetup.run(action, args)
    }
    guard let shell = args.positional.first.flatMap(CompletionShell.init(rawValue:)) else {
        throw Usage(message: "completion: expected zsh, bash or fish (or install, uninstall, status)")
    }
    let url = bundledCompletionURL(shell.bundledName)
    guard let script = try? String(contentsOf: url, encoding: .utf8) else {
        printErr("wombat: no completion script at \(url.path); use the wombat inside Wombat.app")
        exit(Exit.failure.rawValue)
    }
    print(script, terminator: "")
}

func cmdInstallSkill(_ args: Args) throws {
    let dir = URL(fileURLWithPath: ((args.options["--dir"] ?? "~/.claude/skills/wombat") as NSString).expandingTildeInPath)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    let skill = """
    ---
    name: wombat
    description: Control WireGuard, AmneziaWG and Cisco AnyConnect VPNs on this Mac with the `wombat` CLI (Wombat app). Use when asked to connect/disconnect a VPN or WireGuard tunnel, check VPN status, inspect handshakes/transfer, lint a wg-quick .conf or .anyconnect profile, generate WireGuard keys, or debug routing/DNS through a tunnel.
    ---

    # wombat CLI

    - `wombat status --json`: tunnels with status (connected, disconnected, …), on-demand, kill switch, protocol (wireguard, amneziawg or anyconnect).
    - `wombat up <name>` / `wombat down [name]`: connect / disconnect (no name = all). Exit 0 on success. An AnyConnect VPN (protocol anyconnect) first opens a sign-in window in the Wombat app (password, Okta, Duo, or single sign-on): tell the user to sign in there; the command waits up to about 5 minutes.
    - `wombat show <name> --json`: peers, endpoints, latest handshake, rx/tx bytes.
    - `wombat check <file> [--strict] [--json]`: lint wg-quick files and .anyconnect profiles offline (AmneziaWG 1.0-2.0 keys included); exit 1 on errors (and on risks with --strict).
    - `(umask 077; wombat genkey > priv) && wombat pubkey < priv`: key pair (the private key file is readable only by you; keep it out of git); `wombat genpsk` for a preshared key.
    - `wombat logs --last 10m` (or `-f`): app and tunnel logs. `wombat routes`, `wombat dns`, `wombat doctor` for debugging.
    - `wombat diagnostics <name> --hide-servers -o report.txt`: a secret-free report (settings, last log) for a bug report.

    Rules:
    - Never ask for or print private keys. `wombat export <name>` prints a config with keys hidden; `--with-keys` requires the user's Touch ID, so only use it when the user asks.
    - `wombat import` and `wombat delete` wait for the user to approve in the app; tell the user to look for the dialog.
    - Exit codes: 0 ok, 1 failed, 2 usage error, 3 the app is unreachable (`wombat start`, then `wombat doctor`).
    """
    let file = dir.appendingPathComponent("SKILL.md")
    try skill.write(to: file, atomically: true, encoding: .utf8)
    print("Wrote \(file.path)")
}

func cmdStop() {
    for app in NSRunningApplication.runningApplications(withBundleIdentifier: AppIdentity.appBundleID) { app.terminate() }
    print("Wombat quit. Connected tunnels and on-demand rules keep running in the system.")
}

// MARK: Dispatch

var raw = Array(CommandLine.arguments.dropFirst())
let command = raw.isEmpty ? "status" : raw.removeFirst()
do {
    let args = try Args(raw)
    switch command {
    case "status", "list", "ls": try cmdStatus(args)
    case "up", "connect": try cmdUpDown(args, up: true)
    case "down", "disconnect": try cmdUpDown(args, up: false)
    case "toggle": try cmdToggle(args)
    case "show": try cmdShow(args)
    case "import": try cmdImport(args)
    case "export": try cmdExport(args)
    case "rename": try cmdRename(args)
    case "delete", "rm": try cmdDelete(args)
    case "ondemand": try cmdOnDemand(args)
    case "killswitch": try cmdKillSwitch(args)
    case "log": try cmdLog(args)
    case "logs": cmdLogs(args)
    case "diagnostics": try cmdDiagnostics(args)
    case "routes": cmdRoutes()
    case "dns", "dnsleak": cmdDNS()
    case "doctor": cmdDoctor(args)
    case "check", "lint": try cmdCheck(args)
    case "genkey": print(KeyPair.generatePrivateKey().base64)
    case "genpsk": print(KeyPair.generatePresharedKey().base64)
    case "pubkey": try cmdPubkey()
    case "completion": try cmdCompletion(args)
    case "install-skill", "install-skills": try cmdInstallSkill(args)
    case "start": try Client.startApp(); print("Wombat started.")
    case "_names": cmdNames(args)
    case "stop", "quit": cmdStop()
    case "version", "--version", "-v":
        print("wombat \(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "dev")")
    case "help", "--help", "-h": print(usage)
    default: throw Usage(message: "unknown command \"\(command)\"")
    }
} catch let error as Usage {
    printErr("wombat: \(error.message)\nRun `wombat help` for usage.")
    exit(Exit.usage.rawValue)
} catch is Client.Unreachable {
    printErr("wombat: cannot reach the Wombat app. Try `wombat start`, then `wombat doctor`.")
    exit(Exit.unreachable.rawValue)
} catch let error as CustomStringConvertible & Error {
    printErr("wombat: \(error.description)")
    exit(Exit.failure.rawValue)
} catch {
    printErr("wombat: \(error.localizedDescription)")
    exit(Exit.failure.rawValue)
}
