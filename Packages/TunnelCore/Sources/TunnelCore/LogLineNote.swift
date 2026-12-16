import Foundation

/// Plain-language notes for log lines that look like errors but usually aren't, shown as an
/// info button beside the line in the Log tab (user, 2026-12-16: "these may be worth calling out
/// ... since I am sure others will ask"). Documented in docs/OPENCONNECT.md under
/// "Log lines that look worse than they are"; keep the two in step.
///
/// A note only explains; it never changes what Wombat does. Lines are matched by the start of
/// the message (after the timestamp), so a gateway's own text later in a line can't pick up a
/// reassuring note.
public enum LogLineNote {
    struct Entry {
        let prefix: String
        let note: String
    }

    static let entries: [Entry] = [
        Entry(prefix: "Server certificate verify failed: ",
              note: "Expected on every AnyConnect connect. The VPN library has no list of trusted certificate authorities of its own, so it always reports this. Wombat checks the gateway's certificate itself: it must be the one seen at sign-in, and trusted by macOS unless you pinned it under Advanced. If that check failed, the VPN would stop with its own message instead of connecting."),
        Entry(prefix: "Unknown DTLS packet type ",
              note: "A fast-channel (DTLS) packet of a type AnyConnect doesn't define arrived, usually a packet that was reordered or damaged on the way. It was dropped and the session went on. One now and then is harmless. If they keep appearing, or the VPN drops right after one, save diagnostics and report it."),
        Entry(prefix: "Detected MTU of ",
              note: "The network path to the gateway carries smaller packets than the gateway offered. Wombat lowers the tunnel's packet size to match (the next line says \"Tunnel MTU lowered\"). Traffic keeps working, a little less efficiently."),
        Entry(prefix: "DTLS MTU reduced to ",
              note: "The fast channel (DTLS) needs smaller packets on this network. Wombat lowers the tunnel's packet size to match (the next line says \"Tunnel MTU lowered\")."),
        Entry(prefix: "Tunnel MTU lowered to ",
              note: "Wombat made the tunnel's packets smaller to fit the network path, so large transfers keep working. Nothing to do."),
        Entry(prefix: "Could not lower the tunnel MTU",
              note: "macOS refused the smaller packet size, so large packets may be lost: pages may stall while pings still work. Turn off DTLS for this VPN under Advanced and connect again, and report it if it keeps happening."),
        Entry(prefix: "Read error on TLS session: ",
              note: "The main connection to the gateway was cut (5 means the network or the gateway closed it without a goodbye, e.g. after a Wi-Fi change or a gateway timeout). The VPN reconnects by itself with the same sign-in; if \"Reconnected to the gateway\" follows, nothing was lost but a moment of traffic."),
        Entry(prefix: "Write error on TLS session: ",
              note: "The main connection to the gateway was cut while sending. The VPN reconnects by itself with the same sign-in; if \"Reconnected to the gateway\" follows, nothing to do."),
        Entry(prefix: "DTLS Dead Peer Detection detected dead peer",
              note: "The fast channel (DTLS) stopped answering for a moment, often after Wi-Fi changes or sleep. Traffic continues over the main connection while it reconnects. If it keeps happening, turn off DTLS for this VPN under Advanced."),
        Entry(prefix: "Dropped an unexpected compressed DTLS packet",
              note: "The gateway sent a compressed packet although compression wasn't agreed on. Wombat drops it instead of ending the session; after three in a minute it uses the main connection only for this session."),
    ]

    /// The note for a Log tab line (`<timestamp> <message>`, or a bare message), or nil.
    public static func note(for line: String) -> String? {
        let message = Self.message(of: line)
        return entries.first { message.hasPrefix($0.prefix) }?.note
    }

    /// The message after an ISO 8601 timestamp, or the whole line when it has none.
    static func message(of line: String) -> Substring {
        let text = Substring(line)
        guard let space = text.firstIndex(of: " "),
              text[..<space].count >= 20,
              text.first?.isNumber == true,
              text[..<space].hasSuffix("Z") else { return text }
        return text[text.index(after: space)...]
    }
}
