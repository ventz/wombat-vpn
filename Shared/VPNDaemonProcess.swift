import Darwin
import TunnelCore

/// macOS's VPN daemon (nesessionmanager), found the same way by the app and the CLI. A process
/// counts only if its name, effective AND real uid 0, parent launchd and executable path all
/// match, and only if exactly one does: a same-named process of another account (a symlink named
/// nesessionmanager to a setuid binary keeps the caller's real uid) can't pose as it, so it can't
/// fake a restart for the app's retry or the CLI's evidence (reviews 15: Fable M2/M3, L1, M-02).
/// sysctl(KERN_PROC_ALL) and proc_pidpath both work inside the app sandbox, real uid and parent
/// included (tested 2026-12-07 with a sandboxed app bundle).
enum VPNDaemonProcess {
    static func identity() -> ExtensionService.DaemonIdentity? {
        var mib = [CTL_KERN, KERN_PROC, KERN_PROC_ALL]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 0 else { return nil }
        let stride = MemoryLayout<kinfo_proc>.stride
        var procs = [kinfo_proc](repeating: kinfo_proc(), count: size / stride + 32)
        size = procs.count * stride
        guard sysctl(&mib, 3, &procs, &size, nil, 0) == 0 else { return nil }
        var found: [ExtensionService.DaemonIdentity] = []
        for var p in procs.prefix(size / stride)
        where p.kp_eproc.e_ucred.cr_uid == 0 && p.kp_eproc.e_pcred.p_ruid == 0 && p.kp_eproc.e_ppid == 1 {
            let name = withUnsafeBytes(of: &p.kp_proc.p_comm) {
                String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self)
            }
            guard name == "nesessionmanager" else { continue }
            var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
            guard proc_pidpath(p.kp_proc.p_pid, &buf, UInt32(buf.count)) > 0,
                  String(cString: buf) == VPNDaemonEvidence.imagePath else { continue }
            found.append(.init(pid: p.kp_proc.p_pid, started: p.kp_proc.p_starttime.tv_sec))
        }
        return found.count == 1 ? found[0] : nil
    }
}
