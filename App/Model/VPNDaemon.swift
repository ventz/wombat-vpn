import Darwin
import Foundation
import Security
import TunnelCore

/// macOS's VPN daemon (nesessionmanager) as the sandboxed app can see it, and the app's own copy
/// of an extension. Both feed the "extension category returned error" banner (2026-12-07): the
/// daemon, out of file descriptors, refused a correctly signed 1.4.11 until it was restarted.
enum VPNDaemon {
    /// nesessionmanager's pid and start time (`VPNDaemonProcess`, shared with the CLI).
    static func identity() -> ExtensionService.DaemonIdentity? { VPNDaemonProcess.identity() }

    /// What the banner's Copy Command button copies: this app's own CLI by its full path, quoted
    /// for the shell, so it works without the CLI on PATH and runs the doctor's checks before
    /// any restart (reviews 15, M-01 / L-03), rather than a bare `sudo killall`.
    static var fixCommand: String {
        let cli = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/wombat").path
        return "'" + cli.replacingOccurrences(of: "'", with: "'\\''") + "' doctor --fix"
    }

    /// Checks the app's bundled copy of the extension: a valid Developer ID signature from our
    /// team for that identifier (`CodeSigning.requirement`, strict, nested code, every
    /// architecture) and the system-extension packet tunnel entitlement. Hashes the whole
    /// extension, so call it off the main actor. `.unknown` in Debug builds (they carry the plain
    /// entitlement) or when the bundle can't be read. Reviews 15 (L3, L4 Fable, M-01): before,
    /// no requirement was checked and the entitlements were never returned.
    nonisolated static func checkBundledExtension(identifier: String) -> ExtensionService.BundleCheck {
        #if DEBUG
        return .unknown
        #else
        let url = Bundle.main.bundleURL
            .appendingPathComponent("Contents/Library/SystemExtensions/\(identifier).systemextension")
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code else { return .unknown }
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(CodeSigning.requirement(identifier: identifier) as CFString, [], &requirement) == errSecSuccess
        else { return .unknown }
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate | kSecCSCheckNestedCode)
        let status = SecStaticCodeCheckValidity(code, flags, requirement)
        // Only a verdict about the signature blames this copy; an I/O error or a copy being
        // replaced mid-check (a Sparkle install) proves nothing (security-15b N7).
        let verdicts: Set<OSStatus> = [errSecCSUnsigned, errSecCSSignatureFailed, errSecCSSignatureInvalid,
                                       errSecCSReqFailed, errSecCSBadResource, errSecCSResourcesNotSealed,
                                       errSecCSResourcesNotFound, errSecCSResourcesInvalid, errSecCSBadMainExecutable,
                                       errSecCSInfoPlistFailed, errSecCSBadNestedCode]
        guard status == errSecSuccess else { return verdicts.contains(status) ? .unsound : .unknown }
        var info: CFDictionary?
        let infoFlags = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSRequirementInformation)
        guard SecCodeCopySigningInformation(code, infoFlags, &info) == errSecSuccess,
              let dict = info as? [String: Any] else { return .unknown }
        let ents = dict[kSecCodeInfoEntitlementsDict as String] as? [String: Any] ?? [:]
        let ne = ents["com.apple.developer.networking.networkextension"] as? [String] ?? []
        return ne.contains("packet-tunnel-provider-systemextension") ? .sound : .unsound
        #endif
    }
}
