# OpenConnect in Wombat

Wombat's Cisco AnyConnect support runs the tunnel on **libopenconnect 9.21** (LGPL-2.1,
© David Woodhouse and contributors, <https://www.infradead.org/openconnect/>) with
**OpenSSL 3.5 LTS** (Apache-2.0). Neither source tree is checked in: `scripts/build-openconnect.sh`
downloads the release tarballs, checks them against SHA-256 pins, and builds universal static
libraries into `build/openconnect/`.

## What Wombat changes

Thirteen patches, applied by `scripts/patch-openconnect.py` as checked substitutions (the build
fails if an anchor moves). 1-11 are security fixes found in Wombat's audits (round 5b,
2026-10-16); 12 keeps a stray DTLS record from ending the session (2026-11-20); 13 logs the TLS
key exchange, post-quantum or not (2026-12-04):

1. `cstp.c`: the gateway's MTU (`X-CSTP-MTU`, `X-DTLS-MTU`) must be 1-16384. Unbounded, a value
   near 2^31 wrapped `alloc_pkt`'s `int` size to a 2 KB buffer that the CSTP read could then fill
   with up to 2 GB: a heap overwrite any hostile gateway could trigger in upstream 9.21.
2. `cstp.c`: `X-CSTP-Base-MTU` bounded the same way.
3. `cstp.c`: at most 4096 `X-CSTP-`/`X-DTLS-` headers per CONNECT reply (memory exhaustion).
4. `openconnect-internal.h`: `alloc_pkt` refuses a negative or larger-than-1 MiB length, so no
   path can wrap the packet size.
5. `cstp.c`: a compression the client didn't request is refused (Wombat requests none), so the
   gateway can't switch on a C decompressor it feeds.
6. `cstp.c`: deflate payloads shorter than their 4-byte checksum are refused (`avail_in` underflow).
7. `cstp.c`: the server-disconnect message is terminated inside its buffer (off-by-one write).
8. `cstp.c`: the CSTP incoming queue is bounded like DTLS's (`max_qlen`).
9. `cstp.c`: the HTTP 503 header loop stops on read errors (it could spin forever).
10. `cstp.c`: the decoded STRAP private key is wiped (`OPENSSL_cleanse`) and freed after use.
11. `cstp.c`: LZS/LZ4 are never told the destination is larger than `deflate_pkt_size` (defense
    in depth; unreachable while we request no compression, patch 5).
12. `dtls.c` (+ two fields, window start and count, in `openconnect-internal.h`): a DTLS record
    typed 0x08 (compressed) when no compression was negotiated is dropped, like every other
    unknown type, instead of ending the session ("Unknown packet received" and a BYE). It is
    never decompressed (patch 5's rule holds). Each drop is logged at PRG_INFO with its length
    and first 4 bytes; 3 drops in one 60 s window close DTLS and the session carries on over TLS.
    The CSTP (TLS) equivalent stays fatal: TLS can't deliver garbage, and every unknown CSTP
    packet is fatal upstream too. Proof: `scripts/dev/dtls-stray-record.sh`. Expected build
    warning: upstream's `unknown_pkt` label in dtls.c is now unused.
13. `openssl.c`: the "Connected to HTTPS" line names the key exchange the gateway picked
    (`SSL_get_negotiated_group`), so a log shows whether a session is post-quantum.

Patch 3 also caps the headers at 1 MiB in total.

Not a patch, but checked the same way: `dtls.c` must still log "Detected MTU of %d bytes (was
%d)" and `openssl-dtls.c` "DTLS MTU reduced to %d". libopenconnect lowers `ip_info.mtu` after the
tunnel is up and then reads the tun with a buffer of that size; these lines are the only sign of
it. The extension (`OpenConnectEngine.onMTUChanged`, TunnelCore `OpenConnectMTUSignal`) reads the
new MTU from the library and lowers the utun's MTU to match. Without that, every packet above the
detected MTU is lost (pings pass, web traffic doesn't). If a bump rewords either line, the build
fails; find the new wording and update `OpenConnectMTUSignal.prefixes` with it.

Re-check each on every version bump. Apart from these, at compile time every process-spawning call
(`fork`, the `exec` family, `posix_spawn`, `system`) is renamed to a stub in `noexec.c` that
fails with `ENOSYS`, and the build fails if a reference to a real one remains. That keeps
vpnc-script, CSD/HostScan wrappers, the NTLM helper and the external browser from ever running.
`scripts/build-signed.sh` checks the linked extension binary again.

The build also checks for post-quantum key exchange. libopenconnect leaves TLS groups to OpenSSL,
whose 3.5 default offers hybrid X25519MLKEM768 first. The build fails unless all three checks
pass on every architecture slice (x86_64 runs under Rosetta):
- libopenconnect's OpenSSL sources and headers contain no call that sets groups, caps the TLS
  version, sets TLS 1.3 suites or loads a config.
- `pq-check.c` checks OpenSSL's own defaults.
- `pq-check.c -DWOMBAT_PQ_OPENCONNECT` runs libopenconnect itself, set up the way
  `OpenConnectEngine` does, against a loopback listener. It parses the real ClientHello. That
  ClientHello must offer TLS 1.3, list X25519MLKEM768 as its first group, and carry key shares
  for X25519MLKEM768 (1216 bytes) and X25519. This check also runs with a hostile
  `OPENSSL_CONF` that drops the hybrid and caps TLS at 1.2. OpenSSL is built
  `no-autoload-config`, so the config must have no effect. (Before that option, it did.)

The DTLS master secret is sent inside that TLS channel. Patch 13 logs the key exchange the
gateway chose: "Connected to HTTPS on ... key exchange X25519MLKEM768" (or X25519). Offering the
hybrid is ours; choosing it is the gateway's.

Only the tunnel phase uses libopenconnect: sign-in is Wombat's own Swift code
(`Packages/TunnelCore/Sources/TunnelCore/AnyConnect*.swift`), modeled on OpenConnect's
`auth.c`. libopenconnect is linked only into the OpenConnect system extension, never into the
app or the WireGuard extension.

## LGPL-2.1

libopenconnect is linked statically. Wombat's complete source, including the scripts that build
and link libopenconnect, is public under the MIT license, so anyone can relink the extension
against a modified libopenconnect: change `OPENCONNECT_VERSION`/`OPENCONNECT_SHA256` (or point
the script at your own tarball), run `scripts/build-openconnect.sh`, and build. The license texts
ship in the extension bundle (`Contents/Resources/COPYING.LGPL`, `LICENSE.openssl`).

## Bumping

Change the version and SHA-256 together in `scripts/build-openconnect.sh` (verify the tarball's
GPG signature, key `BE07D9FD54809AB2C4B0FF5F63762CDA67E2F359`, or compare with Homebrew's
formula), keep `AnyConnectXML.clientVersion` in step with the new version and
`AnyConnectXML.defaultUserAgent` with the name in OpenConnect's `main.c` (it changed in 9.20),
then run `scripts/dev/ocserv-peer.sh up`, `scripts/dev/oc-probe.sh` and the live tests.
