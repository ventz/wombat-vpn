# Cisco AnyConnect (OpenConnect)

Wombat connects to Cisco AnyConnect and Cisco Secure Client gateways (ASA, Firepower Threat
Defense) and to [ocserv](https://ocserv.openconnect-vpn.net/), the open-source server that speaks
the same protocol. The tunnel runs on [OpenConnect](https://www.infradead.org/openconnect/); the
sign-in is Wombat's own.

## Contents

- [Adding a VPN](#adding-a-vpn)
- [Signing in](#signing-in)
- [What's supported](#whats-supported)
- [Profile files](#profile-files)
- [How it's isolated](#how-its-isolated)
- [Kill switch and routes](#kill-switch-and-routes)
- [Troubleshooting](#troubleshooting)
- [Testing locally](#testing-locally)

## Adding a VPN

**+** › **Add AnyConnect VPN…**, then the gateway address your organization gives you
(`vpn.example.edu`, or a group URL such as `https://vpn.example.edu/staff`). Group, username and
client certificate are optional. The first AnyConnect VPN asks you to allow Wombat's second
system extension once, in System Settings › General › Login Items & Extensions › Network
Extensions (ⓘ).

From the command line: `wombat import work.anyconnect` (approved in the app), then `wombat up work`.

## Signing in

Each connect signs in, the way the gateway asks:

| Method | What you see |
|---|---|
| Password | The gateway's own form (username, password, group list) |
| Duo, RSA, OTP | A second form after the password: type a passcode, or `push` / `phone` where Duo offers them |
| SAML single sign-on (Okta, Entra ID, Duo SSO, Shibboleth…) | **In your default browser** when the gateway allows it (Cisco's "external browser" mode): passkeys, Touch ID, password managers and your identity provider's existing session work there. Otherwise inside Wombat (on the VPN's Overview), with cookies are kept per VPN, apart from Safari; **Forget Sign-In Data** in the Actions menu clears them. Edit VPN › Advanced can make it always sign in inside Wombat |
| Client certificate | Chosen once in the VPN's settings from your keychain. Smart cards aren't supported yet. macOS asks before Wombat may use the key |

The sign-in appears on the VPN's Overview, under Gateway (Wombat brings its window forward). It
always shows the gateway, and during single sign-on the bar shows which site the page is on.
Sign in only where you expect to.

If macOS doesn't trust the gateway's certificate (self-signed or a private CA), Wombat shows its
SHA-256 fingerprint and connects only if you choose to trust it; from then on it accepts exactly
that certificate for that VPN. Check the fingerprint with your IT department first. A VPN
with a pinned certificate always signs in inside Wombat, never in the default browser: a browser
can't check the pin, so it could hand the sign-in to an impostor.

## What's supported

- AnyConnect "aggregate auth" (the XML protocol of AnyConnect 3 and later), group lists and group
  URLs, multi-step forms, the pre-login banner.
- SAML in the default browser (`single-sign-on-external-browser`, with Cisco's STRAP keys) or
  inside Wombat (`single-sign-on-v2`), whichever the gateway is set to.
- TLS client certificates.
- CSTP over TLS 1.2+ and DTLS 1.2 (falls back to TLS when UDP is blocked; turn DTLS off per VPN
  under Advanced).
- Split tunnels and split DNS (the gateway's, or the profile's own), IPv4 and IPv6, reconnects
  after sleep and network changes.

Not supported, by design or for now:

- **Cisco host scan (HostScan / CSD / posture).** A gateway that requires it is refused with a
  clear message: running a program the server sends is exactly what Wombat never does.
- Multiple-certificate (machine plus user) authentication.
- **On demand.** Each connect needs a sign-in, which macOS can't do on its own.
- Other OpenConnect protocols (GlobalProtect, Pulse, Fortinet, F5): possible later.

## Profile files

An AnyConnect VPN is stored as a small profile, which you can export (**Actions › Export
Profile…**) and share: it holds no password, key or session.

```ini
[AnyConnect]
Server = https://vpn.example.edu/staff
Group = Staff
Username = jdoe
ClientCertificate = sha256:3f2a…   # the certificate's SHA-256; the key stays in the keychain
ServerCertificate = sha256:9b1c…   # only for a gateway macOS doesn't trust
UserAgent = AnyConnect Darwin_i386 4.10.08029   # only if the gateway insists
DTLS = off                         # default on
SingleSignOn = window              # default browser: the system browser when the gateway allows it
                                   # (never with ServerCertificate: a browser can't check a pin)
Routes = 192.0.2.0/24, 2001:db8::/32   # optional: only these networks use the VPN
DNSDomains = example.edu           # optional: split DNS in place of the gateway's
```

The server must be `https://`. Keys that would run something (`CSDWrapper`, `Script`, `PostUp`
and the like) are refused. `wombat check work.anyconnect` lints a profile offline.

`Routes` and `DNSDomains` are optional, and Wombat accepts them only with **Settings › General ›
Let AnyConnect profiles choose their own routes and DNS domains** turned on (off by default); see
[Your own split tunnel](#your-own-split-tunnel-optional). Each is one comma-separated line:
networks without host bits (`192.0.2.0/24`; a bare address is one host) and domain names. A
network or domain listed twice is an error, as is `192.0.2.5/24` (write `192.0.2.0/24`), IPv4
that isn't plain decimal, such as `010.0.0.0/8` (octal 8 to some tools, decimal 10 to others) or
`0x7f.0.0.0/8`, IPv6 in an unusual form (an IPv4-mapped `::ffff:10.0.0.0/104`, a prefix
length such as `/032`), networks no VPN route should name (loopback, multicast, `0.0.0.0/8`,
`240.0.0.0/4`), and a domain with an empty label or a dot at either end (`corp..example.edu`,
`.example.edu`). Wombat versions from
before these keys refuse a profile that sets them ("Unknown key") rather than ignore them.

## How it's isolated

```
 App (sandboxed)                         OpenConnect extension (root, sandboxed, own process)
 ───────────────                         ─────────────────────────────────────────────────────
 Swift sign-in over URLSession     ──►   profile copy (0600, root-only container)
   macOS trust or your pin               session token (memory only, ≤ 10 min until used)
   keychain identity (key stays)         libopenconnect: CSTP/DTLS tunnel only
   SAML in WKWebView                     certificate = the one seen at sign-in, checked again
 session token ── signed XPC ──►         with macOS trust (or the pin)
```

- **Two processes, two sandboxes.** WireGuard keys live in the WireGuard extension; OpenConnect's
  C code runs only in the OpenConnect extension. A memory-safety bug triggered by a hostile
  gateway can't reach WireGuard keys.
- **Sign-in in Swift.** The app talks the AnyConnect XML protocol itself, with sizes capped and
  DTDs refused. libopenconnect never sees your password or certificate: as its own documentation
  notes, the tunnel needs only the session token.
- **Write-only hand-off.** The app hands the profile and the token to the extension over the
  same code-signed, root-checked XPC service as WireGuard configurations; nothing can read them
  back. The token is bound to the macOS user and the profile's revision, is used within 10
  minutes, and is logged off at the gateway when the tunnel stops.
- **The browser's answer is encrypted.** In browser mode the token comes back through a one-shot
  listener on `localhost:29786` (loopback only, gone after one request), encrypted to that
  sign-in's STRAP key (ECDH P-256, HKDF-SHA256, AES-256-GCM); the browser is redirected only to
  the gateway's own page. The STRAP signing key then binds the tunnel to the sign-in.
- **Patched where upstream trusts the gateway.** libopenconnect 9.21 trusted the gateway's MTU
  (a value near 2³¹ overwrote the extension's heap) and kept any number of its headers; Wombat's
  build bounds both ([Vendor/openconnect/WOMBAT.md](../Vendor/openconnect/WOMBAT.md)).
- **No programs, ever.** libopenconnect is compiled with every process-spawning call replaced by
  a stub that fails (`fork`, `exec*`, `posix_spawn`, `system`), and both the build and the
  release audit check the binary for it.
- **The same certificate.** The extension connects to the IP address the sign-in talked to and
  accepts only the certificate the app saw, re-evaluated with macOS trust (OpenSSL gets no trust
  store of its own).

## Kill switch and routes

Unless the profile sets `Routes` (below), the gateway decides the routes when the tunnel connects,
so AnyConnect VPNs start with the kill switch off: on a split-tunnel VPN it would send everything
to a gateway that drops it. Turn it on in the Connection tab when your gateway carries all traffic.
When the gateway routes all IPv4 but not all IPv6 (or the reverse), the other family is kept
inside the tunnel, never leaked, by the same rules as WireGuard (see "Leak protection" in
ARCHITECTURE.md): routing only `8000::/1` doesn't count as routing IPv6, and an IPv6-only gateway
that routes `2000::/3` blocks IPv4.

### Your own split tunnel (optional)

A profile can choose which networks use the VPN instead of the gateway. This is an extra feature,
off by default: to use it, turn on **Settings › General › Let AnyConnect profiles choose their own
routes and DNS domains**. It is a trade-off: by default the gateway decides and the kill switch is
available, the strongest protection. With `Routes`, traffic to everything else leaves without the
VPN; with either key, the kill switch can't be on.

**With the switch off** (the default), AnyConnect VPNs work exactly as before, and a profile that
sets `Routes` or `DNSDomains` is refused wherever it comes in, with the same message: importing
it in the app or with `wombat import`, saving it in the editor (which shows the Routes and DNS
domains fields only with the switch on, or while they still hold text to clear), duplicating it,
and connecting it.

- **Turning the switch on** asks first, with Cancel as the default, and says what it trades away.
  No `wombat` command changes it; Wombat itself changes it only in Settings › General. It is an
  ordinary app setting, so another program running as you could turn it on without that question;
  a profile with the keys still needs your approval in the app to be imported.
- **Restore never adds a profile with `Routes` or `DNSDomains`**, switch on or off: a restore of
  VPNs removed outside Wombat shows nothing for review. The banner names each such VPN's gateway;
  import its profile file again instead, which shows the keys first.
- **Turning it off** is refused while any AnyConnect VPN's saved profile still sets `Routes` or
  `DNSDomains`. Wombat names those VPNs: remove the keys from them first (Config File, Edit…,
  then Advanced), and the switch stays on until then. Turning it off applies from the next
  connect: a VPN already connected keeps the routing it connected with until it disconnects.
- **The extension checks too.** When Wombat saves a VPN whose profile sets either key (which it
  does only with the switch on), it records that in the VPN's configuration, and the extension
  refuses to start a profile with either key without that record, also when macOS starts it on
  its own. If it refuses, turn the switch on and save the VPN again, or remove the keys.
- **`wombat check` doesn't know the switch.** It reads files on their own, without the app, so it
  reviews `Routes` and `DNSDomains` whether the switch is on or off. The switch is enforced when
  a profile is imported, saved or connected.

With the switch on, this is what the keys do:

- **`Routes` replaces the gateway's routes**, both the networks it sends into the VPN and the
  ones it keeps out, on every connect and reconnect. Only the listed networks go through the VPN;
  all other traffic leaves without it. The gateway's addresses and DNS servers are still used,
  and a DNS server outside the list is still reached through the VPN.
- **A family the list doesn't mention stays outside.** A split list with only IPv4 networks
  leaves all IPv6 traffic outside the VPN, even when the gateway assigns an IPv6 address, and the
  reverse (a list that is a full tunnel is the exception, below). That includes internal hosts
  that also have IPv6 addresses: list your organization's IPv6 networks too to carry them.
- **Listed networks the gateway can't carry are blocked, never sent outside.** If the list has
  IPv6 networks and the gateway assigns no IPv6 address, they are blocked while connected (the
  same for IPv4).
- **A list that covers at least half of IPv4, or of internet IPv6, is a full tunnel**, with the
  usual leak protection: the other family goes into the VPN too, or is blocked when the gateway
  assigns it no address. So `0.0.0.0/1` alone is a full tunnel that takes IPv6 in too (the
  other half of IPv4 still leaves without the VPN), and `192.0.2.0/24, ::/0` on a gateway
  without IPv6 becomes a full IPv4 tunnel. For a full tunnel, leave `Routes` out and use the
  kill switch.
- **`DNSDomains` replaces the gateway's split DNS.** On a split tunnel, only names under the
  listed domains are looked up with the VPN's DNS servers, and every other name with your
  network's, even where the gateway sent no split DNS and every lookup used the VPN before. The
  listed domains only route lookups: unlike a gateway's split DNS, they are never added to the
  search domains, so a short name isn't completed with them. It
  has no effect on a full tunnel (the VPN's DNS answers every lookup). When the gateway sends no
  DNS server the tunnel carries, a VPN with `DNSDomains` doesn't connect, rather than look those
  names up outside the VPN. On a split tunnel, the gateway's
  search domains outside the listed domains are left out (on a full tunnel every lookup uses the
  VPN's DNS anyway), so a short name is never completed into a lookup
  outside the VPN (the Log tab says when that happens).
- **Without `DNSDomains`, DNS works as before**, with or without `Routes`. When the gateway sends
  all traffic into the VPN, every lookup still goes to the VPN's DNS after `Routes` narrows it.

**The kill switch can't be on together with `Routes` or `DNSDomains`.** The kill switch sends all
traffic and every DNS lookup into the tunnel. `Routes` would undo that, and protecting only the
listed networks would make it mean less than its name; `DNSDomains` would send other lookups
outside, to your network's resolver when the local network is allowed. So Wombat refuses the
combination everywhere: the Connection tab's Kill switch can't be turned on (it says why), the
editor won't save either key while the kill switch is on, `wombat killswitch <name> on` and
connecting are refused, and the extension refuses to start such a VPN however it was set up. An
edit and a kill-switch change to the same VPN are saved one at a time, so neither can undo the
other. Turn the kill switch off to use the keys, or remove them to use the kill switch.

**Without the kill switch, the listed networks aren't protected from the local network.** A
network that announces narrower routes for them (TunnelVision, CVE-2024-3661) can send that
traffic around the VPN; the review warns about it. Use the gateway's routes with the kill switch
where that matters. A `Routes` list that amounts to a full tunnel is flagged as a risk (so
`wombat check --strict` fails on it): use the kill switch instead.

**Nothing changes until you approve it.** With the switch on, importing a profile (also with
`wombat import`) still needs your approval in the app, and the review lists its routes, widest
first, and DNS domains, with warnings, so a shared profile can't quietly send traffic into a VPN.
In the editor, both fields are under **Advanced**; clear `Routes` to go back to the gateway's
routes and allow the kill switch again. `wombat check` warns about every profile that sets them,
and in particular about very wide entries (shorter than /8 for IPv4 or /16 for IPv6, such as
`0.0.0.0/2`), lists that amount to a full tunnel, a family left outside, `Routes` without
`DNSDomains` (where name lookups then go), link-local entries, and top-level or shared suffixes
in `DNSDomains`. These are warnings, so `check` still passes, except that a list amounting to a
full tunnel is a risk, which fails `--strict`. While connected, `wombat show` lists the
profile's networks the tunnel carries, marked "(from the profile; the gateway's routes are
ignored)", and names what leak protection adds for a full-tunnel list ("::/0 added to keep IPv6
inside the tunnel"), as does the VPN's Overview. Save Diagnostics gives the same marking and only
counts the networks, and says whether the switch is on. The host routes to the VPN's DNS servers
aren't in that list; the servers are on the `dns` line (DNS on the Overview). The Log tab notes
the profile's routes and split DNS.

## Troubleshooting

- `wombat doctor` shows whether the OpenConnect extension is installed and enabled.
- The VPN's **Log** tab shows the extension's log, and keeps it after the VPN disconnects (until
  Wombat quits). When
  the gateway ends a session, the VPN's Overview shows why, with the gateway's own message when it
  sent one. (The system log, `wombat logs -f`, has the same steps, with their details marked
  private.)
- **Connects, then drops right away:** turn on **Settings › Troubleshooting › Debug
  logging**, connect again, then click **Save Diagnostics…** in the Log tab (or run
  `wombat diagnostics <name> --hide-servers -o report.txt`) and attach the file to your report.
  The file holds no keys, passwords or session cookies. With **Hide server names…** (the default
  in the app), server names, addresses and VPN names are replaced too. A gateway that ends
  sessions from clients it doesn't recognize (posture or client-version policies) usually says so
  in that log; your IT department can also look up the session's disconnect reason
  (`%ASA-4-113019`) on the gateway.
- Turning **DTLS** off under Advanced is a quick test when the tunnel drops or stalls: the tunnel
  then runs over TLS only.
- "isn't trusted by macOS" when connecting although the sign-in worked: the gateway's CA is
  trusted only in your login keychain's trust settings, which the extension (running as root)
  doesn't use. Have IT install the CA system-wide, or pin the gateway's certificate under
  Advanced.
- "requires a Cisco host scan": the gateway's policy needs HostScan; ask whether a group without
  posture checks exists.
- "certificate … changed since you signed in": the gateway presented a different certificate to
  the tunnel than at sign-in; Wombat stopped. Retry; if it persists, tell your IT department.
- "Sign in from Wombat to connect this VPN": the VPN was started from System Settings or after
  its session expired. Connect it from Wombat, the menu bar or `wombat up`.
- Some gateways only answer clients that call themselves AnyConnect: set **User agent** under
  Advanced (for example `AnyConnect Darwin_i386 4.10.08029`).
- "couldn't listen on localhost port 29786": another VPN client (Cisco Secure Client) holds the
  port the browser answers on. Quit it, or turn off browser sign-in under Advanced.

### Log lines that look worse than they are

Some lines in the **Log** tab read like errors but are normal. The Log tab marks them with an ⓘ
button that explains each one.

| Line | What it means |
|---|---|
| `Server certificate verify failed: unable to get local issuer certificate` | Expected on every connect. The VPN library has no list of trusted certificate authorities of its own, so it always says this. Wombat checks the certificate itself: it must be the one seen at sign-in, and trusted by macOS unless you pinned it. If that check fails, the VPN stops with its own message. |
| `Unknown DTLS packet type 95, len 16` | A DTLS packet of a type AnyConnect doesn't define, usually one reordered or damaged on the way. It is dropped and the session goes on. Report it only if it repeats or the VPN drops right after it. |
| `Read error on TLS session: 5` (or `Write error`) | The connection to the gateway was closed under the VPN (a Wi-Fi change, a gateway timeout). The VPN reconnects by itself with the same sign-in: look for `Reconnected to the gateway` right after. |
| `Detected MTU of 576 bytes (was 1303)`, `DTLS MTU reduced to …` | The network path carries smaller packets than the gateway offered. Wombat lowers the tunnel's packet size to match and logs `Tunnel MTU lowered to …`. |
| `Could not lower the tunnel MTU …` | macOS refused the smaller size, so large packets may be lost (pings work, pages stall). Turn off DTLS under Advanced, connect again, and report it. |
| `DTLS Dead Peer Detection detected dead peer!` | DTLS stopped answering for a moment (Wi-Fi change, sleep). Traffic falls back to TLS while DTLS reconnects. If it keeps happening, turn off DTLS under Advanced. |
| `Dropped an unexpected compressed DTLS packet …` | The gateway sent a compressed packet although compression wasn't agreed on. Wombat drops it; after three in a minute it uses TLS only for that session. |

Tested against: ocserv 1.3 (password + one-time code, client certificates): sign-in and tunnel. A
Cisco ASA with Okta single sign-on answered the sign-in start and negotiated TLS 1.3; the full
sign-in there needs a real account.

## Testing locally

```bash
scripts/dev/ocserv-peer.sh up            # ocserv in Docker on 127.0.0.1: password, then a one-time code
scripts/dev/ocserv-peer.sh up --cert     # client certificate plus password
scripts/dev/oc-probe.sh                  # Swift sign-in + libopenconnect tunnel, outside NetworkExtension
scripts/dev/dtls-stray-record.sh         # patch 12: stray DTLS 0x08 record through the real dtls_mainloop
(cd Packages/TunnelCore && WOMBAT_OCSERV_LIVE=1 swift test --filter AnyConnectLive)
```

Then import `build/ocserv-peer/wombat-ocserv.anyconnect` in a Developer ID build, sign in as
`test` / `test-password` with the code from `scripts/dev/ocserv-peer.sh otp`, and
`ping 10.98.0.1`.
