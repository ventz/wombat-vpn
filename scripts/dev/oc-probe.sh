#!/usr/bin/env bash
# Builds and runs scripts/dev/oc-probe (see main.swift there) against the ocserv test gateway.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$ROOT/build/oc-probe"
OC="$ROOT/build/openconnect"
"$ROOT/scripts/build-openconnect.sh" >/dev/null
mkdir -p "$OUT"
# A failed build must never run the previous binary.
command rm -f "$OUT/oc-probe"
SDK="$(xcrun --sdk macosx --show-sdk-path)"
clang -isysroot "$SDK" -I"$OC/include/openconnect" -c "$ROOT/OpenConnect/OCBridge.c" -o "$OUT/OCBridge.o"
# TunnelCore's sources are compiled into this module, so the extension files' "import TunnelCore"
# is dropped from copies of them.
for f in OpenConnectEngine TunnelDevice; do
    /usr/bin/sed '/^import TunnelCore$/d' "$ROOT/OpenConnect/$f.swift" > "$OUT/$f.swift"
done
xcrun swiftc -swift-version 5 -module-name WombatProbe -sdk "$SDK" \
    -import-objc-header "$ROOT/OpenConnect/OCBridge.h" -Xcc -I"$OC/include/openconnect" \
    "$ROOT"/Packages/TunnelCore/Sources/TunnelCore/*.swift "$OUT/OpenConnectEngine.swift" "$OUT/TunnelDevice.swift" "$ROOT/scripts/dev/oc-probe/main.swift" \
    "$OUT/OCBridge.o" "$OC/lib/libopenconnect.a" "$OC/lib/libssl.a" "$OC/lib/libcrypto.a" -lxml2 -lz -liconv \
    -o "$OUT/oc-probe"
exec "$OUT/oc-probe" "$ROOT"
