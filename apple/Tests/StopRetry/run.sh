#!/bin/bash
set -euo pipefail
set -x
cd "$(dirname "$0")"
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
for module in NetworkExtension CoreBridge; do
    swiftc -swift-version 5 -emit-library -emit-module -module-name "$module" \
        "$module.swift" -emit-module-path "$build/$module.swiftmodule" \
        -o "$build/lib$module.dylib"
done
swiftc -swift-version 5 -I "$build" -L "$build" -lNetworkExtension -lCoreBridge \
    "$1/apple/PacketTunnel/PacketTunnelProvider.swift" main.swift -o "$build/test"
DYLD_LIBRARY_PATH="$build" "$build/test"
