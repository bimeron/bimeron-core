#!/bin/bash
set -euo pipefail
set -x
cd "$(dirname "$0")"
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
for module in Network NetworkExtension CoreBridge; do
    sources=("$module.swift")
    if [[ "$module" == CoreBridge ]]; then
        sources+=(-D STOP_RETRY ../GeoData/GeoBridge.swift)
    fi
    swiftc -swift-version 5 -emit-library -emit-module -module-name "$module" \
        "${sources[@]}" -emit-module-path "$build/$module.swiftmodule" \
        -o "$build/lib$module.dylib"
done
for mode in dev production; do
    flags=(-swift-version 5)
    if [[ "$mode" == dev ]]; then
        flags+=(-D BIMERON_DEV_APPEX)
    fi
    swiftc "${flags[@]}" -I "$build" -L "$build" -lNetwork -lNetworkExtension -lCoreBridge \
        "$1/apple/Shared/GeoDataSnapshot.swift" "$1/apple/PacketTunnel/GeoDataCache.swift" \
        "$1/apple/PacketTunnel/StopAck.swift" "$1/apple/PacketTunnel/PacketTunnelProvider.swift" main.swift -o "$build/test"
    DYLD_LIBRARY_PATH="$build" "$build/test"
done
