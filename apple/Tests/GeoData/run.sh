#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
swiftc -swift-version 5 -emit-library -emit-module -module-name CoreBridge GeoBridge.swift \
    -emit-module-path "$build/CoreBridge.swiftmodule" -o "$build/libCoreBridge.dylib"
swiftc -swift-version 5 -I "$build" -L "$build" -lCoreBridge \
    ../../Shared/GeoDataSnapshot.swift ../../PacketTunnel/GeoDataCache.swift main.swift -o "$build/test"
DYLD_LIBRARY_PATH="$build" /usr/bin/time -l "$build/test"
