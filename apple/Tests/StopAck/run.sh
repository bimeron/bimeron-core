#!/bin/bash
set -euo pipefail

root=$(cd "$(dirname "$0")/../../.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
swiftc -swift-version 5 -emit-library -emit-module -module-name CoreBridge \
    "$root/apple/Tests/StopRetry/CoreBridge.swift" \
    -emit-module-path "$build/CoreBridge.swiftmodule" -o "$build/libCoreBridge.dylib"
swiftc -swift-version 5 -I "$build" -L "$build" -lCoreBridge \
    "$root/apple/PacketTunnel/StopAck.swift" "$root/apple/Tests/StopAck/main.swift" \
    -o "$build/test"
DYLD_LIBRARY_PATH="$build" "$build/test"
