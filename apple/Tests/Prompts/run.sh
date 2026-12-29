#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
fixture_build=$(mktemp -d)
trap 'rm -rf "$fixture_build"' EXIT
export GOPROXY=off GOSUMDB=off CGO_ENABLED=1
go build -p 1 -tags "bimeron_diagnostic_fixture bimeron_prompt_fixture" -buildmode=c-archive \
    -o "$fixture_build/libBimeronFixture.a" ./cmd/bimeron-apple
cat > "$fixture_build/module.modulemap" <<'MAP'
module FixtureABI {
    header "libBimeronFixture.h"
    export *
}
MAP
for module in Network NetworkExtension; do
    swiftc -j 1 -swift-version 5 -emit-library -emit-module -module-name "$module" \
        "apple/Tests/StopRetry/$module.swift" -emit-module-path "$fixture_build/$module.swiftmodule" \
        -o "$fixture_build/lib$module.dylib"
done
swiftc -j 1 -swift-version 5 -D STOP_RETRY -D BIMERON_DIAGNOSTIC_FIXTURE \
    -I "$fixture_build" -emit-library -emit-module -module-name CoreBridge \
    apple/Tests/StopRetry/CoreBridge.swift apple/Tests/GeoData/GeoBridge.swift apple/Tests/Prompts/PromptCoreBridge.swift \
    "$fixture_build/libBimeronFixture.a" -lresolv -framework Security -framework Foundation \
    -emit-module-path "$fixture_build/CoreBridge.swiftmodule" -o "$fixture_build/libCoreBridge.dylib"
swiftc -j 1 -swift-version 5 -D BIMERON_PROMPT_FIXTURE -D BIMERON_VERIFIED_PROMPTS -I "$fixture_build" -L "$fixture_build" \
    -lNetwork -lNetworkExtension -lCoreBridge \
    apple/Shared/GeoDataSnapshot.swift apple/PacketTunnel/GeoDataCache.swift \
    apple/PacketTunnel/StopAck.swift apple/PacketTunnel/PromptChannel.swift apple/PacketTunnel/PacketTunnelProvider.swift \
    apple/Tests/Prompts/PromptFixtureRoute.swift apple/Tests/Prompts/main.swift -o "$fixture_build/test"
DYLD_LIBRARY_PATH="$fixture_build" "$fixture_build/test"
