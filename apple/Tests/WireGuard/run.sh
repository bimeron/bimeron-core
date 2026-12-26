#!/bin/sh
# Run the synthetic CLI-to-packet ABI check on macOS without starting a tunnel.
set -eu
cd "$(dirname "$0")/../../.."
test "$(uname -s)" = Darwin
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export CGO_ENABLED=1
go build -o "$work/bimeron" ./cmd/bimeron
go build -buildmode=c-archive -o "$work/libBimeronCore.a" ./cmd/bimeron-apple
clang -Wall -Wextra -Werror -I "$work" apple/Tests/WireGuard/abi.c \
    "$work/libBimeronCore.a" -lresolv -lpthread \
    -framework CoreFoundation -framework Security -framework Foundation -o "$work/witness"
BIMERON_WG_TEST_CLI="$work/bimeron" BIMERON_WG_TEST_ABI="$work/witness" \
    go test -count=1 -v -run '^TestWireGuardPacketDocument' ./cmd/bimeron
