#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
test "$(uname -s)" = Darwin
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
xcrun swiftc apple/PacketTunnel/ProviderNetworkEvidence.swift \
    apple/Tests/ProviderNetworkEvidence/main.swift -o "$work/provider-network-evidence"
"$work/provider-network-evidence"
