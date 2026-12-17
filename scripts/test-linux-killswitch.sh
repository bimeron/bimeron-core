#!/bin/sh
# Invoked by test-linux.sh in private mount and network namespaces.
set -eu
[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]
[ "$(readlink /proc/self/ns/mnt)" != "$(readlink /proc/1/ns/mnt)" ]
mount --make-rprivate /
mount -t tmpfs tmpfs /run
for side in 1 2; do
  peer="kspeer$side"
  dev="kslan$side"
  ip netns add "$peer"
  ip link add "$dev" type veth peer name eth0 netns "$peer"
  ip addr add "198.18.$side.1/24" dev "$dev"
  ip link set "$dev" up
  ip -n "$peer" addr add "198.18.$side.2/24" dev eth0
  ip -n "$peer" link set eth0 up
  ip -n "$peer" route add default via "198.18.$side.1"
done
sysctl -w net.ipv4.ip_forward=1
ip -4 route
nft list ruleset
exec env BIMERON_NETNS_TEST=1 BIMERON_LAN_PEERS=1 "$1" -test.run='^TestLinuxTUNKillSwitchHold$' -test.v
