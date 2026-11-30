#!/usr/bin/env bash
# Quick lab WITHOUT VirtualBox (Linux only): creates two isolated network
# namespaces, "alice" and "bob", joined by a virtual Ethernet cable (veth).
# Each namespace behaves like a separate computer with its own NIC and MAC.
# No IP addresses are assigned -- EtherChat doesn't need them.
#
#   sudo ./scripts/lab_netns.sh up      # build the lab
#   sudo ./scripts/lab_netns.sh down    # tear it down
#
# Then, in two terminals:
#   sudo ip netns exec alice python3 ethchat.py -i veth-alice -n alice
#   sudo ip netns exec bob   python3 ethchat.py -i veth-bob   -n bob
set -e

case "$1" in
  up)
    ip netns add alice
    ip netns add bob
    ip link add veth-alice type veth peer name veth-bob
    ip link set veth-alice netns alice
    ip link set veth-bob netns bob
    ip -n alice link set veth-alice address 02:00:00:00:00:0a
    ip -n bob   link set veth-bob   address 02:00:00:00:00:0b
    ip -n alice link set veth-alice up
    ip -n bob   link set veth-bob   up
    echo "lab up:"
    ip -n alice -br link show veth-alice
    ip -n bob   -br link show veth-bob
    ;;
  down)
    ip netns del alice 2>/dev/null || true
    ip netns del bob   2>/dev/null || true
    echo "lab removed"
    ;;
  *)
    echo "usage: sudo $0 up|down"; exit 1 ;;
esac
