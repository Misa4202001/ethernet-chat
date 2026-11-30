#!/usr/bin/env python3
"""
Step 1: the smallest possible Layer 2 receiver.

Listens on an interface and prints every frame whose EtherType is 0x88B5.

Notice the trailing zero bytes on short messages: Ethernet frames must be at
least 60 bytes, so short frames get padded. This version strips them with
rstrip(b"\\x00"), which is a hack -- the full EtherChat protocol fixes it
properly with a length field in its header.

Usage:
    sudo python3 recv.py <iface>
"""
import sys

from scapy.all import Ether, sniff

ETHERTYPE = 0x88B5
iface = sys.argv[1]


def show(pkt):
    raw = bytes(pkt[Ether].payload)
    text = raw.rstrip(b"\x00").decode("utf-8", "replace")
    print(f"{pkt[Ether].src} -> {pkt[Ether].dst} | {len(pkt)} bytes | "
          f"raw={raw[:24]!r}... | text='{text}'")


print(f"listening for EtherType 0x{ETHERTYPE:04X} on {iface} (Ctrl+C to stop)")
sniff(iface=iface, store=False,
      lfilter=lambda p: Ether in p and p[Ether].type == ETHERTYPE, prn=show)
