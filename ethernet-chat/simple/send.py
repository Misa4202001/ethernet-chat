#!/usr/bin/env python3
"""
Step 1: the smallest possible Layer 2 sender.

Builds ONE Ethernet frame by hand and puts it on the wire. There is no IP
header, no UDP/TCP header -- just  [dst MAC][src MAC][EtherType][your text].

Usage:
    sudo python3 send.py <iface> <dst-mac|broadcast> "message"
    sudo python3 send.py enp0s8 broadcast "hello LAN"
    sudo python3 send.py enp0s8 08:00:27:aa:bb:cc "hello bob"
"""
import sys

from scapy.all import Ether, Raw, get_if_hwaddr, sendp

ETHERTYPE = 0x88B5  # IEEE "Local Experimental" EtherType

iface, dst, text = sys.argv[1], sys.argv[2], sys.argv[3]
if dst == "broadcast":
    dst = "ff:ff:ff:ff:ff:ff"

frame = Ether(dst=dst, src=get_if_hwaddr(iface), type=ETHERTYPE) / Raw(text.encode("utf-8"))
frame.show()                       # print every field of the frame
sendp(frame, iface=iface, verbose=False)
print(f"sent {len(frame)} bytes to {dst} on {iface}")
