#!/usr/bin/env python3
"""
EtherChat -- a tiny chat program that talks over raw Ethernet frames.

No IP addresses, no TCP/UDP, no sockets in the usual sense: every message is
a hand-built Layer 2 frame addressed by MAC address.

Features
  * peer discovery    (HELLO broadcast, peers reply with unicast HELLO)
  * broadcast chat    (dst ff:ff:ff:ff:ff:ff, fire-and-forget)
  * direct messages   (dst = one peer's MAC)
  * reliable delivery for direct messages: stop-and-wait ACKs, timeout,
    retransmission, and duplicate detection at the receiver
  * CRC-32 integrity check on every frame
  * long messages are split across several frames (Ethernet MTU = 1500 B)
  * optional simulated packet loss to demo retransmission
  * optional chat log and .pcap capture (open the .pcap in Wireshark)

Run (needs root for raw frames):
    sudo python3 ethchat.py -i enp0s8 -n alice
"""

import argparse
import datetime
import random
import sys
import threading
import time

from scapy.all import AsyncSniffer, PcapWriter, conf, get_if_hwaddr
from scapy.layers.l2 import Ether

from etherchat_proto import (ACK, BROADCAST, BYE, ETH_MTU, HEADER_LEN, HELLO,
                             MSG, TYPE_NAMES, EtherChat, build_frame)

HELP = """commands:
  <text>                 send to the current target (default: everyone)
  /msg <name|mac> <text> send one direct message
  /to <name|mac>         make a peer the default target
  /all                   go back to broadcasting to everyone
  /peers                 list peers that have been discovered
  /hello                 re-announce yourself (peer discovery)
  /help                  show this help
  /quit                  say goodbye and exit"""


def now():
    return datetime.datetime.now().strftime("%H:%M:%S")


class ChatNode:
    def __init__(self, iface, username, loss=0.0, timeout=1.0, retries=3,
                 verbose=False, log_path=None, pcap_path=None):
        self.iface = iface
        self.username = username
        self.mac = get_if_hwaddr(iface).lower()
        self.loss = loss
        self.timeout = timeout
        self.retries = retries
        self.verbose = verbose
        self.interactive = sys.stdin.isatty()

        self.sock = conf.L2socket(iface=iface)   # raw Layer 2 send socket
        self.seq = 0
        self.seq_lock = threading.Lock()
        self.print_lock = threading.Lock()
        self.pending_acks = {}       # seq -> threading.Event
        self.peers = {}              # mac -> username
        self.last_seq_from = {}      # mac -> last seq delivered (dup check)
        self.target = BROADCAST

        self.log = open(log_path, "a", encoding="utf-8") if log_path else None
        self.pcap = PcapWriter(pcap_path, sync=True) if pcap_path else None

        self.sniffer = AsyncSniffer(iface=iface, store=False,
                                    lfilter=self._is_for_me, prn=self._on_frame)

    # ------------------------------------------------------------ output
    def show(self, line):
        stamped = f"[{now()}] {line}"
        with self.print_lock:
            if self.interactive:
                sys.stdout.write("\r\033[K" + stamped + "\n> ")
            else:
                sys.stdout.write(stamped + "\n")
            sys.stdout.flush()
        if self.log:
            self.log.write(stamped + "\n")
            self.log.flush()

    def debug(self, line):
        if self.verbose:
            self.show("  .. " + line)

    # ------------------------------------------------------------ sending
    def _next_seq(self):
        with self.seq_lock:
            self.seq = (self.seq % 65535) + 1
            return self.seq

    def _send(self, frame):
        self.sock.send(frame)
        if self.pcap:
            self.pcap.write(frame)
        c = frame[EtherChat]
        self.debug(f"sent {TYPE_NAMES[c.msg_type]} seq={c.seq} -> {frame.dst} "
                   f"({len(frame)} bytes)")

    def send_hello(self, dst=BROADCAST):
        self._send(build_frame(self.mac, dst, HELLO, 0, self.username))

    def send_chat(self, text, dst):
        """Split text to fit the MTU, then send each piece."""
        label = "everyone" if dst == BROADCAST else self.peers.get(dst, dst)
        self.show(f"me -> {label}: {text}")
        data = text.encode("utf-8")
        room = ETH_MTU - HEADER_LEN - len(self.username.encode("utf-8"))
        chunks = [data[i:i + room] for i in range(0, len(data), room)] or [b""]
        if len(chunks) > 1:
            self.show(f"(message is {len(data)} bytes -> split into "
                      f"{len(chunks)} frames)")
        for chunk in chunks:
            if not self._send_one(chunk, dst):
                return False
        return True

    def _send_one(self, payload, dst):
        seq = self._next_seq()
        frame = build_frame(self.mac, dst, MSG, seq, self.username, payload)

        if dst == BROADCAST:                 # broadcast: no ACKs expected
            self._send(frame)
            return True

        # Direct message: stop-and-wait reliable delivery
        done = threading.Event()
        self.pending_acks[seq] = done
        try:
            for attempt in range(1, self.retries + 1):
                start = time.perf_counter()
                self._send(frame)
                if done.wait(self.timeout):
                    rtt = (time.perf_counter() - start) * 1000
                    note = f", attempt {attempt}" if attempt > 1 else ""
                    self.show(f"  [ok] delivered seq={seq} (ACK in {rtt:.1f} ms{note})")
                    return True
                if attempt < self.retries:
                    self.show(f"  [..] no ACK for seq={seq} after "
                              f"{self.timeout:.1f}s, retransmitting "
                              f"({attempt + 1}/{self.retries})")
            self.show(f"  [X] seq={seq} NOT delivered after {self.retries} tries")
            return False
        finally:
            self.pending_acks.pop(seq, None)

    # ------------------------------------------------------------ receiving
    def _is_for_me(self, pkt):
        return (EtherChat in pkt
                and pkt[Ether].src.lower() != self.mac          # skip our own echoes
                and pkt[Ether].dst.lower() in (self.mac, BROADCAST))

    def _on_frame(self, pkt):
        if self.pcap:
            self.pcap.write(pkt)

        if self.loss and random.random() < self.loss:
            c = pkt[EtherChat]
            self.show(f"  [sim] dropped incoming {TYPE_NAMES.get(c.msg_type, '?')} "
                      f"seq={c.seq} (simulated loss)")
            return

        c = pkt[EtherChat]
        src = pkt[Ether].src.lower()
        if c.magic != 0x4543 or not c.crc_ok():
            self.show(f"  [!] corrupt frame from {src} dropped (bad CRC)")
            return

        name = c.username.decode("utf-8", "replace")
        broadcast = pkt[Ether].dst.lower() == BROADCAST
        self.debug(f"recv {TYPE_NAMES.get(c.msg_type, '?')} seq={c.seq} "
                   f"from {src} ({len(pkt)} bytes on wire)")

        if c.msg_type == HELLO:
            new = src not in self.peers
            self.peers[src] = name
            if new:
                self.show(f"* {name} is online ({src})")
            if broadcast:                     # answer discovery directly
                self.send_hello(dst=src)

        elif c.msg_type == MSG:
            self.peers.setdefault(src, name)
            if not broadcast:
                self._send(build_frame(self.mac, src, ACK, c.seq, self.username))
                if self.last_seq_from.get(src) == c.seq:
                    self.show(f"  [dup] seq={c.seq} from {name} already "
                              f"received -- re-sent ACK, not shown again")
                    return
                self.last_seq_from[src] = c.seq
            text = c.message.decode("utf-8", "replace")
            tag = "(all)" if broadcast else "(direct)"
            self.show(f"{name} {tag}: {text}")

        elif c.msg_type == ACK:
            event = self.pending_acks.get(c.seq)
            if event:
                event.set()

        elif c.msg_type == BYE:
            self.peers.pop(src, None)
            self.show(f"* {name} left the chat")

    # ------------------------------------------------------------ commands
    def resolve(self, who):
        who = who.lower()
        if who in ("all", "*", BROADCAST):
            return BROADCAST
        if who.count(":") == 5:
            return who
        for mac, name in self.peers.items():
            if name.lower() == who:
                return mac
        return None

    def target_label(self):
        if self.target == BROADCAST:
            return "everyone"
        return f"{self.peers.get(self.target, '?')} ({self.target})"

    def handle(self, line):
        line = line.strip()
        if not line:
            return True
        if not line.startswith("/"):
            self.send_chat(line, self.target)
            return True

        cmd, _, rest = line.partition(" ")
        cmd = cmd.lower()
        if cmd == "/quit":
            return False
        elif cmd == "/help":
            self.show(HELP)
        elif cmd == "/peers":
            if not self.peers:
                self.show("no peers yet -- try /hello")
            for mac, name in self.peers.items():
                self.show(f"  {name:<12} {mac}")
        elif cmd == "/hello":
            self.send_hello()
            self.show("announced myself to the LAN")
        elif cmd == "/all":
            self.target = BROADCAST
            self.show("now sending to everyone")
        elif cmd == "/to":
            mac = self.resolve(rest)
            if mac:
                self.target = mac
                self.show(f"now sending to {self.target_label()}")
            else:
                self.show(f"unknown peer '{rest}' (see /peers)")
        elif cmd == "/msg":
            who, _, text = rest.partition(" ")
            mac = self.resolve(who)
            if mac and text:
                self.send_chat(text, mac)
            else:
                self.show("usage: /msg <name|mac> <text>")
        else:
            self.show(f"unknown command {cmd} -- try /help")
        return True

    # ------------------------------------------------------------ main loop
    def run(self):
        self.sniffer.start()
        time.sleep(0.3)                       # let the sniffer attach
        self.show(f"EtherChat on {self.iface}  MAC {self.mac}  as '{self.username}'"
                  f"  (EtherType 0x88B5, no IP used)  -- /help for commands")
        if self.loss:
            self.show(f"simulating {self.loss:.0%} incoming frame loss")
        self.send_hello()
        try:
            while True:
                if self.interactive:
                    sys.stdout.write("> ")
                    sys.stdout.flush()
                line = sys.stdin.readline()
                if not line:                  # EOF (e.g. piped input)
                    break
                if not self.handle(line):
                    break
        except KeyboardInterrupt:
            pass
        finally:
            self._send(build_frame(self.mac, BROADCAST, BYE, 0, self.username))
            time.sleep(0.2)
            self.sniffer.stop()
            self.show("bye!")
            if self.pcap:
                self.pcap.close()
            if self.log:
                self.log.close()


def main():
    ap = argparse.ArgumentParser(description="Chat over raw Ethernet frames")
    ap.add_argument("-i", "--iface", required=True,
                    help="network interface, e.g. enp0s8 (see `ip link`)")
    ap.add_argument("-n", "--name", required=True, help="your chat username")
    ap.add_argument("--loss", type=float, default=0.0,
                    help="simulate dropping this fraction of incoming frames (0-1)")
    ap.add_argument("--seed", type=int,
                    help="random seed for --loss, so a demo is repeatable")
    ap.add_argument("--timeout", type=float, default=1.0,
                    help="seconds to wait for an ACK (default 1.0)")
    ap.add_argument("--retries", type=int, default=3,
                    help="send attempts per direct message (default 3)")
    ap.add_argument("--log", help="append the chat transcript to this file")
    ap.add_argument("--pcap", help="save every sent/received frame to a .pcap")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="show every frame sent/received")
    args = ap.parse_args()

    if args.seed is not None:
        random.seed(args.seed)
    if len(args.name.encode("utf-8")) > 32:
        ap.error("username must be 32 bytes or less")

    ChatNode(args.iface, args.name, loss=args.loss, timeout=args.timeout,
             retries=args.retries, verbose=args.verbose,
             log_path=args.log, pcap_path=args.pcap).run()


if __name__ == "__main__":
    main()
