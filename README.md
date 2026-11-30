# EtherChat — Chat over Raw Ethernet Frames (Layer 2 only)

EtherChat is a small chat program that sends messages **directly inside Ethernet
frames**. There are no IP addresses, no TCP or UDP, and no ports. Machines find
each other and talk using only **MAC addresses** and a custom EtherType
(`0x88B5`).

Built with Python and [Scapy](https://scapy.net/). Tested on Linux with two
VirtualBox VMs on an internal network, and with two Linux network namespaces.

## Features

| Feature | How it works |
|---|---|
| Peer discovery | `HELLO` frame broadcast to `ff:ff:ff:ff:ff:ff`; each peer answers with a unicast `HELLO` |
| Group chat | `MSG` frames sent to the broadcast MAC |
| Direct messages | `MSG` frames sent to one peer's MAC |
| Reliable delivery (direct messages) | Stop-and-wait: sequence numbers, `ACK`s, 1 s timeout, up to 3 retransmissions, duplicate detection |
| Integrity check | CRC-32 over header + data; corrupted frames are dropped |
| Long messages | Split across several frames to fit the 1500-byte Ethernet MTU |
| Loss simulation | `--loss 0.3` drops 30% of incoming frames to show retransmission working |
| Evidence for demos | `--log` saves a transcript, `--pcap` saves every frame for Wireshark |
| Wireshark dissector | `wireshark/etherchat.lua` decodes every EtherChat field |

## Repository layout

```
ethchat.py              full chat application
etherchat_proto.py      protocol definition (custom Scapy layer + CRC)
simple/send.py          step 1: smallest possible raw-frame sender
simple/recv.py          step 1: smallest possible raw-frame receiver
wireshark/etherchat.lua Wireshark plugin that decodes EtherChat frames
scripts/lab_netns.sh    2-"machine" lab on one Linux box (no VMs needed)
sample/                 real output from test runs (transcripts, .pcap, decodes)
```

## The protocol

Every EtherChat message is a single Ethernet II frame:

```
| Dst MAC (6) | Src MAC (6) | EtherType 0x88B5 (2) | EtherChat header (13) | username | message |
```

`0x88B5` is the IEEE "Local Experimental EtherType", reserved for exactly this
kind of experiment, so it never conflicts with IPv4 (`0x0800`) or ARP (`0x0806`).

**EtherChat header** (13 bytes, network byte order):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0 | 2 | magic | `0x4543` ("EC"), a quick check that the frame is ours |
| 2 | 1 | version | `1` |
| 3 | 1 | msg_type | `1`=MSG, `2`=ACK, `3`=HELLO, `4`=BYE |
| 4 | 2 | seq | sequence number for ACKs and duplicate detection |
| 6 | 1 | name_len | username length (bytes) |
| 7 | 2 | msg_len | message length (bytes) |
| 9 | 4 | checksum | CRC-32 of header (checksum zeroed) + username + message |
| 13 | n | username | UTF-8 |
| 13+n | m | message | UTF-8 |

Why the length fields matter: Ethernet frames must be at least 60 bytes long,
so a short message gets **zero-padded** by the network card. `simple/recv.py`
shows the problem and works around it with `rstrip(b"\x00")`. The real protocol
uses `msg_len` to know exactly where the message ends.

### Message flow

```mermaid
sequenceDiagram
    participant A as alice (08:00:27:..:0a)
    participant L as Ethernet LAN
    participant B as bob (08:00:27:..:0b)
    A->>L: HELLO  dst=ff:ff:ff:ff:ff:ff
    L->>B: HELLO (broadcast)
    B->>A: HELLO  dst=alice MAC (unicast reply)
    A->>L: MSG seq=1 "hi all"  dst=broadcast (no ACK)
    A->>B: MSG seq=2 "hi bob"  dst=bob MAC
    B--xA: ACK seq=2 (lost)
    Note over A: no ACK after 1 s, so retransmit
    A->>B: MSG seq=2 "hi bob" (again)
    Note over B: seq 2 already seen, so re-ACK but don't show it twice
    B->>A: ACK seq=2
    A->>L: BYE  dst=broadcast
```

## Lab setup (VirtualBox)

### Topology

```mermaid
flowchart LR
    subgraph Host["Host computer (VirtualBox)"]
      A["VM 1: alice<br/>Ubuntu<br/>enp0s8 = 08:00:27:..:..<br/>no IP address"]
      B["VM 2: bob<br/>Ubuntu<br/>enp0s8 = 08:00:27:..:..<br/>no IP address"]
      SW(("VirtualBox internal<br/>network 'ethchat-lan'<br/>(acts as a Layer 2 switch)"))
      A --- SW --- B
    end
```

Each VM has two network adapters:

* **Adapter 1: NAT.** Used only to download packages. EtherChat does not use it.
* **Adapter 2: Internal Network, named `ethchat-lan`.** This is the chat LAN. It
  has no DHCP server and no router, so the VMs get no IP address on it.

### Steps

1. **Create VM 1**: Ubuntu 24.04 (Desktop or Server), 2 GB RAM, 20 GB disk.
2. **Settings > Network > Adapter 2**: enable it, set *Attached to: Internal
   Network*, set *Name* to `ethchat-lan`, and under *Advanced* set *Promiscuous
   Mode* to `Allow VMs`.
3. **Clone VM 1 into VM 2** (*right-click > Clone*). Choose **"Generate new MAC
   addresses for all network adapters"**, because two NICs with the same MAC
   cannot talk to each other.
4. **On both VMs**, install the tools and get the code:
   ```bash
   sudo apt update
   sudo apt install -y python3-scapy git wireshark
   git clone <this-repo-url> ethernet-chat && cd ethernet-chat
   ```
5. **Find the chat interface and bring it up** (usually `enp0s8`):
   ```bash
   ip -br link                    # list interfaces and their MACs
   sudo ip link set enp0s8 up
   ip -4 addr show enp0s8         # prints nothing, which proves there is no IPv4 address
   ```
   *(Optional, Ubuntu Desktop: in Settings > Network, set the second wired
   connection's IPv4 and IPv6 to "Disabled" so the OS stops trying DHCP on it.)*

### No VMs? Use the one-machine lab (Linux only)

`scripts/lab_netns.sh` builds two network namespaces joined by a virtual
Ethernet cable. Each one acts like a separate computer:

```bash
sudo ./scripts/lab_netns.sh up
sudo ip netns exec alice python3 ethchat.py -i veth-alice -n alice   # terminal 1
sudo ip netns exec bob   python3 ethchat.py -i veth-bob   -n bob     # terminal 2
sudo ./scripts/lab_netns.sh down
```

## Running

Raw frames need root, so always use `sudo`.

**Step 1: minimal sender/receiver** (shows a bare frame with no protocol):

```bash
# VM 2
sudo python3 simple/recv.py enp0s8
# VM 1
sudo python3 simple/send.py enp0s8 broadcast "hello LAN"
sudo python3 simple/send.py enp0s8 <VM2-MAC> "hello bob"
```

**Step 2: full chat:**

```bash
# VM 1
sudo python3 ethchat.py -i enp0s8 -n alice --log alice_chat.txt --pcap alice.pcap
# VM 2
sudo python3 ethchat.py -i enp0s8 -n bob
```

Chat commands:

```
<text>                 send to the current target (default: everyone)
/msg <name|mac> <text> send one direct message (reliable, ACKed)
/to <name|mac>         make a peer the default target
/all                   go back to broadcasting
/peers                 list discovered peers
/hello                 re-announce yourself
/help                  show help
/quit                  say goodbye and exit
```

Options:

| Option | Meaning |
|---|---|
| `-i IFACE` | interface (required) |
| `-n NAME` | username, up to 32 bytes (required) |
| `-v` | print every frame sent and received, with its size |
| `--loss 0.3` | drop 30% of incoming frames (simulated loss) |
| `--seed N` | fixed random seed so a loss demo repeats exactly |
| `--timeout 1.0` / `--retries 3` | ACK timeout and number of send attempts |
| `--log FILE` | append a transcript |
| `--pcap FILE` | save all frames for Wireshark |

## Viewing the traffic in Wireshark

1. Copy `wireshark/etherchat.lua` into your personal plugins folder
   (Linux/macOS: `~/.local/lib/wireshark/plugins/`, Windows:
   `%APPDATA%\Wireshark\plugins\`), then restart Wireshark.
2. Capture on `enp0s8`, or open a `.pcap` saved with `--pcap`, and use the
   display filter **`etherchat`**.
3. Wireshark turns off Lua plugins when it runs as root. Either open the
   `.pcap` as a normal user, or allow live capture without root:
   `sudo dpkg-reconfigure wireshark-common` (answer Yes), then
   `sudo usermod -aG wireshark $USER`, then log out and back in.

Decoded output from a real run (see `sample/wireshark_decode.txt`):

```
1  02:00:00:00:00:0a → Broadcast  EtherChat 32 HELLO seq=0 from alice
4  02:00:00:00:00:0a → Broadcast  EtherChat 72 MSG seq=1 from alice: "hey bob, this is going over raw Ethernet"
6  02:00:00:00:00:0a → 02:00:00:00:00:0b EtherChat 56 MSG seq=2 from alice: "this one is just for you"
7  02:00:00:00:00:0b → 02:00:00:00:00:0a EtherChat 30 ACK seq=2 from bob
```

## Demo script (for screenshots and video)

1. `ip -br link` and `ip -4 addr show enp0s8` on both VMs: show the MACs and that there is **no IP**.
2. Run `simple/recv.py` and `simple/send.py`: one raw frame crosses the LAN.
3. Start `ethchat.py` on both VMs: they discover each other (`* bob is online`).
4. Chat with broadcast messages, then `/msg bob ...`: direct message gets `[ok] delivered (ACK in x ms)`.
5. Restart both with `--loss 0.3 --seed 7`: you see `[sim] dropped`, `[..] retransmitting`, and `[dup] ... re-sent ACK`.
6. Send a very long message: it is split across frames.
7. Open the capture in Wireshark with the plugin and click a frame to show every field.

The `sample/` folder has real output for each of these steps.

## Limitations and possible extensions

* It only works inside one broadcast domain (one LAN or VLAN). Routers do not
  forward Layer 2 frames. That is the point: EtherChat lives below IP.
* There is no encryption or authentication. Anyone on the LAN can read or fake
  messages, the same problem behind ARP spoofing.
* Long messages arrive as several chat lines. A "more fragments" flag could
  rejoin them.
* Possible next steps: a sliding window instead of stop-and-wait, encryption
  with a shared key, file transfer.

## References

* Scapy documentation: https://scapy.readthedocs.io/
* freeCodeCamp, "How to Use Scapy – Python Networking Tool Explained": https://www.freecodecamp.org/news/how-to-use-scapy-python-networking/
* IEEE Std 802-2014, *IEEE Standard for Local and Metropolitan Area Networks: Overview and Architecture* (Local Experimental EtherTypes 88-B5 / 88-B6)
* Wireshark Developer's Guide, Lua support: https://www.wireshark.org/docs/
* Oracle VirtualBox User Manual, Virtual Networking (Internal Networking): https://www.virtualbox.org/manual/
* Linux `ip-netns(8)` and `veth(4)` manual pages
