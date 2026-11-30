"""
EtherChat protocol definition (Layer 2 only -- no IP, no TCP/UDP).

An EtherChat message rides directly inside an Ethernet II frame:

    +----------------+----------------+-----------+---------------------------+
    | Dst MAC (6 B)  | Src MAC (6 B)  | EtherType | EtherChat header + data   |
    |                |                |  0x88B5   |                           |
    +----------------+----------------+-----------+---------------------------+

EtherType 0x88B5 is reserved by the IEEE for "Local Experimental" use, so it
will never collide with real protocols such as IPv4 (0x0800) or ARP (0x0806).

EtherChat header (13 bytes, big-endian / network byte order):

    offset  size  field      meaning
    ------  ----  ---------  ------------------------------------------------
      0      2    magic      0x4543 ("EC") -- sanity check that this is ours
      2      1    version    protocol version (1)
      3      1    msg_type   1=MSG  2=ACK  3=HELLO  4=BYE
      4      2    seq        sequence number (used for ACKs / duplicates)
      6      1    name_len   length of the username in bytes
      7      2    msg_len    length of the message in bytes
      9      4    checksum   CRC-32 over header (checksum zeroed) + name + msg
     13      n    username   UTF-8, name_len bytes
   13+n      m    message    UTF-8, msg_len bytes

Why the length fields matter: Ethernet frames have a 60-byte minimum, so a
short chat message gets zero-padded by the sender's NIC/driver. Without
msg_len the receiver could not tell where the real message ends.
"""

import struct
import zlib

from scapy.fields import (ByteEnumField, ByteField, FieldLenField, ShortField,
                          StrLenField, XIntField, XShortField)
from scapy.layers.l2 import Ether
from scapy.packet import Packet, bind_layers

ETHERTYPE = 0x88B5
MAGIC = 0x4543  # "EC"
VERSION = 1
BROADCAST = "ff:ff:ff:ff:ff:ff"

MSG, ACK, HELLO, BYE = 1, 2, 3, 4
TYPE_NAMES = {MSG: "MSG", ACK: "ACK", HELLO: "HELLO", BYE: "BYE"}

HEADER_LEN = 13
ETH_MTU = 1500  # max bytes after the 14-byte Ethernet header


def compute_crc(magic, version, msg_type, seq, username, message):
    """CRC-32 over the header (with checksum = 0) plus username and message."""
    header = struct.pack("!HBBHBHI", magic, version, msg_type, seq,
                         len(username), len(message), 0)
    return zlib.crc32(header + username + message) & 0xFFFFFFFF


class EtherChat(Packet):
    name = "EtherChat"
    fields_desc = [
        XShortField("magic", MAGIC),
        ByteField("version", VERSION),
        ByteEnumField("msg_type", MSG, TYPE_NAMES),
        ShortField("seq", 0),
        FieldLenField("name_len", None, length_of="username", fmt="B"),
        FieldLenField("msg_len", None, length_of="message", fmt="H"),
        XIntField("checksum", None),
        StrLenField("username", b"", length_from=lambda p: p.name_len),
        StrLenField("message", b"", length_from=lambda p: p.msg_len),
    ]

    def post_build(self, pkt, pay):
        # Fill in the CRC automatically when the packet is built for sending.
        if self.checksum is None:
            magic, version, msg_type, seq, name_len, msg_len = struct.unpack(
                "!HBBHBH", pkt[:9])
            body = pkt[HEADER_LEN:]
            username, message = body[:name_len], body[name_len:name_len + msg_len]
            crc = compute_crc(magic, version, msg_type, seq, username, message)
            pkt = pkt[:9] + struct.pack("!I", crc) + pkt[HEADER_LEN:]
        return pkt + pay

    def extract_padding(self, s):
        # Anything after our message is Ethernet padding, not a payload.
        return b"", s

    def crc_ok(self):
        expected = compute_crc(self.magic, self.version, self.msg_type, self.seq,
                               bytes(self.username), bytes(self.message))
        return self.checksum == expected


# Tell Scapy: "an Ethernet frame with type 0x88B5 contains an EtherChat layer"
bind_layers(Ether, EtherChat, type=ETHERTYPE)


def build_frame(src, dst, msg_type, seq, username, message=b""):
    if isinstance(username, str):
        username = username.encode("utf-8")
    if isinstance(message, str):
        message = message.encode("utf-8")
    return (Ether(src=src, dst=dst, type=ETHERTYPE) /
            EtherChat(msg_type=msg_type, seq=seq,
                      username=username, message=message))
