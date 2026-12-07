"""
pcap.py - write the emulator's UDP traffic to a real libpcap file.

We don't need tcpdump or root: each process writes the packets it SENDS to its
own .pcap (logging sends-only means every packet is captured exactly once, with
the right src->dst), and run_demo merges them by timestamp into one demo.pcap.

Each application payload is wrapped in Ethernet + IPv4 + UDP so Wireshark
dissects it as ordinary UDP (you then "Decode As..." or just read the payload).
The bytes are logged exactly as they go on the wire - so the vulnerable camera's
feed shows up XOR-obfuscated, which is the point for the write-up.

Capture is opt-in via the ILNK_PCAP_DIR environment variable (run_demo sets it).
"""

import os
import time
import struct
import glob as _glob

_LINKTYPE_ETHERNET = 1
_PCAP_MAGIC = 0xA1B2C3D4

_writer = None   # per-process lazy singleton


def _ip_to_bytes(ip: str) -> bytes:
    parts = ip.split(".")
    if len(parts) != 4:
        return b"\x7f\x00\x00\x01"   # fall back to 127.0.0.1
    return bytes(int(x) & 0xFF for x in parts)


def _udp_frame(src_ip, src_port, dst_ip, dst_port, payload: bytes) -> bytes:
    udp_len = 8 + len(payload)
    udp = struct.pack("!HHHH", src_port & 0xFFFF, dst_port & 0xFFFF, udp_len, 0) + payload
    total = 20 + udp_len
    ip = struct.pack("!BBHHHBBH4s4s",
                     0x45, 0, total, 0, 0x4000, 64, 17, 0,
                     _ip_to_bytes(src_ip), _ip_to_bytes(dst_ip))
    eth = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
    return eth + ip + udp


class PcapWriter:
    def __init__(self, path):
        self.f = open(path, "wb")
        # classic pcap global header, little-endian
        self.f.write(struct.pack("<IHHiIII", _PCAP_MAGIC, 2, 4, 0, 0, 65535,
                                 _LINKTYPE_ETHERNET))

    def write(self, ts, src_ip, src_port, dst_ip, dst_port, payload):
        frame = _udp_frame(src_ip, src_port, dst_ip, dst_port, payload)
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        self.f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        self.f.write(frame)
        self.f.flush()

    def close(self):
        try:
            self.f.close()
        except Exception:
            pass


def record(src, dst, payload: bytes):
    """Log one sent packet. No-op unless ILNK_PCAP_DIR is set."""
    dirp = os.environ.get("ILNK_PCAP_DIR")
    if not dirp:
        return
    global _writer
    if _writer is None:
        os.makedirs(dirp, exist_ok=True)
        _writer = PcapWriter(os.path.join(dirp, f"{os.getpid()}.pcap"))
    try:
        s_ip, s_port = src[0] or "127.0.0.1", src[1]
        d_ip, d_port = dst[0], dst[1]
        _writer.write(time.time(), s_ip, s_port, d_ip, d_port, payload)
    except Exception:
        pass   # capture must never break the demo


# ---------------------------------------------------------------------------
# Merge per-process captures (ILNK_PCAP_DIR/*.pcap) into one file, by timestamp.
# ---------------------------------------------------------------------------
def _read_records(path):
    with open(path, "rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24:
            return
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                return
            sec, usec, incl, _orig = struct.unpack("<IIII", rh)
            body = f.read(incl)
            if len(body) < incl:
                return
            yield (sec, usec, body)


def merge(src_dir, out_path):
    records = []
    for path in _glob.glob(os.path.join(src_dir, "*.pcap")):
        records.extend(_read_records(path))
    records.sort(key=lambda r: (r[0], r[1]))
    with open(out_path, "wb") as f:
        f.write(struct.pack("<IHHiIII", _PCAP_MAGIC, 2, 4, 0, 0, 65535,
                            _LINKTYPE_ETHERNET))
        for sec, usec, body in records:
            f.write(struct.pack("<IIII", sec, usec, len(body), len(body)))
            f.write(body)
    return len(records)
