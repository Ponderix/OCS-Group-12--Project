"""
protocol.py - shared definitions for the iLnkP2P / PPPP-class emulator.

This models the *real architecture and documented weaknesses* of the PPPP family
of IoT-camera P2P protocols (CS2 Network / Shenzhen Yunni iLnkP2P / Yi "TNP").

It is grounded in the public reverse-engineering of the protocol:
  - Paul Marrapese  - hacked.camera, PPPP Wireshark dissector (pppp.fdesc)
                      github.com/pmarrapese/iot  (CVE-2019-11219 / -11220)
  - Wladimir Palant - "An overview of the PPPP protocol for IoT cameras" (2025)
                      "Analysis of PPPP encryption" (2026)  palant.info
  - Trend Micro     - "iLnkP2P Flaws Expose Over 2 Million IoT Devices" (2019)

What is faithful here:
  * The 4-byte PPPP message header: MAGIC(0xF1) | TYPE | LENGTH(u16).
  * The real message-type values/names (MSG_DEV_LGN 0x10, MSG_P2P_REQ 0x20,
    MSG_PUNCH_PKT 0x41, MSG_P2P_RDY 0x42, MSG_DRW 0xD0, ...).
  * The three-party design: devices and clients both rendezvous through a
    central "super" server (UDP 32100). It is NOT really peer-to-peer.
  * Predictable UIDs: the check code is a fixed, public function of the serial
    (here a base-22 encoding), so anyone who knows the scheme can regenerate
    every device's UID - the legacy iLnk weakness Marrapese cracked
    (CVE-2019-11219).
  * The "encryption" is a static-key XOR obfuscation, trivially broken by a
    known-plaintext attack because every packet starts with 0xF1 (Palant 2026).

What is deliberately simplified:
  * Payloads are JSON rather than the vendor's packed C structs (readability).
  * NAT hole-punching is modelled as a short PUNCH/RDY exchange over loopback;
    there is no real NAT on localhost.
  * We implement a handful of the ~70 message types - only those on the paths
    we demonstrate.

Because payloads are our own JSON, this code talks only to the bundled
emulator and cannot communicate with any real device or server.
"""

import hmac
import hashlib
import struct
import json

import pcap

# ---------------------------------------------------------------------------
# Wire header.  Real PPPP: byte0 = magic (0xF1 for CS2/iLnk), byte1 = message
# type, bytes2-3 = payload length (u16).  No UID in the header - the device ID
# travels inside the payload of login / lookup messages.
# ---------------------------------------------------------------------------
MAGIC = 0xF1

# Real PPPP message types (values per Marrapese's dissector / Palant's tables).
MSG_HELLO        = 0x00   # -> server: "are you there?" (keepalive / probe)
MSG_HELLO_ACK    = 0x01
MSG_DEV_LGN      = 0x10   # device  -> server: register my UID + my address
MSG_DEV_LGN_ACK  = 0x11
MSG_P2P_REQ      = 0x20   # client  -> server: resolve this UID to an address
MSG_P2P_REQ_ACK  = 0x21   # server  -> client: here is the device (or not found)
MSG_PUNCH_PKT    = 0x41   # client <-> device: NAT hole-punch packet
MSG_P2P_RDY      = 0x42   # device  -> client: punch done, channel is open
MSG_DRW          = 0xD0   # the TCP-like data channel (carries the camera app)
MSG_DRW_ACK      = 0xD1
MSG_CLOSE        = 0xF0

MSG_NAMES = {
    MSG_HELLO: "MSG_HELLO", MSG_HELLO_ACK: "MSG_HELLO_ACK",
    MSG_DEV_LGN: "MSG_DEV_LGN", MSG_DEV_LGN_ACK: "MSG_DEV_LGN_ACK",
    MSG_P2P_REQ: "MSG_P2P_REQ", MSG_P2P_REQ_ACK: "MSG_P2P_REQ_ACK",
    MSG_PUNCH_PKT: "MSG_PUNCH_PKT", MSG_P2P_RDY: "MSG_P2P_RDY",
    MSG_DRW: "MSG_DRW", MSG_DRW_ACK: "MSG_DRW_ACK", MSG_CLOSE: "MSG_CLOSE",
}

# The vendor's central servers listen on UDP 32100 (LAN discovery is 32108).
SUPERNODE_PORT = 32100

UID_PREFIX = "DEMO"
UID_CHECK_CHARS = "BCDEFGHJKLMNPRSTUVWXYZ"


# ---------------------------------------------------------------------------
# UID scheme  (models the predictable-UID weakness, CVE-2019-11219)
#
# Lab UID format: PREFIX-NNNNNNN-CCCCC, with a five-character base-22 code.
# This intentionally uses the simplified predictable scheme from the example.
# ---------------------------------------------------------------------------
def uid_check(prefix: str, serial: int) -> str:
    """Return the lab's five-character base-22 check code for a serial."""
    checksum = serial % (len(UID_CHECK_CHARS) ** 5)
    verification = ""
    for _ in range(5):
        verification = UID_CHECK_CHARS[checksum % len(UID_CHECK_CHARS)] + verification
        checksum //= len(UID_CHECK_CHARS)
    return verification


def make_uid(serial: int, prefix: str = UID_PREFIX) -> str:
    return f"{prefix}-{serial:07d}-{uid_check(prefix, serial)}"


def parse_uid(uid: str):
    try:
        prefix, serial_s, chk = uid.split("-")
        return prefix, int(serial_s), chk
    except Exception:
        return None


def is_valid_uid(uid: str) -> bool:
    parsed = parse_uid(uid)
    if not parsed:
        return False
    prefix, serial, chk = parsed
    return uid_check(prefix, serial) == chk


def make_uid_secure(serial: int, secret: str, prefix: str = UID_PREFIX) -> str:
    """
    A *non-enumerable* UID (the mitigation). The check code is an unguessable
    HMAC of the serial under a per-device secret, NOT the public base-22 scheme, so
    an attacker who knows the legacy algorithm cannot regenerate it. The legit
    owner (who has the secret) still gets a stable, reproducible UID.

    In a real product you would simply ship long random device IDs; deriving it
    here keeps the demo reproducible without the owner having to read the UID
    off the device each run.
    """
    chk = hmac.new(secret.encode(), f"{prefix}{serial:07d}".encode(),
                   hashlib.sha256).hexdigest().upper()[:5]
    return f"{prefix}-{serial:07d}-{chk}"


# ---------------------------------------------------------------------------
# "Encryption"  (models CVE-2019-11220 + Palant's 2026 encryption analysis)
#
# Real PPPP "encryption" is a static-key XOR obfuscation: a key extracted from
# the phone app is mashed to four bytes and XORed over the whole packet, header
# included. Palant estimates ~540k effective keys and shows it falls to a
# known-plaintext attack - and known plaintext is free, because every packet
# starts with the magic byte 0xF1. iLnk in particular ships with NO real
# authentication or encryption at all.
#
# APP_KEY stands in for the key you would pull out of the vendor's APK.
# ---------------------------------------------------------------------------
APP_KEY = 0xBBAA   # a static key "extracted from the app" (2 bytes, like BBAA/FFFF)


def _keystream(n: int, key: int) -> bytes:
    """Mash the key to 4 bytes and repeat it (models the 4-byte-mashed table)."""
    k0, k1 = (key >> 8) & 0xFF, key & 0xFF
    k = bytes([k0, k1, k0 ^ k1, (k0 + k1) & 0xFF])
    return bytes(k[i % 4] for i in range(n))


def obfuscate(data: bytes, key: int = APP_KEY) -> bytes:
    ks = _keystream(len(data), key)
    return bytes(b ^ ks[i] for i, b in enumerate(data))


# XOR is symmetric, so deobfuscation is the same operation.
deobfuscate = obfuscate


# ---------------------------------------------------------------------------
# Authentication token (used ONLY by the patched camera).
# Vulnerable iLnk has no auth at all; the secure mode adds a fresh-nonce
# challenge/response and derives a per-session channel key from it.
# ---------------------------------------------------------------------------
def auth_token(password: str, nonce: bytes) -> str:
    return hmac.new(password.encode(), nonce, hashlib.sha256).hexdigest()[:16]


def derive_session_key(password: str, nonce: bytes) -> bytes:
    """
    Derive a full 256-bit per-session key from the authenticated handshake.
    Unlike the vulnerable XOR app-key, this is a real secret: you cannot brute
    force a 256-bit key, and without the password you cannot derive it at all.
    """
    return hmac.new(password.encode(), nonce + b"channel", hashlib.sha256).digest()


def stream_xor(key: bytes, counter: int, data: bytes) -> bytes:
    """
    A real stream cipher: HMAC-SHA256 in counter mode produces the keystream.
    seal and open are the same XOR operation. This is what the *patched* camera
    uses for the feed, in place of the broken static-key obfuscation.
    """
    out = bytearray()
    block = b""
    blocks = 0
    while len(out) < len(data):
        block = hmac.new(key, counter.to_bytes(8, "big") + blocks.to_bytes(4, "big"),
                         hashlib.sha256).digest()
        for b in block:
            if len(out) >= len(data):
                break
            out.append(data[len(out)] ^ b)
        blocks += 1
    return bytes(out)


# ---------------------------------------------------------------------------
# TNP variant  (models Yi Technology's p2p_tnp, CVE-2018-3934: nonce reuse)
#
# TNP adds a challenge/response, but the vulnerable firmware REUSES one fixed
# nonce for every session and derives the feed key from values that travel on
# the wire (the auth token) plus that nonce. Two consequences:
#   * the auth token is constant, so a token observed once can be REPLAYED to
#     authenticate forever, with no password (the CVE-2018-3934 bypass);
#   * the session key is reconstructable by anyone who sees that token, so an
#     eavesdropper decrypts the feed without the password.
# The patched camera fixes both: a fresh random nonce per session, and a key
# bound to the password (derive_session_key), not to the wire.
# ---------------------------------------------------------------------------
TNP_PREFIX = "TNPUSAC"
TNP_FIXED_NONCE = bytes(16)   # reused every session - this is the bug


def make_uid_tnp(serial: int, prefix: str = TNP_PREFIX) -> str:
    return f"{prefix}-{serial:06d}-{uid_check(prefix, serial)}"


def tnp_session_key(auth_token_hex: str, nonce: bytes) -> bytes:
    """Vulnerable key derivation: bound to the token (which is sent on the wire)
    and the nonce, not to the password. With a reused nonce, anyone who observes
    one token can reconstruct this key."""
    return hmac.new(auth_token_hex.encode(), nonce + b"tnp-channel", hashlib.sha256).digest()


# ---------------------------------------------------------------------------
# Packet framing:  MAGIC(1) | TYPE(1) | LEN(2) | JSON payload(LEN)
# ---------------------------------------------------------------------------
def pack(msg_type: int, payload_obj=None) -> bytes:
    payload = b"" if payload_obj is None else json.dumps(payload_obj).encode()
    return struct.pack("!BBH", MAGIC, msg_type, len(payload)) + payload


def unpack(data: bytes):
    if len(data) < 4 or data[0] != MAGIC:
        raise ValueError("bad packet")
    _, msg_type, plen = struct.unpack("!BBH", data[:4])
    payload_b = data[4:4 + plen]
    payload = json.loads(payload_b) if payload_b else {}
    return msg_type, payload


def send(sock, data: bytes, dst=None):
    """
    Send on a socket and tap the packet for pcap capture (sends-only, so every
    packet is logged exactly once). dst=None means a connected socket.
    """
    if dst is None:
        sock.send(data)
        try:
            peer = sock.getpeername()
        except OSError:
            peer = ("127.0.0.1", 0)
    else:
        sock.sendto(data, dst)
        peer = dst
    try:
        src = sock.getsockname()
    except OSError:
        src = ("127.0.0.1", 0)
    pcap.record(src, peer, data)
