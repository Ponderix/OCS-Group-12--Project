"""
camera_sim.py - a mock IoT camera speaking the emulator's PPPP-class protocol.

Startup: the camera binds a UDP port and LOGS IN to the supernode (MSG_DEV_LGN),
announcing its UID and address - exactly as a real device phones home to the
vendor's servers. It then serves whoever reaches it through the rendezvous.

Two modes:

  (default)  VULNERABLE  - models real iLnkP2P:
             * predictable UID (check code is a public function of the
               serial, CVE-2019-11219)
             * NO authentication - anyone who completes the rendezvous punch
               can request the feed (CVE-2019-11220)
             * feed "encryption" is the static app-key XOR obfuscation, which a
               known-plaintext attack breaks instantly (Palant 2026)

  --tnp      VULNERABLE (Yi "TNP", CVE-2018-3934) - adds a challenge/response,
             but reuses ONE fixed nonce for every session and derives the feed
             key from the auth token (which is sent on the wire). So the token
             can be replayed to authenticate with no password, and anyone who
             sees it can reconstruct the key and decrypt the feed.

  --secure   PATCHED - the mitigation story:
             * non-enumerable random UID
             * fresh-nonce challenge/response authentication before streaming
             * feed encrypted with a real 256-bit per-session key (HMAC-CTR)
"""

import socket
import argparse
import os

import protocol as p
import jpeg


def run(port: int, secure: bool, serial: int, password: str,
        host: str = "127.0.0.1", super_host: str = "127.0.0.1",
        super_port: int = p.SUPERNODE_PORT, tnp: bool = False):

    if tnp:
        uid = p.make_uid_tnp(serial)
    elif secure:
        uid = p.make_uid_secure(serial, password)
    else:
        uid = p.make_uid(serial)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))

    # --- phone home: register with the rendezvous server ---
    p.send(sock, p.pack(p.MSG_DEV_LGN, {"uid": uid, "port": port}),
           (super_host, super_port))

    peers = {}        # addr -> {"punched":bool, "authed":bool, "skey":bytes, "tx":int}

    mode = "TNP" if tnp else ("SECURE" if secure else "VULNERABLE")
    print(f"[camera/{mode}] online at {host}:{port}  UID={uid}  "
          f"(registered with supernode {super_host}:{super_port})", flush=True)

    while True:
        data, addr = sock.recvfrom(65536)

        # On the vulnerable camera the data channel is XOR-obfuscated with the
        # static app key. Control packets (punch) are sent in the clear. We
        # detect an obfuscated DRW packet by trying the app key first.
        mt = pl = None
        try:
            mt, pl = p.unpack(data)
        except ValueError:
            if not (secure or tnp):
                try:
                    mt, pl = p.unpack(p.deobfuscate(data))   # obfuscated DRW
                except ValueError:
                    continue
            else:
                continue

        if mt == p.MSG_DEV_LGN_ACK:
            continue   # our own registration ack, ignore

        if mt == p.MSG_PUNCH_PKT:
            # NAT hole-punch: a client the server pointed at us. We accept it.
            peers[addr] = {"punched": True, "authed": False, "skey": None, "tx": 0}
            p.send(sock, p.pack(p.MSG_P2P_RDY, {"uid": uid}), addr)

        elif mt == p.MSG_DRW:
            peer = peers.get(addr)
            if not peer or not peer["punched"]:
                continue
            cmd = pl.get("cmd")

            if secure or tnp:
                # ---- challenge/response before streaming ----
                # TNP reuses one fixed nonce and keys the feed off the token
                # (both weaknesses); the patched camera uses a fresh nonce and
                # a password-bound key.
                if cmd == "auth_init":
                    nonce = p.TNP_FIXED_NONCE if tnp else os.urandom(16)
                    peer["nonce"] = nonce
                    p.send(sock, p.pack(p.MSG_DRW, {"cmd": "challenge",
                                                    "nonce": nonce.hex()}), addr)
                elif cmd == "auth_resp":
                    nonce = peer.get("nonce")
                    token = pl.get("token", "")
                    if nonce and token == p.auth_token(password, nonce):
                        peer["authed"] = True
                        peer["skey"] = (p.tnp_session_key(token, nonce) if tnp
                                        else p.derive_session_key(password, nonce))
                        peer.pop("nonce", None)   # single use
                        p.send(sock, p.pack(p.MSG_DRW, {"cmd": "auth_ok"}), addr)
                    else:
                        p.send(sock, p.pack(p.MSG_DRW, {"cmd": "auth_fail"}), addr)
                elif cmd == "stream_req" and peer["authed"]:
                    _send_feed_secure(sock, addr, peer)
            else:
                # ---- vulnerable: no auth at all, stream to anyone ----
                if cmd == "stream_req":
                    _send_feed_obfuscated(sock, addr)

        elif mt == p.MSG_CLOSE:
            peers.pop(addr, None)


def _send_feed_obfuscated(sock, addr):
    """Vulnerable feed: real MJPEG frames 'encrypted' with the static app-key XOR."""
    for i in range(1, 6):
        frame = {"cmd": "frame", "n": i, "jpg": jpeg.frame(i).hex()}
        pkt = p.pack(p.MSG_DRW, frame)
        p.send(sock, p.obfuscate(pkt), addr)      # static app key, header included


def _send_feed_secure(sock, addr, peer):
    """Patched feed: real MJPEG frames encrypted with the 256-bit session key."""
    for i in range(1, 6):
        ct = p.stream_xor(peer["skey"], peer["tx"], jpeg.frame(i))
        frame = {"cmd": "frame", "n": i, "ctr": peer["tx"], "ct": ct.hex()}
        peer["tx"] += 1
        p.send(sock, p.pack(p.MSG_DRW, frame), addr)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1", help="bind address (0.0.0.0 in a container)")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--serial", type=int, default=42)
    ap.add_argument("--password", default="hunter2")
    ap.add_argument("--secure", action="store_true")
    ap.add_argument("--tnp", action="store_true", help="Yi TNP mode (CVE-2018-3934)")
    ap.add_argument("--super-host", default="127.0.0.1")
    ap.add_argument("--super-port", type=int, default=p.SUPERNODE_PORT)
    args = ap.parse_args()
    try:
        run(args.port, args.secure, args.serial, args.password,
            args.host, args.super_host, args.super_port, args.tnp)
    except KeyboardInterrupt:
        pass
