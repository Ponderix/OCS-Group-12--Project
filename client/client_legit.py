"""
client_legit.py - the honest camera app.

It knows the camera's UID and password (you read the UID off the device label).
It does the full real flow:

  1. RESOLVE  - ask the supernode to turn the UID into an address (MSG_P2P_REQ).
  2. PUNCH    - hole-punch to the device (MSG_PUNCH_PKT / MSG_P2P_RDY).
  3. STREAM   - open the data channel (MSG_DRW) and pull the feed.

Against the vulnerable camera the feed is only XOR-obfuscated with the static
app key (which a real app also ships), so we deobfuscate with that key. Against
the patched camera we authenticate first and decrypt with the session key.
"""

import socket
import argparse
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'system'))

import protocol as p


def recv(sock):
    sock.settimeout(2.0)
    data, _ = sock.recvfrom(65536)
    return data


def resolve(sock, uid, super_addr):
    p.send(sock, p.pack(p.MSG_P2P_REQ, {"uid": uid}), super_addr)
    _, pl = p.unpack(recv(sock))
    if not pl.get("found"):
        return None
    return (pl["ip"], int(pl["port"]))


def run(uid: str, password: str, secure: bool,
        super_host: str = "127.0.0.1", super_port: int = p.SUPERNODE_PORT,
        tnp: bool = False):

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    super_addr = (super_host, super_port)

    # 1. resolve the UID through the rendezvous server
    dev = resolve(sock, uid, super_addr)
    if not dev:
        print(f"[client] supernode has no record of {uid}", flush=True)
        return
    print(f"[client] supernode resolved {uid} -> {dev[0]}:{dev[1]}", flush=True)
    sock.connect(dev)

    # 2. punch
    p.send(sock, p.pack(p.MSG_PUNCH_PKT, {"uid": uid}))
    recv(sock)   # MSG_P2P_RDY
    print("[client] P2P channel open", flush=True)

    # 3. stream
    if secure or tnp:
        p.send(sock, p.pack(p.MSG_DRW, {"cmd": "auth_init"}))
        _, pl = p.unpack(recv(sock))
        nonce = bytes.fromhex(pl["nonce"])
        token = p.auth_token(password, nonce)
        p.send(sock, p.pack(p.MSG_DRW, {"cmd": "auth_resp", "token": token}))
        _, pl = p.unpack(recv(sock))
        if pl.get("cmd") != "auth_ok":
            print("[client] auth FAILED", flush=True)
            return
        print("[client] authenticated with the real password", flush=True)
        skey = (p.tnp_session_key(token, nonce) if tnp
                else p.derive_session_key(password, nonce))

        p.send(sock, p.pack(p.MSG_DRW, {"cmd": "stream_req"}))
        frames = 0
        try:
            while True:
                _, pl = p.unpack(recv(sock))
                if pl.get("cmd") == "frame":
                    p.stream_xor(skey, pl["ctr"], bytes.fromhex(pl["ct"]))  # decrypt
                    frames += 1
        except socket.timeout:
            pass
        print(f"[client] pulled {frames} feed frames (authenticated, encrypted)", flush=True)
    else:
        p.send(sock, p.pack(p.MSG_DRW, {"cmd": "stream_req"}))
        frames = 0
        try:
            while True:
                _, pl = p.unpack(p.deobfuscate(recv(sock)))   # app-key deobfuscation
                if pl.get("cmd") == "frame":
                    frames += 1
        except socket.timeout:
            pass
        print(f"[client] pulled {frames} feed frames (legitimate access)", flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--uid", required=True)
    ap.add_argument("--password", default="hunter2")
    ap.add_argument("--secure", action="store_true")
    ap.add_argument("--tnp", action="store_true", help="Yi TNP mode (CVE-2018-3934)")
    ap.add_argument("--super-host", default="127.0.0.1")
    ap.add_argument("--super-port", type=int, default=p.SUPERNODE_PORT)
    args = ap.parse_args()
    run(args.uid, args.password, args.secure, args.super_host, args.super_port, args.tnp)
