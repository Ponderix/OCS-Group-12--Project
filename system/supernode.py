"""
supernode.py - the central rendezvous server (the "super" server).

This is the piece that makes PPPP/iLnkP2P *not actually peer-to-peer*: despite
the marketing, devices and clients never find each other on their own. Each
camera logs in to a vendor-run server (UDP 32100) and announces its UID; a
client that wants a camera asks the same server to resolve that UID to an
address. The server then helps the two sides punch through NAT (or relays the
traffic outright).

Two documented weaknesses live right here:

  * CVE-2019-11219 - the server is an ONLINE-UID ORACLE. It will happily tell
    anyone whether a given UID is online and where it is. Combined with
    predictable UIDs, that lets an attacker enumerate every live device.
  * There is no authentication of who may *ask*. Any party can resolve any UID.

In the real protocol each network runs ~3 redundant servers; we run one.
"""

import socket
import argparse
import time

import protocol as p


def run(host: str = "127.0.0.1", port: int = p.SUPERNODE_PORT, verbose: bool = True):
    registry = {}   # uid -> {"ip":..., "port":..., "last_seen":...}

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    print(f"[supernode] rendezvous server online at {host}:{port}", flush=True)

    while True:
        data, addr = sock.recvfrom(65536)
        try:
            mt, pl = p.unpack(data)
        except ValueError:
            continue

        if mt == p.MSG_DEV_LGN:
            # A camera registers. Its reachable address is the source IP we see
            # plus the UDP port it tells us it is listening on.
            uid = pl.get("uid", "")
            dev_port = int(pl.get("port", 0))
            registry[uid] = {"ip": addr[0], "port": dev_port, "last_seen": time.time()}
            if verbose:
                print(f"[supernode] DEV_LGN  {uid}  ->  {addr[0]}:{dev_port}", flush=True)
            p.send(sock, p.pack(p.MSG_DEV_LGN_ACK, {"uid": uid, "ok": True}), addr)

        elif mt == p.MSG_P2P_REQ:
            # Anyone - legit client OR attacker - can resolve a UID. This is the
            # enumeration oracle (CVE-2019-11219): the reply reveals existence.
            uid = pl.get("uid", "")
            rec = registry.get(uid)
            if rec:
                if verbose:
                    print(f"[supernode] P2P_REQ {uid}  ->  FOUND "
                          f"{rec['ip']}:{rec['port']}  (asked by {addr[0]}:{addr[1]})",
                          flush=True)
                p.send(sock, p.pack(p.MSG_P2P_REQ_ACK, {
                    "found": True, "uid": uid, "ip": rec["ip"], "port": rec["port"],
                }), addr)
            else:
                p.send(sock, p.pack(p.MSG_P2P_REQ_ACK, {"found": False, "uid": uid}), addr)

        elif mt == p.MSG_HELLO:
            p.send(sock, p.pack(p.MSG_HELLO_ACK, {}), addr)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=p.SUPERNODE_PORT)
    args = ap.parse_args()
    try:
        run(args.host, args.port)
    except KeyboardInterrupt:
        pass
