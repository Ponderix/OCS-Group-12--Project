"""
run_demo.py - runs the whole iLnkP2P-class lab end to end.

The cast: a central SUPERNODE (rendezvous server), a CAMERA that logs in to it,
a legit CLIENT, and an ATTACKER that knows no serials, UIDs, or passwords.

Round 1 - VULNERABLE camera (real iLnkP2P behaviour):
    legit client works; the attacker ENUMERATES the UID via the supernode
    (CVE-2019-11219), pulls the feed with NO credentials (CVE-2019-11220), and
    breaks the static-key "encryption" with a known-plaintext attack.

Round 2 - PATCHED camera (--secure):
    non-enumerable UID + authentication + real per-session encryption. The
    legit client still works; enumeration finds nothing and the feed is refused.

Round 3 - MITM ROUTE-HIJACK:
    the attacker spoofs the camera's heartbeat so the supernode reroutes the
    victim's session to the attacker, who relays + tampers the feed.

Round 4 - TNP NONCE-REUSE AUTH BYPASS (Yi Technology, CVE-2018-3934):
    the TNP camera authenticates but reuses one fixed nonce; the attacker
    captures a token from one session and replays it in a fresh session to
    authenticate with no password and decrypt the feed.

Usage:  python run_demo.py
"""

import subprocess
import sys
import os
import time
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, 'system'))

import protocol as p
import pcap

PY = sys.executable
SERIAL = 42
PASSWORD = "hunter2"
PREFIX = "DEMO"
SUPER_PORT = p.SUPERNODE_PORT
MITM_RELAY_PORT = 40099
TNP_RELAY_PORT = 40098

SYSTEM_DIR = os.path.join(HERE, "system")
CLIENT_DIR = os.path.join(HERE, "client")
ATTACKS_DIR = os.path.join(HERE, "attacks")


def spawn(script, *args):
    return subprocess.Popen([PY, script, *map(str, args)], cwd=HERE)


def run_fg(script, *args):
    subprocess.run([PY, script, *map(str, args)], cwd=HERE)


def banner(text):
    print("\n" + "=" * 70)
    print(text)
    print("=" * 70, flush=True)


def round_with_camera(cam_port, secure, uid):
    """Start a fresh supernode + camera, run the legit client, then the attacker."""
    supernode = spawn(os.path.join(SYSTEM_DIR, "supernode.py"), "--port", SUPER_PORT)
    time.sleep(1.0)
    cam_args = [os.path.join(SYSTEM_DIR, "camera_sim.py"), "--port", cam_port,
                "--serial", SERIAL, "--password", PASSWORD, "--super-port", SUPER_PORT]
    if secure:
        cam_args.append("--secure")
    cam = spawn(*cam_args)
    time.sleep(1.0)
    try:
        client_args = [os.path.join(CLIENT_DIR, "client_legit.py"), "--uid", uid,
                       "--password", PASSWORD, "--super-port", SUPER_PORT]
        if secure:
            client_args.append("--secure")
        run_fg(*client_args)
        run_fg(os.path.join(ATTACKS_DIR, "attacker.py"), "--super-port", SUPER_PORT,
               "--prefix", PREFIX, "--count", 300)
    finally:
        cam.terminate()
        cam.wait()
        supernode.terminate()
        supernode.wait()


def main():
    banner("iLnkP2P-class P2P camera lab  (supernode + camera + client + attacker)")

    # capture every packet (child processes inherit ILNK_PCAP_DIR)
    pcap_dir = os.path.join(HERE, "_pcap_tmp")
    shutil.rmtree(pcap_dir, ignore_errors=True)
    os.makedirs(pcap_dir, exist_ok=True)
    os.environ["ILNK_PCAP_DIR"] = pcap_dir

    # ---------------- Round 1: vulnerable ----------------
    banner("ROUND 1 - VULNERABLE camera (predictable UID, no auth, XOR 'encryption')")
    round_with_camera(40001, secure=False, uid=p.make_uid(SERIAL))

    # ---------------- Round 2: patched ----------------
    banner("ROUND 2 - PATCHED camera (non-enumerable UID, auth, real encryption)")
    round_with_camera(40002, secure=True, uid=p.make_uid_secure(SERIAL, PASSWORD))

    # ---------------- Round 3: MITM route-hijack ----------------
    banner("ROUND 3 - MITM ROUTE-HIJACK (heartbeat spoof -> session reroute -> feed tamper)")
    uid_vuln = p.make_uid(SERIAL)
    supernode = spawn(os.path.join(SYSTEM_DIR, "supernode.py"), "--port", SUPER_PORT)
    time.sleep(1.0)
    cam = spawn(os.path.join(SYSTEM_DIR, "camera_sim.py"), "--port", 40004,
                "--serial", SERIAL, "--password", PASSWORD, "--super-port", SUPER_PORT)
    time.sleep(1.0)

    attacker = spawn(os.path.join(ATTACKS_DIR, "attacker.py"), "--mitm",
                     "--mitm-uid", uid_vuln, "--mitm-relay-port", MITM_RELAY_PORT,
                     "--super-port", SUPER_PORT)
    time.sleep(2.0)

    run_fg(os.path.join(CLIENT_DIR, "client_legit.py"), "--uid", uid_vuln,
           "--super-port", SUPER_PORT)

    attacker.wait()
    cam.terminate()
    cam.wait()
    supernode.terminate()
    supernode.wait()

    # ---------------- Round 4: TNP nonce-reuse auth bypass ----------------
    banner("ROUND 4 - TNP NONCE-REUSE AUTH BYPASS (capture token -> replay, no password)")
    uid_tnp = p.make_uid_tnp(SERIAL)
    supernode = spawn(os.path.join(SYSTEM_DIR, "supernode.py"), "--port", SUPER_PORT)
    time.sleep(1.0)
    cam = spawn(os.path.join(SYSTEM_DIR, "camera_sim.py"), "--port", 40006,
                "--serial", SERIAL, "--password", PASSWORD, "--super-port", SUPER_PORT,
                "--tnp")
    time.sleep(1.0)

    attacker = spawn(os.path.join(ATTACKS_DIR, "attacker.py"), "--tnp",
                     "--tnp-uid", uid_tnp, "--mitm-relay-port", TNP_RELAY_PORT,
                     "--super-port", SUPER_PORT)
    time.sleep(2.0)

    # a legit viewer whose single session the attacker sniffs the token from
    run_fg(os.path.join(CLIENT_DIR, "client_legit.py"), "--uid", uid_tnp,
           "--password", PASSWORD, "--super-port", SUPER_PORT, "--tnp")

    attacker.wait()
    cam.terminate()
    cam.wait()
    supernode.terminate()
    supernode.wait()

    # merge the per-process captures into one Wireshark-ready file
    out = os.path.join(HERE, "demo.pcap")
    n = pcap.merge(pcap_dir, out)
    shutil.rmtree(pcap_dir, ignore_errors=True)
    print(f"\nWrote {n} packets to {out}  (open in Wireshark; it dissects as UDP)",
          flush=True)

    print("\nDemo complete. See REPORT.md for how this maps to the report.", flush=True)


if __name__ == "__main__":
    main()
