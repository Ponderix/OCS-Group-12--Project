"""
Smoke tests for the iLnkP2P / PPPP lab. Standard library only.

Run from the repo root:  python -m unittest discover -s tests
                    or:  python tests/test_smoke.py

They cover the pieces an attacker relies on (predictable UID, breakable XOR),
the mitigations (auth + real per-session encryption), and one end-to-end attack
over loopback so a regression in any component fails fast.
"""

import os
import sys
import time
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "system"))
sys.path.insert(0, os.path.join(ROOT, "attacks"))

import protocol as p
import jpeg
import supernode
import camera_sim
import attacker


class TestUid(unittest.TestCase):
    def test_predictable_uid_roundtrips(self):
        uid = p.make_uid(42)
        self.assertEqual(uid, "DEMO-0000042-BBBCY")
        self.assertTrue(p.is_valid_uid(uid))
        self.assertEqual(p.parse_uid(uid), ("DEMO", 42, "BBBCY"))

    def test_attacker_regenerates_predictable_uid(self):
        # The attacker, knowing only the public scheme, reproduces the real UID.
        candidates = attacker.generate_uids("DEMO", start=0, count=100)
        self.assertIn(p.make_uid(42), candidates)

    def test_secure_uid_is_not_enumerable(self):
        secure = p.make_uid_secure(42, "hunter2")
        self.assertNotEqual(secure, p.make_uid(42))
        # The public generator must never produce the secret-derived UID.
        self.assertNotIn(secure, attacker.generate_uids("DEMO", 0, 1000))


class TestCrypto(unittest.TestCase):
    def test_static_xor_falls_to_known_plaintext(self):
        pkt = p.pack(p.MSG_DRW, {"cmd": "frame", "n": 1})
        ct = p.obfuscate(pkt)
        key, recovered = attacker.break_obfuscation(ct)
        self.assertEqual(key, p.APP_KEY)
        self.assertEqual(recovered, pkt)

    def test_auth_token_matches(self):
        nonce = b"\x01" * 16
        self.assertEqual(p.auth_token("hunter2", nonce),
                         p.auth_token("hunter2", nonce))
        self.assertNotEqual(p.auth_token("hunter2", nonce),
                            p.auth_token("wrong", nonce))

    def test_session_cipher_roundtrips_and_depends_on_password(self):
        nonce = os.urandom(16)
        key = p.derive_session_key("hunter2", nonce)
        data = b"secret footage bytes"
        ct = p.stream_xor(key, 0, data)
        self.assertNotEqual(ct, data)
        self.assertEqual(p.stream_xor(key, 0, ct), data)
        wrong = p.derive_session_key("wrong", nonce)
        self.assertNotEqual(p.stream_xor(wrong, 0, ct), data)


class TestJpeg(unittest.TestCase):
    def test_frame_is_valid_jpeg(self):
        data = jpeg.frame(1)
        self.assertTrue(data.startswith(b"\xFF\xD8"))   # SOI
        self.assertTrue(data.endswith(b"\xFF\xD9"))     # EOI


def _serve(target, **kwargs):
    t = threading.Thread(target=target, kwargs=kwargs, daemon=True)
    t.start()
    return t


class TestEndToEnd(unittest.TestCase):
    def test_vulnerable_camera_is_enumerated_and_looted(self):
        super_port, cam_port = 33101, 41101
        _serve(supernode.run, host="127.0.0.1", port=super_port, verbose=False)
        _serve(camera_sim.run, port=cam_port, secure=False, serial=42,
               password="hunter2", super_port=super_port)
        time.sleep(0.8)

        found = attacker.enumerate_cameras(("127.0.0.1", super_port), "DEMO", 0, 100)
        self.assertTrue(any(uid == p.make_uid(42) for uid, _, _ in found))

        with tempfile.TemporaryDirectory() as loot:
            ok = attacker.steal_feed(("127.0.0.1", cam_port), loot)
            self.assertTrue(ok)
            self.assertEqual(len(os.listdir(loot)), 5)

    def test_secure_camera_is_not_enumerable(self):
        super_port, cam_port = 33102, 41102
        _serve(supernode.run, host="127.0.0.1", port=super_port, verbose=False)
        _serve(camera_sim.run, port=cam_port, secure=True, serial=42,
               password="hunter2", super_port=super_port)
        time.sleep(0.8)

        found = attacker.enumerate_cameras(("127.0.0.1", super_port), "DEMO", 0, 200)
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
