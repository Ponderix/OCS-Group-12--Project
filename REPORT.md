# Breaking (and fixing) a P2P IoT camera — iLnkP2P / PPPP

**Course:** 2IC80 — Lab on Offensive Computer Security (2026-2), TU/e · **Group 12**
**Authors:** Catalin Locoman (2128179) · Denis Goga (_student ID_) · Felix Ștețco (_student ID_) · Liam Tiede (_student ID_)

## 1. Summary

Many cheap IP cameras reach the owner's phone through a P2P "cloud" layer, the
**PPPP / iLnkP2P** family, whose security has been broken repeatedly. We build a
self-contained emulated lab that reproduces the documented weaknesses and then
mitigates them. No real device, firmware, or vendor server is contacted.

The tool demonstrates four attacks against a simulated camera and rendezvous
server, and a patched camera that stops them. It is standard-library Python and
runs with one command.

## 2. Background

A P2P camera never needs port forwarding: it registers with a vendor
**rendezvous server** (UDP 32100) under a short **UID**, and the app finds it by
UID through that server, which then helps both sides punch through NAT (or relays
the traffic). So despite the "peer-to-peer" label, a central server brokers every
connection. Security rests on the UID being unguessable and the media channel
being authenticated and encrypted — and for iLnkP2P, both fail.

## 3. Threat model and scope

- **Attacker:** a remote party that knows only the public UID scheme and the
  protocol — no serial, UID, address, or password.
- **Goal:** locate a live camera, view its feed, and tamper with it.
- **In scope:** the Classic-iLnk / PPPP discovery layer and media channel.
- **Out of scope:** firmware RCE, app/account attacks, physical access.
- **Authorisation:** 2IC80 coursework, run only against this repository's
  emulator in the course's monitored lab. The code uses its own JSON payloads and
  cannot talk to any real device or server.

## 4. Vulnerabilities reproduced

| Weakness | Models | Where |
| --- | --- | --- |
| Predictable UIDs → device enumeration | CVE-2019-11219 | `protocol.uid_check`, supernode lookup |
| No authentication + static-key XOR "encryption" of the feed | CVE-2019-11220 | vulnerable `camera_sim`, `protocol.obfuscate` |
| Rendezvous route hijack (unauthenticated re-registration) | relay/registration abuse | `supernode` accepting any `MSG_DEV_LGN` |
| Nonce-reuse auth bypass (replayable token, reconstructable key) | CVE-2018-3934 (Yi/TNP) | `camera_sim --tnp`, `protocol.tnp_session_key` |

1. **Enumeration.** The server answers UID lookups for anyone, and the check code
   is a public function of the serial, so an attacker regenerates UIDs and sweeps
   a prefix to find live cameras.
2. **Credential-free feed.** The vulnerable camera streams to anyone who completes
   the hole-punch; the only protection is a static XOR key, broken instantly by a
   known-plaintext attack (every packet starts with `0xF1`).
3. **Route hijack (MITM).** Device registration is unauthenticated, so the
   attacker re-registers the victim's UID at its own relay, then proxies the
   session while reading and tampering the feed. This is route hijacking, not
   cryptographic cracking — we state that distinction explicitly.
4. **Nonce-reuse auth bypass (Yi/TNP).** The TNP camera adds a
   challenge/response, but reuses one fixed nonce every session, so its auth
   token is constant and the feed key is derived from values on the wire. The
   attacker captures a token from one observed session, replays it in a fresh
   session to authenticate with no password, reconstructs the key, and decrypts
   the feed.

Our research survey also covered Hichip (CVE-2020-9527, RCE); we left firmware
RCE out of scope and implemented the two best-documented protocol targets
(Classic-iLnk and Yi/TNP) instead.

## 5. The tool

Standard-library Python, four cooperating programs:

| File | Role |
| --- | --- |
| `system/supernode.py` | rendezvous server: UID registry + lookup oracle |
| `system/camera_sim.py` | camera; `--tnp` the TNP variant, `--secure` the mitigation |
| `client/client_legit.py` | honest resolve → punch → stream |
| `attacks/attacker.py` | enumerate, steal + decrypt, `--mitm` route-hijack, `--tnp` replay |
| `system/protocol.py` | PPPP-style framing, UID scheme, "encryption", auth |
| `system/jpeg.py`, `system/pcap.py` | pure-Python JPEG; Wireshark capture |

It keeps the real PPPP 4-byte header (`MAGIC 0xF1 | TYPE | LEN`) and message-type
values; payloads are JSON instead of packed structs for readability. See
`README.md` for run instructions. Quick start:

```sh
docker compose run --rm demo     # or: python run_demo.py
```

## 6. Results

`run_demo.py` runs four rounds:

1. **Vulnerable:** the legit client works; the attacker enumerates the UID, pulls
   the feed with no credentials, breaks the XOR, and saves the decoded frames.
2. **Patched (`--secure`):** the client authenticates and streams encrypted;
   enumeration finds nothing and the camera refuses an unauthenticated viewer.
3. **MITM:** the attacker hijacks the route and forwards tampered frames.
4. **TNP replay:** the attacker captures a token from a legit session and
   replays it in a fresh session, authenticating with no password and decrypting
   the feed; the patched camera's fresh nonce rejects the same replay.

A merged `demo.pcap` captures the whole exchange for Wireshark.

## 7. Mitigations (the patched camera)

- **Non-enumerable UID:** the check code becomes an HMAC under a per-device
  secret (a real product would just ship random IDs).
- **Authentication:** a fresh random nonce per session in the challenge/response,
  so a captured token cannot be replayed (defeats the TNP bypass), and the
  session key is bound to the password, not to values on the wire.
- **Real encryption:** a 256-bit per-session key (HMAC-CTR) replaces the XOR.

It does not fix unauthenticated device registration or add a feed integrity tag;
both are noted as future work.

## 8. Limitations

The lab models the architecture and weaknesses, not any SDK: JSON payloads (so it
is inert against real devices), simulated NAT, and only the message types on the
demonstrated paths.

## 9. References

- P. Marrapese, *hacked.camera* — iLnkP2P, CVE-2019-11219 / -11220, PPPP dissector.
- W. Palant, *PPPP protocol overview* (2025), *PPPP encryption analysis* (2026), palant.info.
- Trend Micro, *iLnkP2P Flaws Expose Over 2 Million IoT Devices* (2019).
- Cisco Talos, Yi Home Camera advisories (2018), incl. CVE-2018-3934.
- NVD: CVE-2019-11219, -11220, CVE-2018-3934, CVE-2020-9527.

## 10. AI usage disclosure

Per the course's "AI Allowed" (full-transparency) policy: we used AI assistants as
a think-along partner for protocol research, drafting/reviewing code, and drafting
this report. All code and text were read, tested, and edited by the group; we own
the work and can explain every component. Claims were checked against the sources
in §9. _[Group: add the link to your shared AI chat and the tool(s)/model(s) used.]_

## 11. Division of work

_[Group: fill in who did what — protocol & supernode, camera/mitigation,
attacker/MITM, JPEG & capture, report — so each member can answer on their part.]_
