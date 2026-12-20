# Project context — OCS Group 12

Working context for the project: what it is, what the course requires, the
decisions we've made, and the plan. Keep this current as scope changes.

## Course

- **2IC80 — Lab on Offensive Computer Security** (2026-2), TU/e. Group 12.
- Grade: **group project 70%** (an original tool + report, showcasing an attack
  of the group's choice) + **individual written exam 30%** (multiple choice).
- **Oral exam 25–28 Jan 2026** (group self-registration opens 4 Jan). Each member
  is asked about the tool's implementation, so everyone needs to understand the
  whole thing. Custom/commissioned projects can request an extension from Luca.
- **AI policy — "AI Allowed", full transparency:** keep a shared multi-user AI
  chat shared with the lecturer; the **report must include an "AI usage
  disclosure"** section. See that section in `REPORT.md`.

## Project

We chose the "propose your own idea" option: an **iLnkP2P / PPPP IoT-camera
exploitation** lab. We *simulate* the third-party P2P rendezvous server in Docker
(no real cameras — a legal and practical choice) and demonstrate the family's
documented weaknesses, plus a mitigated camera for comparison.

### Target decision (from the group research doc)

- **Primary:** Yi Technology / TNP — CVE-2018-3934 (nonce-reuse auth bypass), the
  strongest "we broke real authentication" story.
- **Fallback (implemented as the baseline):** Classic iLnk / PPPP —
  CVE-2019-11219 (predictable UID) + CVE-2019-11220 (no auth, cleartext feed).
- **Stretch:** Shenzhen Hichip RCE — CVE-2020-9527 (CVSS 9.8), only after a
  working baseline.

The current code implements the Classic-iLnk / PPPP baseline end to end.

## Deliverables

1. **Tool** — the emulated lab + attack chain (this repo). Done; verified.
2. **Report** — `REPORT.md` (with the required AI-usage disclosure). Draft done;
   the group fills in names, student IDs, the shared-chat link, and the division
   of work.
3. **Oral exam prep** — each member should be able to explain their part.

## What the tool demonstrates

Three rounds (`run_demo.py`):

1. Vulnerable camera: UID enumeration → credential-free feed theft → XOR break.
2. Patched camera: non-enumerable UID + authentication + real per-session
   encryption; the attacker is blocked.
3. MITM route-hijack: heartbeat spoofing reroutes the victim through the
   attacker's relay, which intercepts and tampers the feed.

Architecture and run instructions: see `README.md`. Mapping to CVEs and results:
see `REPORT.md`.

## Open items

- Install Claude's GitHub App on the **Ponderix** org so changes can be pushed /
  PR'd (see `PROGRESS.md`).
- Fill in the report's author list, AI-chat link, and division of work.
- Optional stretch goals: authenticate device registration at the rendezvous
  server; add a feed integrity tag (AEAD).
