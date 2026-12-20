# Progress log

Newest first. See `CONTEXT.md` for the plan and `REPORT.md` for the write-up.

## 2026-12-20

**Current state:** the emulated lab is complete and the full attack chain runs
end to end (`python run_demo.py` → all three rounds pass, writes `demo.pcap`,
1260 packets). Standard-library Python only.

Changes in this round of work:

- **Fix:** corrected the UIDs in `docker-compose.yml` (the `client` /
  `client-secure` services pointed at UIDs that no longer matched the simulator,
  so the networked-lab path could not resolve the camera). They now match the
  simulator defaults for serial 42 / password `hunter2`: `DEMO-0000042-BBBCY`
  (vulnerable) and `DEMO-0000042-3799A` (patched).
- **Fix:** docstrings in `protocol.py` / `camera_sim.py` described the UID check
  code as "MD5-derived"; the code actually uses a public base-22 function of the
  serial. Corrected so the docs match the implementation (relevant for the oral
  exam).
- **Fix:** `run_demo.py` referenced a `CLAUDE.md` that is not in the repo; it now
  points to `REPORT.md`.
- **Added:** `REPORT.md` — the written deliverable (background, threat model,
  vulnerabilities mapped to CVEs, tool design, results, mitigations, limitations,
  references, and the required AI-usage disclosure). Draft; needs the group to
  fill in names/IDs, the shared AI-chat link, and the division of work.
- **Added:** `CONTEXT.md` (this plan) and this `PROGRESS.md`.
- **Added:** a "Scope and authorization" note to `README.md`.
- **Added:** `tests/test_smoke.py` — a standard-library smoke test covering the
  UID scheme, the XOR break, the auth/encryption primitives, and an end-to-end
  attack run on loopback.

## Blocked / needs the team

- **Pushing & PRs:** Claude's GitHub App is not installed on the **Ponderix**
  org, so automated pushes are refused. A Ponderix admin can install it at
  <https://github.com/apps/claude/installations/select_target>. Until then the
  changes above are committed locally, split into logical commits, ready to push.

## Next

- Push the branches and open the PRs once access is granted.
- Group: complete the report's placeholders; prep per-member for the oral exam.
- Optional stretch: authenticate device registration; add a feed integrity tag.
