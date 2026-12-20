# OCS Group 12 · PPPP camera security lab

This lab asks what protects a camera's live feed from unauthorized viewing or
tampering once its unique device ID (UID) is known. It compares two simulated
camera modes using the same local rendezvous server and viewing client.

## Protocol scope

The emulator models **legacy iLnkP2P behavior documented in 2019** and targets
no specific SDK or firmware version.

**Real connection.** The camera registers with a rendezvous server, and the
viewer asks that server to connect by UID. The server helps both peers send
UDP packets through their routers (hole punching). Once the direct path is
open, video flows from camera to viewer. Some deployments can fall back to a relay.
[PPPP protocol overview](https://palant.info/2025/11/05/an-overview-of-the-pppp-protocol-for-iot-cameras/#the-general-design)

**Lab connection.** The local supernode returns the camera's UDP address for
the requested UID. The viewer exchanges a short handshake directly with the
camera over loopback or Docker, then requests synthetic JPEG frames. PPPP-style
framing carries lab-specific JSON, with NAT traversal and relay fallback omitted.

## What the lab demonstrates

| Scenario | Behavior in the lab |
| --- | --- |
| Vulnerable camera | Predictable UIDs model the discovery weakness in CVE-2019-11219. The camera serves video without checking viewer credentials, illustrating the access risk behind CVE-2019-11220. Its feed uses static XOR obfuscation. |
| Mitigated camera (`--secure`) | A secret-derived UID defeats the lab's predictable-UID search. The viewer must pass a password challenge before receiving feed data encrypted with a per-session key. |
| Rendezvous route hijacking | A separate lab scenario shows how changing the supernode's camera address mapping can redirect a vulnerable viewer and allow feed tampering. |

[Original vulnerability disclosures](https://hacked.camera/cves/)

The mitigated mode is a lab comparison. The shared supernode still accepts
unauthenticated registrations, and encrypted frames carry no integrity tag.

[`run_demo.py`](run_demo.py) orchestrates these three scenarios and writes a
merged `demo.pcap` beside the script for inspection as UDP traffic in Wireshark.
The core components are the [supernode](system/supernode.py),
[camera simulator](system/camera_sim.py), [viewing client](client/client_legit.py),
and [shared protocol](system/protocol.py).

## Connect with Docker Compose

From the repository root, use Docker Desktop or Docker Engine with the Compose
plugin. The image uses Python 3.12 and its standard library. Compose publishes
no host ports for these services.

### Vulnerable camera

```sh
docker compose up --build -d supernode camera
docker compose logs supernode
docker compose run --build --rm client client/client_legit.py \
  --uid DEMO-0000042-BBBCY --super-host supernode
docker compose down
```

### Mitigated camera

```sh
docker compose --profile secure up --build -d supernode camera-secure
docker compose --profile secure logs supernode
docker compose --profile secure run --build --rm client-secure client/client_legit.py \
  --uid DEMO-0000042-3799A --secure --super-host supernode
docker compose --profile secure down
```

For each mode, check that the supernode logs show the matching UID before
starting the client. The viewer should report five frames, with successful
authentication in mitigated mode. The explicit UIDs match the simulator's
current defaults and override older values in the Compose client commands.

## Scope and authorization

This is coursework for TU/e 2IC80 (Lab on Offensive Computer Security), built and
run only against the emulator in this repository, in the course's monitored lab.
The components speak the lab's own JSON payloads and **cannot communicate with any
real device, app, or vendor server**. The weaknesses modelled here are long
public (see [`REPORT.md`](REPORT.md) and the disclosures linked above) and are
reproduced for education only.
