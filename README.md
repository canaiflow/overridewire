# OverrideWire

**Local audit packets for AI-agent execution. Purpose-labelled. Hash-chained.**

OverrideWire is an experimental, dependency-free Python prototype. It records
explicitly instrumented agent activity in a local JSON Lines ledger. Each
packet stores operational metadata and a digest of the supplied payload, not
the payload itself.

## Capabilities

- Local recording; the recorder makes no network calls.
- SHA-256 payload digests and a verifiable packet hash chain.
- Deterministic evidence flags for selected purpose, data-classification,
  destination, and human-decision combinations.
- Effect-bound, short-lived, single-use HMAC capabilities.
- A registered-effect gateway with optional policy checks and signed human
  approvals.
- An experimental Ed25519 issuer/verifier split.
- Counterfactual rule simulation, explicitly labelled as simulation.

## Status

OverrideWire is an early **0.x research prototype**, not a production security
product. It does not provide complete agent monitoring, tamper-proof storage,
external timestamping, durable distributed replay prevention, automatic
network interception, or compliance certification. It only records events
that an integration explicitly sends to it.

## Requirements and tests

- Python 3.10+
- No runtime third-party dependencies; `pytest` is development-only.

```bash
python -m pip install -r requirements-dev.txt
python -m pytest --collect-only -q tests
python -m pytest -q tests
python -m compileall -q .
python overridewire.py demo /tmp/overridewire-demo.jsonl
python overridewire.py verify /tmp/overridewire-demo.jsonl
python overridewire.py report /tmp/overridewire-demo.jsonl
```

## Quick start

```python
from overridewire import Recorder

recorder = Recorder("support-agent", "capture.owire.jsonl")
recorder.record(
    "tool_call", tool="email.send",
    purpose_declared="ticket.reply", purpose_actual="ticket.reply",
    data_class="personal", destination="external",
    human_decision="approved",
    payload={"subject": "Example", "body": "Synthetic content"},
)
```

The payload is hashed and not copied into the packet. Metadata fields can
still identify people or systems. Do not record personal data, credentials,
secrets, tokens, or customer content in metadata.

## Components

| File | Responsibility |
|---|---|
| `overridewire.py` | Recorder, packet verification, filters and evidence detectors |
| `eba.py` | HMAC-signed effect-bound capabilities |
| `gateway.py` | Registered-effect gateway and human approval checks |
| `human_gate_ed25519.py` | Experimental pure-Python Ed25519 implementation |
| `replay.py` | Counterfactual rule simulation |
| `SPEC_V1.md` | Design and implementation status |
| `docs/THREAT_MODEL.md` | Assets, trust boundaries, threats and limitations |

## Security limitations

- A local hash chain detects individual packet changes. An attacker who can
  replace the whole file can recompute the chain. Use independent anchoring
  for stronger evidence.
- Hashes of low-entropy payloads can be guessed. A digest is not anonymisation.
- An uninstrumented tool call is invisible.
- The gateway protects only effects routed through it.
- Each gateway run authorizes one canonical JSON request snapshot; policy, human gate, capability and effect receive detached copies of that same snapshot.
- One `Recorder` instance serializes thread writes to its ledger. Multiple recorder instances or processes are not coordinated.
- Replay caches are process-local. They do not survive restarts and are not
  shared across processes or gateway instances.
- The pure-Python Ed25519 code is not constant-time and is not suitable for
  production key custody.
- HMAC authenticates possession of a secret, not the real-world identity of
  the named approver.
- Detector output is evidence for human review, not a legal conclusion, ROPA,
  DPIA/DSFA, or compliance certificate.

See [SPEC_V1.md](SPEC_V1.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md),
[SECURITY.md](SECURITY.md), and [CONTRIBUTING.md](CONTRIBUTING.md).

## Contributing

Focused bug reports, tests, documentation corrections, and scoped pull
requests are welcome. Use synthetic data and follow
[CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as
described in [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
