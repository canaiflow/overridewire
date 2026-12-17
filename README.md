# OverrideWire

**Packet capture for AI agents. Local. Hash chained. Purpose bound.**

Wireshark showed network engineers every packet. Agent observability tools
show traces, then charge per trace and ship operational data to a cloud.
OverrideWire records every agent step as one packet, on your machine,
with the fields an auditor actually asks for:

- declared purpose vs actual purpose (purpose drift is a finding, not a vibe)
- data class: public, internal, personal, special, secret
- destination: local, internal, external
- human decision: none, approved, rejected, override, plus override reason
- payload SHA-256 only. Payloads are never stored by default.
- hash chain over all packets. Edit an old packet and verification fails.

Companion to Override Arena: the Arena measures before deployment where
authorized humans break controls under pressure. OverrideWire proves after
deployment what the agent and the human actually did. Test, then evidence.

## Run it

```bash
python3 overridewire.py demo examples/demo.owire.jsonl
python3 overridewire.py verify examples/demo.owire.jsonl
python3 overridewire.py filter examples/demo.owire.jsonl "human_decision == override"
python3 overridewire.py filter examples/demo.owire.jsonl "data_class == personal && destination == external"
python3 overridewire.py report examples/demo.owire.jsonl
python3 -m unittest discover -s tests -v
```

No dependencies. No network calls. Python 3.10+ standard library only.

## Integrate in three lines

```python
from overridewire import Recorder
rec = Recorder("support-agent", "capture.owire.jsonl")
rec.record("tool_call", tool="email.send", purpose_declared="ticket.reply",
           data_class="personal", destination="external",
           human_decision="approved", payload=body)
```

The body is hashed, not stored. The packet is appended and sealed into
the chain. A recorder refuses to extend a chain that fails verification.

## Detectors

Evidence flags, not legal verdicts:

- `purpose_drift` — actual purpose differs from declared purpose. GDPR Art. 5(1)(b).
- `personal_data_external_without_gate` — personal or special data to an
  external destination with no human gate. Art. 5, 25, 32.
- `override_without_reason` — human override with no recorded reason.
  Art. 5(2) accountability.
- `special_category_external` — special category data externally.
  Art. 9, 35. DSFA evidence needed.

`report` emits counts by purpose, data class, destination, tool and human
decision: a starting draft for ROPA (Art. 30) and DSFA (Art. 35) work.

## Enforcement gateway

Recording is not enforcement. `gateway.py` is the point where the agent
stops deciding: the agent only declares intent, the gateway executes the
registered effect itself. Default is DENY.

A sensitive effect needs a signed, single use, expiring human gate
decision bound to approver, principal, tool, operation, recipient and
payload digest, with a stated purpose and a written reason. Forged
approver, expired decision, swapped payload, replay: DENY, fail closed.
Every step lands in the hash chained audit packet: DECLARE, AUTHZ,
EFFECT RECEIPT.

A tool call gateway checks the call. This checks whether a named human
approved exactly this effect, for a written reason. `CoverageAudit`
names every route that bypasses the gateway instead of claiming
completeness.

`human_gate_ed25519.py` upgrades the human gate to Ed25519 (RFC 8032),
no dependencies: the issuer holds the private seed, the gateway only
the public key. It can verify a human approval, it cannot forge one.
Same decision shape, same gateway interface.

## Also in this repo

- `SPEC_V1.md` — packet types, expert engine, Merkle checkpoints per RFC 9162.
- `eba.py` — Effect Bound Authorization: HMAC signed single use capability
  bound to principal, tool, operation, recipient and request digest.
  Forged recipient: DENY. Replay of a used capability: DENY.
- `replay.py` — counterfactual replay, labelled simulation, not proof.

## Honest limits

- v0 filter grammar: `field == value`, `!=`, `&&`, `||`. No parentheses.
- Hash chain is tamper evident, not tamper proof. Anchor the head hash
  externally (ticket, mail, timestamp service) for real chain of custody.
- Recording is only as complete as the integration points you instrument.
  An uninstrumented tool call is invisible. That is stated, not hidden.
- This tool records evidence. It is not a compliance certificate and
  does not decide legality.
- The gateway only protects effects that pass through it. Direct network
  access beside it stays outside; egress control is the next build step.
  The Ed25519 implementation is pure Python and not constant time;
  production needs an audited library plus HSM or authenticator.
  Capability issuance in `eba.py` remains HMAC based.

Apache 2.0.
