# Threat model

Scope: the current experimental 0.x implementation. This is an engineering
review aid, not a certification or proof that every attack is mitigated.

## Assets
- Integrity of recorded packet sequences and metadata.
- Confidentiality of payloads that integrations choose not to store.
- Scope and integrity of effect-bound capabilities and human approvals.
- Evidence that a protected effect was attempted and its reported outcome.

## Trust boundaries
1. The integration chooses which events to instrument and supplies most
   metadata. The recorder cannot prove completeness or truthfulness.
2. The caller requests a registered effect. The gateway checks configured
   authorization before executing that effect.
3. HMAC issuer and verifier share a secret. The experimental Ed25519 path
   separates keys but uses a non-constant-time pure-Python implementation.
4. The local ledger can be rewritten by anyone able to replace the whole file.

## Threats and controls
| Threat | Current control | Remaining limitation |
|---|---|---|
| Edit or reorder a packet | Sequence and hash-chain verification | Whole-file rewrite remains possible |
| Replay a capability in one process | Nonce cache and in-process lock | State is lost on restart and not shared across processes |
| Concurrent recorder writes through one instance | One writer lock covers sequence, chain head, sealing, in-memory append and file append | Separate recorder instances/processes are not coordinated |
| Request mutation between authorization and effect | Canonical immutable JSON-byte snapshot; each stage receives a detached copy | Requests must be JSON-serializable; an effect can still mutate its own detached copy |
| Widen an approved effect | Capability binds principal, tool, operation, recipient and request digest | Host identity and tool registration remain trusted |
| Invoke an unregistered tool | Gateway denies unknown tools | Direct paths outside gateway bypass it |
| Bypass sensitive approval | Sensitive tools require signed approval | Compromised issuer/key can authorize effects |
| False purpose or classification | Metadata can be reviewed | Values are caller-supplied claims |
| Expose payload in ledger | Payload digest instead of payload | Low-entropy hashes can be guessed; metadata may identify people |
| Forge named approver in HMAC mode | HMAC authenticates secret possession | Does not establish real-world identity |

## Out of scope
Compromised hosts, malicious integrations, direct effects outside the gateway,
distributed replay, production key custody, denial of service, and secure
deletion are not addressed by this prototype.

## Production requirements
Use a durable shared replay store, independently authenticated identities,
reviewed cryptographic libraries, managed signing keys, external ledger
anchoring, complete effect mediation, privacy/retention review, and independent
security testing before relying on this design as a security boundary.

A valid local hash chain proves only internal consistency of the packets
presented to the verifier. It does not prove completeness, authorship,
wall-clock accuracy, legal basis, or real-world human identity.
