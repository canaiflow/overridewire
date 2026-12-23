# Contributing

OverrideWire is an experimental 0.x prototype. Focused bug fixes, reproducible
tests, documentation corrections, and scoped design proposals are welcome.

## Before opening an issue
- Search existing issues and pull requests for duplicates.
- Include Python version, operating system, minimal reproduction, expected
  behaviour, and observed behaviour.
- Use synthetic data. Never include customer records, credentials, private
  keys, access tokens, or production payloads.
- Report suspected vulnerabilities privately as described in SECURITY.md.

## Development
Python 3.10 or newer. No runtime third-party dependencies; pytest is development-only.

```bash
python -m pip install -r requirements-dev.txt
python -m compileall -q .
python -m pytest --collect-only -q tests
python -m pytest -q tests
python overridewire.py demo /tmp/overridewire-demo.jsonl
python overridewire.py verify /tmp/overridewire-demo.jsonl
```

## Pull requests
1. Address one coherent problem.
2. Explain the behaviour change and its impact.
3. Include regression tests for bug fixes.
4. Update README, specification, and threat model when assumptions change.
5. Keep runtime dependencies out unless technically justified.
6. Do not claim compliance, tamper-proof storage, complete observability, or
   verified human identity.

Security-sensitive changes to signatures, canonicalisation, replay handling,
gateway policy, packet integrity, or data minimisation require negative tests
and explicit threat analysis. Do not add custom cryptography for production.

Contributions are offered under the repository's Apache-2.0 licence.
