# Security

Please report vulnerabilities privately, and not in a public issue. Once this repository is on GitHub, use
**Security → Report a vulnerability** there.

Say which version you use, what an attacker needs, and what they gain. Leave out real credentials and
recorded messages.

Fixes are made for the latest release. [The threat model](docs/threat-model.md) says what Gatehold protects
against and what it does not. Injected text that GH-01 misses is a known limit and not a vulnerability, but
examples are welcome as additions to the [detection corpus](backend/tests/corpus/README.md).
