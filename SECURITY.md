# Security Policy

## Reporting a Vulnerability

This is a research project. If you discover a security vulnerability in
the framework itself (not a novel *attack scenario* against the
framework — see below for that), please report it privately rather than
opening a public GitHub issue:

- Open a [GitHub Security Advisory](https://github.com/willypelz/self-defending-llm-agents/security/advisories/new)
  for this repository, **or**
- Email the maintainer at the address listed in the repository owner's
  GitHub profile, with a clear description, reproduction steps, and
  (if applicable) a minimal proof-of-concept.

Please allow a reasonable amount of time for a response before any
public disclosure. As a small, single-maintainer research project there
is no formal SLA, but reports will be acknowledged and triaged as
promptly as possible.

## Reporting a New Attack Scenario / Detector Bypass

This project's entire purpose is to catalogue and defend against
agentic AI attacks. If you find a way to bypass a detector, evade a
policy, or otherwise defeat the RASL pipeline for a scenario already in
`docs/attack_taxonomy.md`, or you have a genuinely new attack class:

- **This is a contribution, not (usually) a vulnerability report** —
  please open a regular GitHub issue or pull request describing the
  bypass/attack, ideally with:
  - the attack scenario (or a new `AS-XXX` entry per
    `docs/attack_taxonomy.md`'s schema),
  - why current detectors/policies fail to catch it,
  - if possible, a proposed detection signal or mitigation.
- If the bypass is severe enough that public disclosure before a fix
  could cause real-world harm to users of derivative/production systems
  built on this framework, treat it as a vulnerability report instead
  (see above).

## Supported Versions

This project is pre-1.0 (`v0.1.0`, see `VERSION`). There is currently
only one actively maintained line — the latest `main` branch / latest
tagged release. No older versions receive backports.

| Version | Supported |
|---------|-----------|
| 0.1.x   | ✅ |
| < 0.1   | ❌ (pre-release / not tagged) |

## Scope and Limitations

Per `docs/threat_model.md` and `README.md`'s Limitations section, the
current implementation:

- uses **rule-based, non-LLM detectors** for the Phase 3-6 prototype —
  it is not yet evaluated against a real LLM-backed agent, and its
  security guarantees should not be assumed to hold in an LLM-in-the-loop
  deployment without further evaluation (H1-H4 remain "Pending — not yet
  executed").
- has **not** undergone third-party security review or penetration
  testing.
- should **not** be treated as a production-ready security control on
  its own; see the Responsible-Use Statement in `README.md`.

## Secrets and Credentials

Never commit real credentials to this repository. `.env.example`
documents the environment variables the project may use; it must never
contain real values. If you accidentally commit a secret, revoke/rotate
it immediately and report it via the private channel above so history
can be scrubbed if necessary.
