# KeyRoll: SPEC (v0, private, 13 Dec 2026)

## What
A read-only audit of every SSH auth key, SSH signing key, GPG key (and subkey) of a GitHub
organisation's members, plus repository deploy keys, classified against the December 2026
guidance: P-256 / Ed25519 / Curve25519 = **at-risk**, RSA < 3072 = **weak**, DSA / RSA < 2048 = **broken**,
P-384 / P-521 / RSA ≥ 3072 = **ok**, ML-DSA hybrids = **pq**. Markdown / CSV / JSON report, CI exit code,
GitHub Action for a weekly run.

## Why now (evidence, links in ideas.md "13 Dec: would-pay scan")
- NSA "immediate transition to PQC" (2 Dec 2026, HN 2,785 pts / 1,302 comments); P-256 and Curve25519
  named as possibly weakened (Schneier 3 Dec, Valsorda 2 Dec, int08h 5 Dec); Chrome distrusts P-256 CA keys
  15 Mar 2027; OpenSSH ssh-keygen default moved from Ed25519 to ECDSA P-384.
- Asks: "it was a good opportunity for us to audit all SSH keys. I wish GitHub et al would implement a
  mechanism that allows us to specify which types of keys are allowed" (HN 50695914, 30 Nov);
  "So does anyone have a plan for this? What do I change SSH wise" (HN 50737843, 2 Dec); Seth Larson's
  "How to find and upgrade SSH and PGP keys" (HN 364 pts, 4 Dec) gives per-machine commands, nothing org-wide.
- GitHub has **no** key-type policy (GitLab has one built in). Org admins can't see members' key types in any UI.

## For whom
Security / platform leads of companies on GitHub (10–2,000 engineers) who must show an auditor (ISO 27001
A.8.24, SOC 2, NIS2 Art. 21(2)(h) "policies on cryptography") that they know where weak keys are.

## v0 scope (built)
1. `keyroll org ORG [--deploy-keys]` → every member's keys via the REST API (public data; token for private members).
2. `keyroll users …`, `keyroll file authorized_keys` (no network).
3. Own parsers: OpenSSH key blobs (incl. FIDO sk-*, certs, RSA size from the modulus) and OpenPGP packets v3–v6
   (RSA/DSA/Elgamal sizes, ECDSA/EdDSA/ECDH curve OIDs, Ed25519/X25519/Ed448/X448, PQ algos 30–36).
4. Report: verdict table + advice, keys to replace worst first, members with no keys; CSV/JSON; `--fail-on`.
5. `action.yml` composite: weekly job, Markdown into the job summary, CSV artifact.

## Out of v0
Enterprise SSH CAs and org SSH certificate authorities API, GitLab/Bitbucket, Slack/e-mail nudges to each
member, a hosted dashboard, the GitHub Marketplace app (needs his account).

## Money (none proven)
- Free CLI + Action (MIT) for reach. Paid: **"Evidence pack" $49/org/year** (dated PDF report for auditors,
  history diff week to week, per-member nudge e-mails, deploy-key write-access flags) sold on a MoR
  (**not Lemon Squeezy: it stops processing on 31 Mar 2027**); later a Marketplace listing.
- Indirect: a security credential for him (blockchain + security consulting).

## Risks
GitHub may ship key-type policies itself (kills the paid part). ≥ 8 free "PQ audit" repos appeared
1–13 Dec (pq-doctor, pq-audit, crypto-inventory, pqc-audit…), none org-wide on GitHub keys yet.
The weakness is unconfirmed: if it is walked back, urgency drops.

## Plan
- [x] v0 CLI, parsers, report, Action, 28 tests; live run on 2 public orgs.
- [ ] His Go → public repo ArvtekEarn/keyroll + PyPI (`keyroll` name free?) + Action tag v0.
- [ ] Post in the open HN threads / r/sysadmin / GitHub community discussion asking for key-type policies.
- [ ] Measure 3 weeks: stars, installs, Action uses; ≥ 3 "can it do X for us" asks → build the paid evidence pack.
