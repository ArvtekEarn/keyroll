# KeyRoll

Which of your organisation's SSH, signing and GPG keys use P-256, Ed25519 or short RSA?
KeyRoll asks the GitHub API (read-only) and writes one report.

```
pip install .            # no dependencies, Python 3.9+
export GITHUB_TOKEN=...  # optional: needed for private members and deploy keys
keyroll org my-org --deploy-keys --out report.md
keyroll org my-org --format csv --fail-on broken     # CI: exit 2 if any broken key
keyroll file ~/.ssh/authorized_keys                    # offline
```

Verdicts: **broken** (DSA, RSA < 2048), **at-risk** (P-256, Ed25519, Curve25519, secp256k1, brainpoolP256),
**weak** (RSA 2048–3071), **ok** (P-384, P-521, RSA ≥ 3072, Ed448), **pq** (ML-DSA hybrids).

Why: NSA's 2 Dec 2026 advisory, reports naming P-256 and Curve25519, Chrome's P-256 CA distrust on
15 Mar 2027. Nothing is publicly confirmed; KeyRoll only tells you where these keys are.

GitHub Action: see `action.yml` and `examples/weekly.yml`.

Tests: `python3 -m pytest -q`
