# KeyRoll: audit the SSH, signing and GPG keys of a GitHub organization

**Find every P-256, Ed25519, Curve25519, DSA and short-RSA key your GitHub organization's members use,
in one read-only report.** SSH authentication keys, SSH commit-signing keys, GPG keys and subkeys, and
repository deploy keys: who owns each one, its type and size, when it was added, and the command to replace it.
CLI and GitHub Action, Python 3.9+, no dependencies, MIT.

GitHub has no organization setting that shows or restricts which key types members use
([community request](https://github.com/orgs/community/discussions/214761)). KeyRoll gives you that
inventory today, and a weekly Action keeps it current while you rotate.

```
pip install git+https://github.com/ArvtekEarn/keyroll@v0.1.0   # PyPI soon
keyroll org my-org --out report.md                    # public members, no token needed
GITHUB_TOKEN=... keyroll org my-org --deploy-keys     # + private members and deploy keys
keyroll file ~/.ssh/authorized_keys                   # offline: one authorized_keys file
```

![Sample KeyRoll report: 15 keys, 9 at-risk Ed25519, 2 weak RSA-2048](https://raw.githubusercontent.com/ArvtekEarn/keyroll/main/docs/sample-report.png)

*A real run on a public open-source organization (6 public members, 13 Dec 2026), logins replaced:
[docs/sample-report.md](https://github.com/ArvtekEarn/keyroll/blob/main/docs/sample-report.md).*

Use it to answer: *Which of our developers still use Ed25519 or P-256 SSH keys? Who has an RSA-2048 GPG key?
Which deploy keys can write? Are any DSA or RSA-1024 keys left?* Output as Markdown, CSV or JSON,
and `--fail-on broken|at-risk|weak` makes CI fail when a bad key appears.

## Please read: what is known and what is not

On 2 Dec 2026 the NSA advised an
[immediate transition to post-quantum cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/),
and several public write-ups since then suggest that 256-bit elliptic curves (P-256, Curve25519/Ed25519) may be
weaker than assumed. **As of December 2026 no practical attack on P-256 or Ed25519 keys is publicly confirmed.**
These keys are not known to be broken today. Separately, Chrome
[will stop trusting P-256 *CA* keys on 15 Mar 2027](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
(that concerns TLS certificates, not your SSH keys).

KeyRoll does not claim otherwise. It answers an inventory question that is useful either way: *where are these keys,
who owns them, and how old are they?* If the guidance changes, the inventory is still the first step; if it is
walked back, you have lost an afternoon. The "at-risk" label means "named in the current guidance", not "compromised".

## Verdicts

| Verdict | Key types | Meaning |
|---|---|---|
| **broken** | DSA, RSA < 2048 | Already below current minimums. Replace. |
| **at-risk** | P-256, Ed25519, Curve25519, secp256k1, brainpoolP256 | Named in the December 2026 guidance. Plan a rotation. |
| **weak** | RSA 2048–3071 | Below the 3072-bit level recommended for long-term use. |
| **ok** | P-384, P-521, RSA ≥ 3072, Ed448 | Fine under the current guidance. |
| **pq** | ML-DSA hybrids | Post-quantum. |
| unknown | anything KeyRoll cannot parse | Check by hand. |

FIDO keys (`sk-ecdsa-…`, `sk-ssh-ed25519…`) are classified by their curve; certificates by the key they carry.

## What it reads

- every member's SSH authentication keys, SSH signing keys and GPG keys (and subkeys), from `/users/{login}/…`
- with `--deploy-keys`, the deploy keys of every non-archived repository (needs repo admin), flagged when they can write
- `keyroll users alice bob` for a list of people, `keyroll file PATH` for an `authorized_keys` file

Members' public keys are public on GitHub, so a token is optional; without one only public members are listed.
Formats: Markdown (default), `--format csv`, `--format json`; `--csv-out FILE` writes a CSV next to the main report.

The report names people. Keep it private: don't commit it to a public repository or post it.

## GitHub Action

```yaml
# .github/workflows/keyroll.yml in any repository of your organisation
name: Key audit
on:
  schedule: [{cron: "0 7 * * 1"}]   # Mondays 07:00 UTC
  workflow_dispatch:
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - id: keyroll
        uses: ArvtekEarn/keyroll@v0
        with:
          token: ${{ secrets.KEYROLL_TOKEN }}   # read:org; repo admin for deploy keys. Default: GITHUB_TOKEN (public members)
          deploy-keys: "true"
          fail-on: broken                       # broken | at-risk | weak | never (default)
      - uses: actions/upload-artifact@v4
        if: always()
        with: {name: keyroll-report, path: "keyroll-report.*"}
```

The report goes to the job summary; outputs `report` and `csv` give the file paths. Runs on any runner with Python 3.

## Development

```
python3 -m pytest -q        # 32 tests: SSH and OpenPGP parsers, API paging and rate limits, the Action against a mock API
```

No dependencies at run time; the tests use `pytest` and `pyyaml`. MIT licence.
