"""Turn raw GitHub key lists into findings, and findings into reports."""
import csv
import io
import json
from collections import Counter
from dataclasses import asdict, dataclass

from .pgp import parse_pgp_public_key
from .policy import ADVICE, ORDER, RANK
from .sshkey import parse_ssh_key


@dataclass
class Finding:
    owner: str        # login or repo full name
    kind: str         # ssh-auth, ssh-signing, gpg, gpg-subkey, deploy-key, file
    key_id: str
    label: str
    verdict: str
    created: str = ""
    title: str = ""
    read_only: str = ""


def from_user(login, ssh_keys, signing_keys, gpg_keys):
    out = []
    for k in ssh_keys or []:
        info = parse_ssh_key(k.get("key", ""))
        out.append(Finding(login, "ssh-auth", str(k.get("id", "")), info.label, info.verdict,
                           (k.get("created_at") or "")[:10], k.get("title") or ""))
    for k in signing_keys or []:
        info = parse_ssh_key(k.get("key", ""))
        out.append(Finding(login, "ssh-signing", str(k.get("id", "")), info.label, info.verdict,
                           (k.get("created_at") or "")[:10], k.get("title") or ""))
    for k in gpg_keys or []:
        if k.get("revoked"):
            continue
        info = parse_pgp_public_key(k.get("public_key") or "")
        out.append(Finding(login, "gpg", k.get("key_id", ""), info.label, info.verdict,
                           (k.get("created_at") or "")[:10], k.get("name") or ""))
        for s in k.get("subkeys") or []:
            if s.get("revoked"):
                continue
            si = parse_pgp_public_key(s.get("public_key") or "")
            out.append(Finding(login, "gpg-subkey", s.get("key_id", ""), si.label, si.verdict,
                               (s.get("created_at") or "")[:10]))
    return out


def from_deploy_keys(repo, keys):
    out = []
    for k in keys or []:
        info = parse_ssh_key(k.get("key", ""))
        out.append(Finding(repo, "deploy-key", str(k.get("id", "")), info.label, info.verdict,
                           (k.get("created_at") or "")[:10], k.get("title") or "",
                           "read-only" if k.get("read_only") else "WRITE"))
    return out


def from_lines(name, lines):
    out = []
    for i, line in enumerate(lines, 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        info = parse_ssh_key(s)
        comment = s.split()[-1] if len(s.split()) > 2 else ""
        out.append(Finding(name, "file", f"line {i}", info.label, info.verdict, "", comment))
    return out


def audit_org(gh, org, users=None, deploy_keys=False, progress=None):
    findings = []
    logins = users or gh.org_members(org)
    for n, login in enumerate(logins, 1):
        if progress:
            progress(f"[{n}/{len(logins)}] {login}")
        findings += from_user(login, gh.user_ssh_keys(login), gh.user_signing_keys(login), gh.user_gpg_keys(login))
    if deploy_keys and org:
        for repo in gh.org_repos(org):
            findings += from_deploy_keys(repo, gh.deploy_keys(repo))
    return findings, logins


def summary(findings):
    return Counter(f.verdict for f in findings)


def fails(findings, threshold):
    """True if any finding is at or worse than threshold (e.g. 'at-risk')."""
    if not threshold or threshold == "never":
        return False
    return any(RANK[f.verdict] <= RANK[threshold] for f in findings)


def to_json(findings):
    return json.dumps([asdict(f) for f in findings], indent=2)


def to_csv(findings):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["owner", "kind", "key_id", "key", "verdict", "created", "title", "access"])
    for f in sorted(findings, key=lambda f: (RANK[f.verdict], f.owner)):
        w.writerow([f.owner, f.kind, f.key_id, f.label, f.verdict, f.created, f.title, f.read_only])
    return buf.getvalue()


def to_markdown(findings, scope, people=None, date=""):
    c = summary(findings)
    lines = [f"# Key audit: {scope}" + (f" ({date})" if date else ""), ""]
    if people is not None:
        lines.append(f"People scanned: **{len(people)}**. Keys found: **{len(findings)}**.")
    else:
        lines.append(f"Keys found: **{len(findings)}**.")
    lines.append("")
    lines.append("| Verdict | Keys | What to do |")
    lines.append("|---|---|---|")
    for v in ORDER:
        if c.get(v):
            lines.append(f"| {v} | {c[v]} | {ADVICE[v]} |")
    lines.append("")
    by_type = Counter(f.label for f in findings)
    lines.append("Key types: " + ", ".join(f"{k} ×{n}" for k, n in by_type.most_common()) if by_type else "No keys.")
    lines.append("")
    bad = [f for f in findings if RANK[f.verdict] <= RANK["weak"]]
    if bad:
        lines.append("## Keys to replace, worst first")
        lines.append("")
        lines.append("| Owner | Where | Key | Verdict | Added | Title |")
        lines.append("|---|---|---|---|---|---|")
        for f in sorted(bad, key=lambda f: (RANK[f.verdict], f.owner, f.kind)):
            where = f.kind + (f" ({f.read_only})" if f.read_only else "")
            lines.append(f"| {f.owner} | {where} | {f.label} | {f.verdict} | {f.created} | {_esc(f.title)} |")
        lines.append("")
    if people is not None:
        nokeys = sorted(set(people) - {f.owner for f in findings})
        if nokeys:
            lines.append(f"No public keys on GitHub ({len(nokeys)}): " + ", ".join(nokeys))
            lines.append("")
    lines += [
        "## Background",
        "",
        "- NSA advised an immediate move to post-quantum cryptography (2 Dec 2026); reports name P-256 and",
        "  Curve25519/Ed25519 as possibly weaker than assumed. Nothing is publicly confirmed.",
        "- Chrome will stop trusting P-256 CA keys on 15 Mar 2027 (TLS only). OpenSSH's development code (3 Dec 2026)",
        "  makes ECDSA P-384 the ssh-keygen default instead of Ed25519; no stable release has it yet.",
        "- Until GitHub accepts post-quantum (ML-DSA) SSH keys, ECDSA P-384 (or RSA-4096) is the practical replacement.",
        "- Replace a key: `ssh-keygen -t ecdsa -b 384 -C you@example.com`, add it on GitHub, test `ssh -T git@github.com`,",
        "  then delete the old one (Settings → SSH and GPG keys). Hardware (-sk) keys ignore -b: check the curve.",
        "",
        "Generated by KeyRoll (read-only; it never changes keys).",
    ]
    return "\n".join(lines) + "\n"


def _esc(s):
    return (s or "").replace("|", "\\|")[:60]
