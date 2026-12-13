"""keyroll org ORG | keyroll users U1 U2 | keyroll file PATH"""
import argparse
import datetime
import os
import sys

from . import __version__
from .audit import audit_org, fails, from_lines, summary, to_csv, to_json, to_markdown
from .github import GitHub
from .policy import ORDER


def main(argv=None):
    p = argparse.ArgumentParser(prog="keyroll", description="Find 256-bit-curve and short RSA keys in a GitHub org (read-only).")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    o = sub.add_parser("org", help="audit every member of an organisation")
    o.add_argument("org")
    o.add_argument("--deploy-keys", action="store_true", help="also list repository deploy keys (token with repo admin)")
    u = sub.add_parser("users", help="audit GitHub users")
    u.add_argument("users", nargs="+")
    f = sub.add_parser("file", help="audit an authorized_keys / known-keys file (no network)")
    f.add_argument("path")
    for sp in (o, u, f):
        sp.add_argument("--format", choices=["md", "csv", "json"], default="md")
        sp.add_argument("--out", help="write report here instead of stdout")
        sp.add_argument("--fail-on", choices=ORDER + ["never"], default="never",
                        help="exit 2 if any key is at or worse than this verdict (for CI)")
        sp.add_argument("--csv-out", help="also write the findings as CSV here (same scan)")
        sp.add_argument("--quiet", action="store_true")
    a = p.parse_args(argv)

    today = datetime.date.today().isoformat()
    log = (lambda m: None) if a.quiet else (lambda m: print(m, file=sys.stderr))
    people = None
    if a.cmd == "file":
        with open(a.path, encoding="utf-8", errors="replace") as fh:
            findings = from_lines(os.path.basename(a.path), fh)
        scope = a.path
    else:
        gh = GitHub(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
        if a.cmd == "org":
            findings, people = audit_org(gh, a.org, deploy_keys=a.deploy_keys, progress=log)
            scope = f"github.com/{a.org}"
        else:
            findings, people = audit_org(gh, None, users=a.users, progress=log)
            scope = ", ".join(a.users)
        log(f"{gh.calls} API calls")
    report = {"md": lambda: to_markdown(findings, scope, people, today),
              "csv": lambda: to_csv(findings), "json": lambda: to_json(findings)}[a.format]()
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(report)
    else:
        sys.stdout.write(report)
    if a.csv_out:
        with open(a.csv_out, "w", encoding="utf-8", newline="") as fh:
            fh.write(to_csv(findings))
    log("summary: " + ", ".join(f"{k}={v}" for k, v in sorted(summary(findings).items())))
    return 2 if fails(findings, a.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
