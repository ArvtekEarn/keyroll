import io, json, subprocess, sys, urllib.error
from keyroll.audit import audit_org, fails, from_lines, to_csv, to_markdown, from_user
from keyroll.github import GitHub, _next_link
from keyroll import cli

ED = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKs6k6EvYz2FzXaFOkm2QUXsI7rNt0Yb9Q8gCZbOm4f7 a@b"
P384 = None


class Resp(io.BytesIO):
    def __init__(self, data, link=""):
        super().__init__(json.dumps(data).encode())
        self.headers = {"Link": link}
    def __enter__(self): return self
    def __exit__(self, *a): return False


def fake_opener(routes, seen):
    def opener(req):
        url = req.full_url
        seen.append((url, req.headers.get("Authorization")))
        for k, v in routes.items():
            if k in url:
                if isinstance(v, Exception):
                    e = v
                    routes[k] = routes.get(k + "#after", [])
                    raise e
                data, link = v if isinstance(v, tuple) else (v, "")
                return Resp(data, link)
        raise urllib.error.HTTPError(url, 404, "nf", {}, None)
    return opener


def test_pagination_and_org_audit():
    routes = {
        "/orgs/acme/members?per_page=100&page=2": [{"login": "bob"}],
        "/orgs/acme/members?per_page=100": ([{"login": "alice"}], '<https://api.github.com/orgs/acme/members?per_page=100&page=2>; rel="next", <x>; rel="last"'),
        "/users/alice/keys": [{"id": 1, "key": ED, "created_at": "2024-01-02T00:00:00Z", "title": "laptop"}],
        "/users/alice/ssh_signing_keys": [],
        "/users/alice/gpg_keys": [],
        "/users/bob/keys": [], "/users/bob/ssh_signing_keys": [], "/users/bob/gpg_keys": [],
    }
    seen = []
    gh = GitHub("tok", opener=fake_opener(routes, seen), sleep=lambda s: None)
    findings, people = audit_org(gh, "acme")
    assert people == ["alice", "bob"]
    assert len(findings) == 1 and findings[0].verdict == "at-risk" and findings[0].created == "2024-01-02"
    assert all(a == "Bearer tok" for _, a in seen)
    md = to_markdown(findings, "github.com/acme", people, "2026-12-13")
    assert "People scanned: **2**" in md and "| alice | ssh-auth | Ed25519 | at-risk |" in md
    assert "No public keys on GitHub (1): bob" in md
    assert fails(findings, "at-risk") and not fails(findings, "broken") and not fails(findings, "never")


def test_rate_limit_retry():
    err = urllib.error.HTTPError("u", 403, "rate", {"X-RateLimit-Reset": "0"}, None)
    calls = {"n": 0}
    def opener(req):
        calls["n"] += 1
        if calls["n"] == 1:
            raise err
        return Resp([])
    slept = []
    gh = GitHub(None, opener=opener, sleep=slept.append)
    assert gh.user_ssh_keys("x") == []
    assert slept and calls["n"] == 2


def test_next_link_none():
    assert _next_link("") is None
    assert _next_link('<a>; rel="prev"') is None


def test_gpg_revoked_skipped_and_subkeys():
    g = [{"key_id": "A", "public_key": "xsBNBEulUEQBCACrXEcqN469za1Ef5hSfCEF4onmsohAkbtPM8eB", "revoked": False,
          "subkeys": [{"key_id": "B", "public_key": "", "revoked": False}, {"key_id": "C", "revoked": True}]},
         {"key_id": "D", "public_key": "", "revoked": True}]
    f = from_user("u", [], [], g)
    assert [x.key_id for x in f] == ["A", "B"]
    assert f[0].label == "RSA-2048" and f[0].verdict == "weak"


def test_file_mode_and_cli(tmp_path, capsys):
    p = tmp_path / "authorized_keys"
    p.write_text("# comment\n\n" + ED + "\n")
    rc = cli.main(["file", str(p), "--fail-on", "at-risk", "--quiet"])
    out = capsys.readouterr().out
    assert rc == 2 and "Ed25519" in out
    rc = cli.main(["file", str(p), "--format", "csv", "--quiet", "--out", str(tmp_path / "r.csv")])
    assert rc == 0
    assert (tmp_path / "r.csv").read_text().splitlines()[1].startswith("authorized_keys,file,line 3,Ed25519,at-risk")


def test_module_runs():
    r = subprocess.run([sys.executable, "-m", "keyroll", "--version"], capture_output=True, text=True,
                       cwd=__import__("pathlib").Path(__file__).resolve().parents[1])
    assert r.returncode == 0 and "0.1.0" in r.stdout
