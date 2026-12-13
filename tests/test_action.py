"""Runs the composite step of action.yml with bash, the way a runner does, against a local
mock of the GitHub REST API (GITHUB_API_URL). No GitHub organisation or network needed."""
import json
import os
import pathlib
import re
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

yaml = pytest.importorskip("yaml")

ROOT = pathlib.Path(__file__).resolve().parents[1]
ED = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKs6k6EvYz2FzXaFOkm2QUXsI7rNt0Yb9Q8gCZbOm4f7 a@b"

ROUTES = {
    "/orgs/acme/members": [{"login": "alice"}, {"login": "bob"}],
    "/users/alice/keys": [{"id": 1, "key": ED, "created_at": "2024-01-02T00:00:00Z", "title": "laptop"}],
    "/users/alice/ssh_signing_keys": [], "/users/alice/gpg_keys": [],
    "/users/bob/keys": [], "/users/bob/ssh_signing_keys": [], "/users/bob/gpg_keys": [],
    "/orgs/acme/repos": [{"full_name": "acme/site", "archived": False}],
    "/repos/acme/site/keys": [{"id": 9, "key": ED, "created_at": "2025-05-05T00:00:00Z",
                               "title": "deploy", "read_only": False}],
}


@pytest.fixture
def api():
    seen = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            path = self.path.split("?")[0]
            seen.append((path, self.headers.get("Authorization")))
            body = ROUTES.get(path)
            self.send_response(200 if body is not None else 404)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(body if body is not None else {"message": "Not Found"}).encode())

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_port}", seen
    srv.shutdown()


def _eval(expr, ctx):
    for alt in expr.split("||"):
        val = ctx
        for part in alt.strip().split("."):
            val = val.get(part, "") if isinstance(val, dict) else ""
        if val:
            return val
    return ""


def _sub(text, ctx):
    return re.sub(r"\$\{\{\s*(.+?)\s*\}\}", lambda m: str(_eval(m.group(1), ctx)), text)


def run_action(tmp_path, api_url, **inputs):
    action = yaml.safe_load((ROOT / "action.yml").read_text())
    ctx = {"github": {"token": "test-token", "repository_owner": "acme", "action_path": str(ROOT)}}
    ctx["inputs"] = {k: _sub(str(v.get("default", "")), ctx) for k, v in action["inputs"].items()}
    ctx["inputs"].update(inputs)
    (step,) = action["runs"]["steps"]
    assert step["shell"] == "bash"
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GITHUB_", "GH_"))}
    env.update({k: _sub(str(v), ctx) for k, v in step["env"].items()})
    work = tmp_path / "work"
    work.mkdir()
    summary, output = tmp_path / "summary.md", tmp_path / "output.txt"
    env.update(GITHUB_API_URL=api_url, GITHUB_STEP_SUMMARY=str(summary), GITHUB_OUTPUT=str(output))
    script = _sub(step["run"], ctx)
    assert "${{" not in script
    p = subprocess.run([shutil.which("bash"), "-e", "-c", script], cwd=work, env=env,
                       capture_output=True, text=True, timeout=60)
    read = lambda f: f.read_text() if f.exists() else ""
    return p, work, read(summary), read(output)


def test_action_default_run(tmp_path, api):
    url, seen = api
    p, work, summary, output = run_action(tmp_path, url)
    assert p.returncode == 0, p.stderr
    assert "| alice | ssh-auth | Ed25519 | at-risk |" in summary
    assert "report=keyroll-report.md" in output and "csv=keyroll-report.csv" in output
    csv = (work / "keyroll-report.csv").read_text()
    assert csv.splitlines()[0].startswith("owner,kind") and "alice" in csv
    paths = [s for s, _ in seen]
    assert "/orgs/acme/members" in paths            # org defaults to the repository owner
    assert paths.count("/orgs/acme/members") == 1   # one scan for both reports
    assert not any(s.startswith("/repos/") for s in paths)
    assert all(a == "Bearer test-token" for _, a in seen)


def test_action_fail_on_and_deploy_keys(tmp_path, api):
    url, seen = api
    p, work, summary, _ = run_action(tmp_path, url, **{"fail-on": "at-risk", "deploy-keys": "true"})
    assert p.returncode == 2
    assert "::error::KeyRoll" in p.stdout
    assert "/repos/acme/site/keys" in [s for s, _ in seen]
    assert "acme/site" in summary


def test_action_explicit_org_and_unknown_org(tmp_path, api):
    url, seen = api
    p, _, summary, _ = run_action(tmp_path, url, org="nobody")
    assert p.returncode == 0, p.stderr
    assert "/orgs/nobody/members" in [s for s, _ in seen]


def test_action_rejects_bad_fail_on(tmp_path, api):
    url, seen = api
    p, work, _, _ = run_action(tmp_path, url, **{"fail-on": "x; rm -rf /"})
    assert p.returncode == 1 and "fail-on must be" in p.stdout
    assert seen == [] and not (work / "keyroll-report.md").exists()
