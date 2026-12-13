"""Collect keys from the GitHub REST API. Read-only; token optional for public
data (members' public keys are public on GitHub), needed for private org
members and for repository deploy keys (admin on the repo)."""
import json
import os
import time
import urllib.error
import urllib.request

API = os.environ.get("GITHUB_API_URL", "https://api.github.com")


class GitHub:
    def __init__(self, token=None, api=API, opener=None, sleep=time.sleep):
        self.token = token
        self.api = api.rstrip("/")
        self.opener = opener or urllib.request.urlopen
        self.sleep = sleep
        self.calls = 0

    def _get(self, url):
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "keyroll",
                   "X-GitHub-Api-Version": "2022-11-28"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        for attempt in range(4):
            req = urllib.request.Request(url, headers=headers)
            try:
                self.calls += 1
                with self.opener(req) as r:
                    body = r.read()
                    link = r.headers.get("Link", "") if hasattr(r, "headers") else ""
                    return json.loads(body or b"null"), link
            except urllib.error.HTTPError as e:
                if e.code in (403, 429) and attempt < 3:
                    reset = e.headers.get("X-RateLimit-Reset") if e.headers else None
                    wait = max(1, min(60, int(reset) - int(time.time()))) if reset else 2 ** attempt
                    self.sleep(wait)
                    continue
                if e.code == 404:
                    return None, ""
                raise
        return None, ""

    def paged(self, path):
        url = f"{self.api}{path}{'&' if '?' in path else '?'}per_page=100"
        while url:
            data, link = self._get(url)
            if not data:
                return
            for item in data:
                yield item
            url = _next_link(link)

    def org_members(self, org):
        return [m["login"] for m in self.paged(f"/orgs/{org}/members")]

    def org_repos(self, org):
        return [r["full_name"] for r in self.paged(f"/orgs/{org}/repos?type=all") if not r.get("archived")]

    def user_ssh_keys(self, user):
        return list(self.paged(f"/users/{user}/keys"))

    def user_signing_keys(self, user):
        return list(self.paged(f"/users/{user}/ssh_signing_keys"))

    def user_gpg_keys(self, user):
        return list(self.paged(f"/users/{user}/gpg_keys"))

    def deploy_keys(self, full_name):
        return list(self.paged(f"/repos/{full_name}/keys"))


def _next_link(link):
    for part in (link or "").split(","):
        seg = part.split(";")
        if len(seg) > 1 and 'rel="next"' in seg[1]:
            return seg[0].strip().strip("<>")
    return None
