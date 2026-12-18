#!/usr/bin/env python3
"""Create the first Paperclip instance admin and a root-only board API key."""
import argparse, http.cookiejar, json, os, re, subprocess, sys, time, urllib.error, urllib.request

def request(opener, method, url, body=None, headers=None, timeout=30, jar=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if jar is not None and len(jar):
        req.add_header("Cookie", "; ".join(f"{c.name}={c.value}" for c in jar))
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode()
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode(errors="replace")
        raise SystemExit(f"paperclip bootstrap: HTTP {exc.code} on {method} {url}: {raw[:400]}")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--config", required=True)
    p.add_argument("--base-url", required=True)
    p.add_argument("--public-url", required=True)
    p.add_argument("--token-file", required=True)
    p.add_argument("--email", required=True)
    p.add_argument("--password-env", required=True)
    p.add_argument("--cli", default=os.environ.get("PAPERCLIP_CLI", "paperclipai"))
    a = p.parse_args()
    password = os.environ.get(a.password_env, "")
    if len(password) < 12:
        raise SystemExit("paperclip bootstrap: admin password missing or too short")
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    try:
        status, signup = request(opener, "POST", a.base_url + "/api/auth/sign-up/email",
                                 {"email": a.email, "password": password, "name": "Paperclip Admin"}, jar=jar)
    except SystemExit as exc:
        if "USER_ALREADY_EXISTS" in str(exc) or "User already exists" in str(exc):
            status, signup = request(opener, "POST", a.base_url + "/api/auth/sign-in/email",
                                     {"email": a.email, "password": password}, jar=jar)
        else:
            raise
    if status not in (200, 201):
        raise SystemExit(f"paperclip bootstrap: unexpected auth status {status}")
    out = subprocess.run([a.cli, "auth", "bootstrap-ceo", "-c", a.config, "--base-url", a.public_url],
                         capture_output=True, text=True, timeout=120)
    if out.returncode != 0:
        raise SystemExit("paperclip bootstrap: bootstrap-ceo failed: " + (out.stderr or out.stdout)[-400:])
    m = re.search(r"/invite/([A-Za-z0-9._~-]+)", out.stdout + out.stderr)
    if not m:
        raise SystemExit("paperclip bootstrap: could not parse invite token")
    token = m.group(1)
    try:
        request(opener, "POST", a.base_url + "/api/invites/" + token + "/accept", {"requestType": "human"}, headers={"Origin": a.public_url, "Referer": a.public_url + "/"}, jar=jar)
    except SystemExit as exc:
        if "already" not in str(exc).lower():
            raise
    _, created = request(opener, "POST", a.base_url + "/api/board-api-keys",
                         {"name": "paperclip-provisioning", "requestedCompanyId": None}, headers={"Origin": a.public_url, "Referer": a.public_url + "/"}, jar=jar)
    api_token = None
    if isinstance(created, dict):
        for key in ("token", "apiKey", "key", "secret"):
            if isinstance(created.get(key), str) and created[key]:
                api_token = created[key]
                break
            if isinstance(created.get(key), dict):
                for inner in ("token", "apiKey", "key"):
                    if isinstance(created[key].get(inner), str):
                        api_token = created[key][inner]
                        break
    if not api_token:
        raise SystemExit("paperclip bootstrap: board API key response did not contain a token")
    os.makedirs(os.path.dirname(a.token_file), exist_ok=True)
    tmp = a.token_file + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"token": api_token, "email": a.email}, fh)
        fh.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, a.token_file)
    print("paperclip_bootstrap=ok")

if __name__ == "__main__":
    main()
