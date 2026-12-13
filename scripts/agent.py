#!/usr/bin/env python3
"""Command channel over GitHub issue comments.

Muse posts: cmd <id> <hmac_sha256(token, "<id> <command>")> <command>
Agent verifies HMAC, executes, replies: res <id> <output>
Screenshot command uploads an AES-256 encrypted jpeg as a release asset
and replies with the asset name. Public repo, but commands need the token
and screenshots are encrypted with it.
"""
import hashlib
import hmac
import json
import os
import subprocess
import sys
import time
import urllib.request

TOKEN = os.environ["TUNNEL_TOKEN"]
GH = os.environ["GH_TOKEN"]
REPO = os.environ["GITHUB_REPOSITORY"]
RUN = os.environ["GITHUB_RUN_ID"]
MINUTES = int(os.environ.get("MINUTES", "150"))
API = "https://api.github.com"


def api(method, path, body=None, raw=None, ctype="application/json"):
    url = path if path.startswith("http") else API + path
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {GH}",
        "Accept": "application/vnd.github+json",
        "Content-Type": ctype,
    })
    with urllib.request.urlopen(req, timeout=60) as r:
        text = r.read().decode()
        return json.loads(text) if text else {}


def sh(args, timeout=120):
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    return (p.stdout + p.stderr).strip()


def screenshot(name):
    subprocess.run("adb exec-out screencap -p > /tmp/shot.png", shell=True, timeout=60)
    try:
        from PIL import Image
        im = Image.open("/tmp/shot.png").convert("RGB")
        im = im.resize((720, int(im.height * 720 / im.width)))
        im.save("/tmp/shot.jpg", quality=80)
    except Exception:
        subprocess.run(["cp", "/tmp/shot.png", "/tmp/shot.jpg"], timeout=30)
    env = dict(os.environ, PASS=TOKEN)
    subprocess.run(["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-salt",
                    "-in", "/tmp/shot.jpg", "-out", "/tmp/shot.enc", "-pass", "env:PASS"],
                   env=env, capture_output=True, timeout=60)
    data = open("/tmp/shot.enc", "rb").read()
    rel = api("GET", f"/repos/{REPO}/releases/tags/run-{RUN}")
    upload = rel["upload_url"].split("{")[0] + f"?name={name}.enc"
    api("POST", upload, raw=data, ctype="application/octet-stream")
    return f"asset={name}.enc size={len(data)}"


def execute(cmd):
    parts = cmd.split()
    if not parts:
        return "empty"
    op = parts[0]
    if op == "shot":
        return screenshot(parts[1] if len(parts) > 1 else f"shot-{int(time.time())}")
    if op == "tap":
        return sh(["adb", "shell", "input", "tap", parts[1], parts[2]]) or "ok"
    if op == "swipe":
        return sh(["adb", "shell", "input", "swipe", *parts[1:6]]) or "ok"
    if op == "key":
        return sh(["adb", "shell", "input", "keyevent", parts[1]]) or "ok"
    if op == "text":
        return sh(["adb", "shell", "input", "text", cmd[5:].replace(" ", "%s")]) or "ok"
    if op == "launch":
        return sh(["adb", "shell", "monkey", "-p", parts[1], "-c",
                   "android.intent.category.LAUNCHER", "1"])
    if op == "focus":
        out = sh(["adb", "shell", "dumpsys", "activity", "activities"])
        return "\n".join(l for l in out.splitlines() if "topResumedActivity" in l) or out[:500]
    if op == "shell":
        return sh(["adb", "shell", cmd[6:]])[:3000]
    if op == "sleep":
        time.sleep(min(int(parts[1]), 120))
        return "ok"
    return f"unknown op {op}"


def main():
    try:
        api("POST", f"/repos/{REPO}/releases",
            {"tag_name": f"run-{RUN}", "name": f"run {RUN}"})
    except Exception as e:
        print("release create:", e, flush=True)
    issue = api("POST", f"/repos/{REPO}/issues",
                {"title": f"emu ready run {RUN}",
                 "body": f"install={os.environ.get('INSTALL','')}\nfocus={os.environ.get('FOCUS','')}"})
    num = issue["number"]
    print("issue", num, flush=True)
    seen = set()
    deadline = time.time() + MINUTES * 60
    while time.time() < deadline:
        try:
            comments = api("GET", f"/repos/{REPO}/issues/{num}/comments?per_page=100")
        except Exception as e:
            print("poll error", e, flush=True)
            time.sleep(10)
            continue
        for c in comments:
            if c["id"] in seen:
                continue
            seen.add(c["id"])
            body = (c.get("body") or "").strip()
            if not body.startswith("cmd "):
                continue
            bits = body.split(" ", 3)
            if len(bits) < 4:
                continue
            _, cid, mac, cmd = bits
            expect = hmac.new(TOKEN.encode(), f"{cid} {cmd}".encode(),
                              hashlib.sha256).hexdigest()
            if not hmac.compare_digest(mac, expect):
                print("bad hmac", cid, flush=True)
                continue
            print("exec", cid, cmd, flush=True)
            try:
                out = execute(cmd)
            except Exception as e:
                out = f"error: {e}"
            try:
                api("POST", f"/repos/{REPO}/issues/{num}/comments",
                    {"body": f"res {cid}\n{out[:5000]}"})
            except Exception as e:
                print("reply error", e, flush=True)
        time.sleep(4)
    print("agent done", flush=True)


if __name__ == "__main__":
    main()
