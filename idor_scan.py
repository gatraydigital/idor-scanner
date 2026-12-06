#!/usr/bin/env python3
import argparse
import json
import re
import sys
import time
from difflib import SequenceMatcher
from pathlib import Path
from urllib.parse import urlparse

import requests


def load_headers(path):
    if not path:
        return {}
    headers = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip()] = value.strip()
    return headers


def load_cookies(path):
    if not path:
        return {}
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {str(k): str(v) for k, v in data.items()}
    except (json.JSONDecodeError, OSError):
        pass
    cookies = {}
    for part in Path(path).read_text(encoding="utf-8").split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            cookies[key.strip()] = value.strip()
    return cookies


def similarity(a, b):
    return SequenceMatcher(None, a, b).ratio()


def strip_tags(html):
    text = re.sub(r"<script.*?</script>", " ", html, flags=re.S | re.I)
    text = re.sub(r"<style.*?</style>", " ", text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def fetch(session, url, timeout):
    try:
        r = session.get(url, timeout=timeout, allow_redirects=False)
        return {
            "status": r.status_code,
            "location": r.headers.get("Location", ""),
            "body": r.text,
            "text": strip_tags(r.text),
            "length": len(r.text),
            "error": None,
        }
    except requests.RequestException as e:
        return {"status": 0, "location": "", "body": "", "text": "", "length": 0, "error": str(e)}


def looks_like_login(result, login_markers):
    hay = (result["text"] + " " + result["location"]).lower()
    if result["status"] in (301, 302, 303, 307, 308):
        return True
    return any(m.lower() in hay for m in login_markers)


def looks_like_denied(result):
    hay = result["text"].lower()
    markers = ["forbidden", "not authorized", "not authorised", "access denied",
               "permission denied", "you do not have permission", "not found",
               "does not exist", "no such"]
    if result["status"] in (401, 403, 404):
        return True
    return any(m in hay for m in markers)


def extract_markers(text):
    found = {}
    for label, pattern in {
        "email": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
        "name": r"(?:name|full name|username)\s*[:=]\s*([A-Za-z][A-Za-z .'-]{2,40})",
    }.items():
        hits = re.findall(pattern, text, re.I)
        found[label] = sorted(set(h if isinstance(h, str) else h[0] for h in hits))[:5]
    return found


def scan(url_template, own_id, test_ids, session, timeout, delay, verbose):
    own_url = url_template.replace("{id}", str(own_id))
    baseline = fetch(session, own_url, timeout)
    if baseline["error"]:
        print(f"could not reach your own id ({own_id}): {baseline['error']}", file=sys.stderr)
        return None
    if baseline["status"] != 200:
        print(f"your own id returned {baseline['status']}, expected 200", file=sys.stderr)
        print("check the url, your login cookie, or that the id is yours", file=sys.stderr)
        return None
    if verbose:
        print(f"baseline id {own_id}: {baseline['status']}, {baseline['length']} bytes")
    findings = []
    for test_id in test_ids:
        if str(test_id) == str(own_id):
            continue
        url = url_template.replace("{id}", str(test_id))
        result = fetch(session, url, timeout)
        time.sleep(delay)
        verdict = "denied"
        reason = ""
        if result["error"]:
            verdict = "error"
            reason = result["error"]
        elif looks_like_login(result, ["sign in", "log in", "login", "sign-in"]):
            verdict = "denied"
            reason = f"redirected to login ({result['status']})"
        elif looks_like_denied(result):
            verdict = "denied"
            reason = f"blocked ({result['status']})"
        elif result["status"] == 200:
            sim = similarity(baseline["text"], result["text"])
            if sim > 0.97:
                verdict = "same"
                reason = "identical to your own page, probably a generic page"
            elif sim < 0.3:
                verdict = "unclear"
                reason = "page is very different, could be an error page"
            else:
                verdict = "VULNERABLE"
                reason = f"returned 200 with different content ({sim:.0%} similar to yours)"
        else:
            verdict = "unclear"
            reason = f"unexpected status {result['status']}"
        markers = extract_markers(result["text"]) if verdict == "VULNERABLE" else {}
        findings.append({
            "id": test_id,
            "url": url,
            "status": result["status"],
            "length": result["length"],
            "verdict": verdict,
            "reason": reason,
            "markers": markers,
        })
        if verbose or verdict == "VULNERABLE":
            print(f"id {test_id}: {result['status']} — {verdict} — {reason}")
    return {"own_id": own_id, "baseline_status": baseline["status"], "findings": findings}


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="idor-scan",
        description="Test a site you own for IDOR: changing an id in a URL to see someone else's data.",
    )
    parser.add_argument("url", help="url with {id} in it, e.g. https://example.com/account?id={id}")
    parser.add_argument("--own-id", required=True, help="an id that belongs to you")
    parser.add_argument("--ids", default=None, help="ids to try, e.g. 1-10,15 (default: 5 either side of your id)")
    parser.add_argument("--cookie", default=None, help="cookie file: JSON object, or 'name=value; name2=value2'")
    parser.add_argument("--header", default=None, help="headers file, one 'Name: value' per line")
    parser.add_argument("--delay", type=float, default=0.5, help="seconds between requests (default 0.5)")
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--json", type=Path, default=None, help="write findings to this file")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    if "{id}" not in args.url:
        print("url must contain {id}, e.g. https://example.com/account?id={id}", file=sys.stderr)
        return 1
    if urlparse(args.url).scheme not in ("http", "https"):
        print("url must start with http:// or https://", file=sys.stderr)
        return 1

    if args.ids:
        test_ids = []
        for part in args.ids.split(","):
            part = part.strip()
            if "-" in part:
                a, b = part.split("-", 1)
                test_ids.extend(range(int(a), int(b) + 1))
            elif part:
                test_ids.append(int(part))
    else:
        try:
            own = int(args.own_id)
            test_ids = list(range(max(1, own - 5), own + 6))
        except ValueError:
            print("--ids is required when --own-id is not a number", file=sys.stderr)
            return 1

    session = requests.Session()
    session.headers.update({"User-Agent": "idor-scan/1.0"})
    session.headers.update(load_headers(args.header))
    session.cookies.update(load_cookies(args.cookie))

    result = scan(args.url, args.own_id, test_ids, session, args.timeout, args.delay, args.verbose)
    if result is None:
        return 1

    vulnerable = [f for f in result["findings"] if f["verdict"] == "VULNERABLE"]
    denied = sum(1 for f in result["findings"] if f["verdict"] == "denied")
    print()
    print(f"checked {len(result['findings'])} id(s): "
          f"{len(vulnerable)} vulnerable, {denied} properly blocked")
    if vulnerable:
        print("VULNERABLE ids:", ", ".join(str(f["id"]) for f in vulnerable))
        print("Fix: check on the server that the logged-in user owns the id "
              "before returning it. Never trust the id in the URL alone.")
    else:
        print("No IDOR found in the ids tested.")
    if args.json:
        args.json.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(f"wrote {args.json}")
    return 0 if not vulnerable else 2


if __name__ == "__main__":
    raise SystemExit(main())
