# idor-scan

Test a website you own for IDOR — Insecure Direct Object Reference.

## What it is

A site shows you your account at a URL like:

```
https://example.com/account?id=123
```

If changing that number to `124` shows you someone else's account, the site never checked that the id belongs to the person asking for it. That is IDOR, and it is how a lot of real data leaks happen.

This tool tries the ids around your own, compares what comes back, and tells you which ones leak.

## Only test sites you own

Or sites you have written permission to test. Testing someone else's site without permission is illegal in most places, including the UK. This tool is for your own sites, bug bounty targets in scope, and the demo server below.

## Install

```bash
pip install -r requirements.txt
```

## Use

```bash
python idor_scan.py "https://example.com/account?id={id}" --own-id 123
python idor_scan.py "https://example.com/account?id={id}" --own-id 123 --ids 120-130
python idor_scan.py "https://example.com/order/{id}" --own-id 50 --ids 45-55 --cookie cookies.txt
python idor_scan.py "https://example.com/account?id={id}" --own-id 123 --json findings.json -v
```

`--own-id` is an id that belongs to you, so the tool has something to compare against. By default it tries 5 ids either side of yours.

`--cookie` is a file with your login cookie, either as JSON (`{"session": "abc123"}`) or as `session=abc123; other=xyz`. Get it from your browser's developer tools while logged in.

Exit code is `0` if nothing was found, `2` if a hole was found, `1` if it could not run.

## How it decides

For each id it checks:

- **denied** — redirected to login, or 401 / 403 / 404, or a page saying access denied. Good.
- **same** — the page is identical to yours. Probably a generic page, not a leak.
- **VULNERABLE** — returns 200 with different content to yours. That id is leaking someone else's data.
- **unclear** — unexpected status, or a page very different to yours. Check it by hand.

## Try it safely — demo server

`demo_server.py` is a tiny shop that is vulnerable on purpose, running only on your own computer. Nothing leaves your machine.

```bash
python demo_server.py
```

In another terminal:

```bash
python idor_scan.py "http://127.0.0.1:5000/account?id={id}" --own-id 2 --ids 1-5
```

It should flag ids 1, 3, 4 and 5 as vulnerable — Bob's login lets you read Alice, Carol, Dan and Eve's accounts.

## Fixing it

On the server, before returning anything for an id, check that the logged-in user owns that id. Never trust the id in the URL alone.

```python
if account.owner_id != session["user_id"]:
    return "forbidden", 403
```
