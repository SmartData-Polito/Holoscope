#!/usr/bin/env python3
"""Compare two recordings of record.py: status line, header names, order and values, and body.

Usage: compare.py GENUINE.json HONEYPOT.json      GENUINE.json can be the answers.json.gz of a persona

Times, nonces, identifiers and the values of the session cookies differ in each recording and are left out.
"""
import re
import sys

import persona

CHANGING = [(r"\b[0-9a-f]{13}\b", "IDENTIFIER"), (r"\b[0-9a-f]{10}\b", "NONCE"), (r"\b1[0-9]{12}\b", "TIME"),
            (r"(wordpress_(?:logged_in_)?[0-9a-f]{32}=)[^;]+", r"\1VALUE"), (r"expires=[^;]+", "expires=TIME"),
            (r'(X-WP-Upload-Attachment-ID|\\?"id\\?":|post=|attachment_id=|&id=|<string>)\d+', r"\1NUMBER"), (r"^\d+$", "NUMBER"),
            (r"(<dateTime\.iso8601>)\d{8}T[\d:]{8}", r"\1TIME")]


def normal(a, plain):
    def text(value):
        for pattern, name in () if plain else CHANGING:
            value = re.sub(pattern, name, value)
        return value
    skip = {"Last-Modified", "ETag", "X-WP-Upload-Attachment-ID"}
    return a["status"], [(k, "" if k in ("Date", "Content-Length") else text(v)) for k, v in a["headers"] if k not in skip], text(a["body"])


genuine, honeypot = (persona.load(p) for p in sys.argv[1:3])
different, absent = 0, [name for name in genuine if name not in honeypot]
for name, a in genuine.items():
    if name in absent:
        continue
    x, y = (normal(b, name.startswith("file:")) for b in (a, honeypot[name]))
    parts = [part for part, p, q in zip(("status", "headers", "body"), x, y) if p != q]
    if parts:
        different += 1
        print(f"{name}: {', '.join(parts)} differ")
        if "status" in parts:
            print(f"   {x[0]!r} / {y[0]!r}")
        if "headers" in parts:
            print(f"   {[h for h in x[1] if h not in y[1]][:3]} / {[h for h in y[1] if h not in x[1]][:3]}")
        if "body" in parts:
            at = next((n for n, (p, q) in enumerate(zip(x[2], y[2])) if p != q), min(len(x[2]), len(y[2])))
            print(f"   {len(x[2])} / {len(y[2])} characters, from {at}: {x[2][max(at - 40, 0):at + 60]!r} / {y[2][max(at - 40, 0):at + 60]!r}")
print(f"{len(genuine) - different - len(absent)} of {len(genuine)} answers identical, {len(absent)} absent: {absent[:5]}")
sys.exit(1 if different or absent else 0)
