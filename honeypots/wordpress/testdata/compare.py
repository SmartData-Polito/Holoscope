#!/usr/bin/env python3
"""Compare two recordings made with record.py: status line, header names, order and values, and body.

Usage: compare.py GENUINE.json HONEYPOT.json
"""
import json, re, sys

def normal(a):
    skip = {"Last-Modified", "ETag"}
    return a["status"], [(k, "" if k == "Date" else v) for k, v in a["headers"] if k not in skip], a["body"]

genuine, honeypot = (json.load(open(p)) for p in sys.argv[1:3])
different = 0
for name, a in genuine.items():
    x, y = normal(a), normal(honeypot[name])
    parts = [part for part, p, q in zip(("status", "headers", "body"), x, y) if p != q]
    if parts:
        different += 1
        print(f"{name}: {', '.join(parts)} differ")
        if "status" in parts:
            print(f"   {x[0]!r} / {y[0]!r}")
        if "headers" in parts:
            print(f"   {[h for h in x[1] if h not in y[1]][:3]} / {[h for h in y[1] if h not in x[1]][:3]}")
print(f"{len(genuine) - different} of {len(genuine)} answers identical")
sys.exit(1 if different else 0)
