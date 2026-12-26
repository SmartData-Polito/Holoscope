#!/usr/bin/env python3
"""Write the packed form of a recording.

Usage: pack.py ANSWERS.json ANSWERS.json.gz

The cluster stores a persona in one object of at most 1 MiB. Above LIMIT the script leaves out styles and scripts: first
the large ones that few pages load, and last those of the login page and of the front page.
"""
import gzip
import sys

import persona

LIMIT = 850_000
OUTSIDE = 100  # weight of the login page and of the front page. A page of the administration has the weight 1.

answers = persona.load(sys.argv[1])
pages = [(a["body"], OUTSIDE if name in ("login-form", "front") else 1) for name, a in answers.items()
         if name in ("login-form", "front") or name.startswith("page:")]


def cost(name):
    """Return the compressed bytes of a file for each page that loads it."""
    path = name.removeprefix("file:").partition("?")[0]
    return len(gzip.compress(answers[name]["body"].encode())) / (sum(weight for body, weight in pages if path in body) or 1)


files, left = sorted((name for name in answers if name.startswith("file:")), key=cost), 0
data = persona.pack(answers)
while len(data) > LIMIT and files:
    over = len(data) - LIMIT
    while over > 0 and files:  # the size of the whole is measured again after enough files have gone
        name = files.pop()
        over -= len(gzip.compress(answers.pop(name)["body"].encode()))
        left += 1
    data = persona.pack(answers)
if len(data) > LIMIT:
    sys.exit(f"{len(data)} bytes without styles and scripts, more than {LIMIT}: use fewer plugins or a smaller theme")
with open(sys.argv[2], "wb") as f:
    f.write(data)
print(f"{len(answers)} answers, {len(data)} bytes compressed. Left out: {left} styles and scripts, {len(files)} remain")
