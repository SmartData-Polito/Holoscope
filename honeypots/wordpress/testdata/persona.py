"""The two forms of the recorded answers.

plain    {NAME: {"status": LINE, "headers": [[NAME, VALUE]], "body": TEXT}}, the output of record.py
packed   {"pieces": [TEXT], "answers": {NAME: {"status", "headers", "body": [NUMBER]}}}, compressed with gzip

The pages of a site share most of their lines, and the packed form has each line once.
"""
import gzip
import json


def load(path):
    """Return the plain form of a file of either form, compressed or not."""
    with open(path, "rb") as f:
        data = f.read()
    answers = json.loads(gzip.decompress(data) if data[:2] == b"\x1f\x8b" else data)
    if "pieces" not in answers:
        return answers
    pieces = answers["pieces"]
    return {name: {**a, "body": "".join(pieces[n] for n in a["body"])} for name, a in answers["answers"].items()}


def pack(answers):
    pieces, packed = {}, {}
    for name, a in answers.items():
        packed[name] = {**a, "body": [pieces.setdefault(line, len(pieces)) for line in a["body"].splitlines(keepends=True)]}
    text = json.dumps({"pieces": list(pieces), "answers": packed}, ensure_ascii=False, separators=(",", ":"))
    return gzip.compress(text.encode(), 9, mtime=0)
