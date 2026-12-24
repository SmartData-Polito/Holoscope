#!/usr/bin/env python3
"""Send the probes of probes.json to a web server and record its answers.

Usage: record.py ADDRESS PORT HOST OUTPUT.json [PLUGIN...]

HOST is the name of the site. The probes carry it in the Host header, and "{host}" in probes.json stands for it. The
readme.txt of each plugin is recorded as "plugin:NAME".
"""
import json, os, re, socket, sys

def read_answer(s, head_only):
    data = b""
    while b"\r\n\r\n" not in data:
        d = s.recv(65536)
        if not d:
            return data
        data += d
    head, body = data.split(b"\r\n\r\n", 1)
    if head_only:
        return data
    m = re.search(rb"(?i)\r\ncontent-length: (\d+)", head)
    while (m and len(body) < int(m[1])) or (not m and not body.endswith(b"0\r\n\r\n")):
        d = s.recv(65536)
        if not d:
            break
        body += d
    if re.search(rb"(?i)\r\ntransfer-encoding: chunked", head):
        out = b""
        while body:
            size, body = body.split(b"\r\n", 1)
            n = int(size, 16)
            if n == 0:
                break
            out, body = out + body[:n], body[n + 2:]
        body = out
    return head + b"\r\n\r\n" + body

def ask(address, port, host, p):
    if "raw" in p:
        req = p["raw"].encode("latin-1")
    else:
        body = p.get("body", "").encode()
        h = [f"{p['method']} {p['path']} HTTP/1.1", f"Host: {host}", "User-Agent: Mozilla/5.0", "Accept: */*"]
        h += [f"Cookie: {p['cookie']}"] if "cookie" in p else []
        h += [f"Content-Type: {p['type']}", f"Content-Length: {len(body)}"] if body else []
        req = "\r\n".join(h).encode() + b"\r\n\r\n" + body
    with socket.create_connection((address, port), 20) as s:
        s.sendall(req)
        try:
            data = read_answer(s, p.get("method") == "HEAD")
        except OSError:
            data = b""
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    return {"status": lines[0], "headers": [l.split(": ", 1) for l in lines[1:] if ": " in l],
            "body": body.decode("utf-8", "replace")}

if len(sys.argv) < 5 or not re.fullmatch(r"[A-Za-z0-9.-]+", sys.argv[3]):
    sys.exit(__doc__.strip())
address, port, host, out = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
here = os.path.dirname(os.path.abspath(__file__))
probes = json.loads(open(os.path.join(here, "probes.json")).read().replace("{host}", host))
probes += [{"name": f"plugin:{n}", "method": "GET", "path": f"/wp-content/plugins/{n}/readme.txt"} for n in sys.argv[5:]]
json.dump({p["name"]: ask(address, port, host, p) for p in probes}, open(out, "w"), indent=1)
