"""S3 gateway of the lab, with the behaviour of Ceph for uploads: gateway.py CERTIFICATE KEY DIRECTORY

It accepts PUT only, with the AWS signature, version 4, of the key of the lab. The checksum counts only if the request names
its algorithm. It keeps the objects in the directory."""
import base64
import hashlib
import hmac
import http.server
import os
import re
import ssl
import sys
import threading
import urllib.parse

KEY, SECRET = "lab", "lab"


def signed(request, sha256):
    """Whether a request has the signature of the key. The gateway calculates it from what it received."""
    h = request.headers
    found = re.fullmatch(r"AWS4-HMAC-SHA256 Credential=([^/]+)/((\d{8})/([^/]+)/s3/aws4_request), SignedHeaders=([a-z0-9;-]+), "
                         r"Signature=([0-9a-f]{64})", h["authorization"] or "")
    if not found or found[1] != KEY or h["x-amz-content-sha256"] != sha256:
        return False
    scope, day, region, names = found[2], found[3], found[4], found[5].split(";")
    if not {"host", *(name.lower() for name in h if name.lower().startswith("x-amz-"))} <= set(names) or h["x-amz-date"][:8] != day:
        return False
    lines = "".join(f"{name}:{' '.join(h[name].split())}\n" for name in names)
    path = urllib.parse.quote(urllib.parse.unquote(request.path), safe="/-_.~")
    text = "\n".join(["PUT", path, "", lines, found[5], sha256])
    text = "\n".join(["AWS4-HMAC-SHA256", h["x-amz-date"], scope, hashlib.sha256(text.encode()).hexdigest()])
    value = ("AWS4" + SECRET).encode()
    for part in (day, region, "s3", "aws4_request", text):
        value = hmac.new(value, part.encode(), hashlib.sha256).digest()
    return hmac.compare_digest(value.hex(), found[6])


class Gateway(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_PUT(self):
        path, h = os.path.join(sys.argv[3], urllib.parse.unquote(self.path).strip("/")), self.headers
        os.makedirs(os.path.dirname(path), exist_ok=True)
        received, remaining, sha256 = f"{path}.{threading.get_ident()}", int(h["content-length"]), hashlib.sha256()
        with open(received, "wb") as f:
            while block := self.rfile.read(min(remaining, 1 << 20)):
                remaining -= len(block)
                sha256.update(block)
                f.write(block)
        checksum = base64.b64encode(sha256.digest()).decode()
        named, status = h["x-amz-sdk-checksum-algorithm"] == "SHA256", 200
        present = None
        if os.path.exists(path):
            with open(path, "rb") as f:
                present = hashlib.file_digest(f, "md5").hexdigest()
        if not signed(self, sha256.hexdigest()):
            status = 403
        elif (h["if-none-match"] == "*" and present) or (h["if-match"] and h["if-match"].strip('"') != present):
            status = 412
        elif named and checksum != h["x-amz-checksum-sha256"]:
            status = 400
        else:
            os.replace(received, path)
        if status != 200:
            os.remove(received)
        self.send_response(status)
        if status == 200 and named:
            self.send_header("x-amz-checksum-sha256", checksum)
        self.send_header("content-length", "0")
        self.end_headers()


server = http.server.ThreadingHTTPServer(("0.0.0.0", 7480), Gateway)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(sys.argv[1], sys.argv[2])
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
