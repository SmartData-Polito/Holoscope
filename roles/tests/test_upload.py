"""Upload to a storage that behaves like an S3 gateway with conditional requests and checksums."""
import base64
import calendar
import contextlib
import hashlib
import hmac
import http.server
import importlib.machinery
import importlib.util
import io
import os
import re
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.parse

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
loader = importlib.machinery.SourceFileLoader("holoscope_upload", os.path.join(ROOT, "roles", "upload", "files", "holoscope-upload"))
upload = importlib.util.module_from_spec(importlib.util.spec_from_loader("holoscope_upload", loader))
sys.dont_write_bytecode = True
loader.exec_module(upload)

NAME = "raw/packets/site=campus/sensor=sensor-1/date=2026-12-20/traffic-20261220T100000Z.pcapng"


def signed(request, data, key, secret):
    """Whether a request has the AWS signature, version 4, of this key. The gateway calculates it from what it received."""
    h = request.headers
    found = re.fullmatch(r"AWS4-HMAC-SHA256 Credential=([^/]+)/((\d{8})/([^/]+)/s3/aws4_request), SignedHeaders=([a-z0-9;-]+), "
                         r"Signature=([0-9a-f]{64})", h["authorization"] or "")
    if not found or found[1] != key or h["x-amz-content-sha256"] != hashlib.sha256(data).hexdigest():
        return False
    scope, day, region, names = found[2], found[3], found[4], found[5].split(";")
    if not {"host", *(name.lower() for name in h if name.lower().startswith("x-amz-"))} <= set(names) or h["x-amz-date"][:8] != day:
        return False
    lines = "".join(f"{name}:{' '.join(h[name].split())}\n" for name in names)
    path = urllib.parse.quote(urllib.parse.unquote(request.path), safe="/-_.~")
    text = "\n".join(["PUT", path, "", lines, found[5], h["x-amz-content-sha256"]])
    text = "\n".join(["AWS4-HMAC-SHA256", h["x-amz-date"], scope, hashlib.sha256(text.encode()).hexdigest()])
    value = ("AWS4" + secret).encode()
    for part in (day, region, "s3", "aws4_request", text):
        value = hmac.new(value, part.encode(), hashlib.sha256).digest()
    return hmac.compare_digest(value.hex(), found[6])


class Gateway(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_PUT(self):
        s, (_, bucket, name) = self.server, urllib.parse.unquote(self.path).split("/", 2)
        data = self.rfile.read(int(self.headers["content-length"]))
        s.requests.append({k.lower(): v for k, v in self.headers.items()} | {"name": name, "bucket": bucket, "path": self.path})
        checksum, status = base64.b64encode(hashlib.sha256(data).digest()).decode(), 200
        named = self.headers["x-amz-sdk-checksum-algorithm"] == "SHA256"  # Ceph ignores the checksum without it
        if not signed(self, data, "lab", "a=b"):
            status = 403
        elif s.fault in (403, 500) or name in s.failing:
            status = s.fault if s.fault in (403, 500) else 500
        elif self.headers["if-none-match"] == "*" and name in s.objects:
            status = 412
        elif self.headers["if-match"] and (name not in s.objects or self.headers["if-match"].strip('"') != hashlib.md5(s.objects[name]).hexdigest()):
            status = 412
        elif named and checksum != self.headers["x-amz-checksum-sha256"]:
            status = 400
        else:
            s.objects[name] = data
        self.send_response(status)
        if status == 200 and named and s.fault != "silent":
            self.send_header("x-amz-checksum-sha256", "AAAA" if s.fault == "damage" else checksum)
        self.send_header("content-length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


class Upload(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Gateway)
        self.server.objects, self.server.requests, self.server.fault, self.server.failing = {}, [], None, set()
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.home, state = os.path.join(folder.name, "storage"), os.path.join(folder.name, "state")
        os.makedirs(state)
        self.config = {"directory": self.home, "endpoint": f"http://127.0.0.1:{self.server.server_port}",
                       "buckets": {"raw/": "recordings", "raw/files/": "programs"},
                       "credentials": os.path.join(folder.name, "key"), "state": state, "keep_days": 7}
        self.key("a=b")
        self.now, self.data = 1_800_000_000, os.urandom(3 << 20)
        self.path = self.write(NAME, self.data, age=3600)

    def key(self, secret):
        with open(self.config["credentials"], "w", encoding="utf-8") as f:
            f.write(f"AWS_ACCESS_KEY_ID=lab\nAWS_SECRET_ACCESS_KEY={secret}\n")

    def write(self, name, data, age=0):
        path = os.path.join(self.home, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        os.utime(path, (self.now - age, self.now - age))
        return path

    def run_upload(self):
        sys.stdout, out = open(os.devnull, "w"), sys.stdout
        try:
            return not upload.run(self.config, lambda: self.now)["problems"]
        finally:
            sys.stdout.close()
            sys.stdout = out

    def test_delivery(self):
        self.write(NAME + ".partial", b"unfinished")
        self.assertTrue(self.run_upload())
        self.assertEqual(self.server.objects, {NAME: self.data})
        self.assertTrue(self.run_upload())
        self.assertEqual(len(self.server.requests), 1, "a delivered file is not sent again")
        self.assertEqual(self.server.requests[0]["if-none-match"], "*")
        self.assertIn("site%3Dcampus", self.server.requests[0]["path"])

    def test_buckets(self):
        """The longest matching beginning of a name decides."""
        self.write("raw/files/site=campus/x", b"program")
        self.assertTrue(self.run_upload())
        self.assertEqual({r["name"].split("/")[1]: r["bucket"] for r in self.server.requests}, {"packets": "recordings", "files": "programs"})

    def test_old_entries_leave_the_list(self):
        self.config.update(keep_days=1, record_days=10)
        self.assertTrue(self.run_upload())
        for days, count in ((2, 1), (9, 0)):  # the file is deleted after 1 day, and its entry after 10
            self.now += days * 86400
            self.assertTrue(self.run_upload())
            with sqlite3.connect(os.path.join(self.config["state"], "delivered.db")) as db:
                self.assertEqual((db.execute("select count(*) from delivered").fetchone()[0], os.path.exists(self.path)), (count, False))
            db.close()
        self.assertEqual(len(self.server.requests), 1)

    def test_rounds_print_a_change_of_the_problems_only(self):
        results, printed = iter([[], ["a"], ["a"], []]), io.StringIO()

        def run(_):
            problems = next(results, None)
            if problems is None:
                raise KeyboardInterrupt
            return {"problems": problems}
        self.addCleanup(setattr, upload, "run", upload.run)
        upload.run = run
        with contextlib.redirect_stdout(printed), self.assertRaises(KeyboardInterrupt):
            upload.repeat({"every": 0})
        self.assertEqual(printed.getvalue(), '{"problems": ["a"]}\n{"problems": []}\n')

    def test_file_without_a_bucket(self):
        del self.config["buckets"]["raw/"]
        self.assertFalse(self.run_upload())
        self.assertEqual((self.server.objects, os.path.exists(self.path)), ({}, True))

    def test_deletion_after_the_delivery(self):
        self.run_upload()
        self.now += 6 * 86400
        self.run_upload()
        self.assertTrue(os.path.exists(self.path))
        self.now += 2 * 86400
        self.run_upload()
        self.assertFalse(os.path.exists(os.path.dirname(self.path)))

    def test_no_delivery_no_deletion(self):
        for fault in (403, 500, "silent", "damage"):
            self.server.fault, self.server.objects = fault, {}
            self.assertFalse(self.run_upload(), fault)
            self.now += 30 * 86400
            self.assertFalse(self.run_upload(), fault)
            self.assertTrue(os.path.exists(self.path), fault)
        self.config["endpoint"] = "http://127.0.0.1:1"
        self.assertFalse(self.run_upload())
        self.assertTrue(os.path.exists(self.path))

    def test_signature_of_a_documented_request(self):
        """The example of a PUT request in the documentation of the signature, with the keys that it publishes."""
        storage = upload.Storage({**self.config, "endpoint": "https://examplebucket.s3.amazonaws.com", "region": "us-east-1"})
        storage.keys = ("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
        headers = storage.sign("/test%24file.text", {"date": "Fri, 24 May 2013 00:00:00 GMT", "x-amz-storage-class": "REDUCED_REDUNDANCY",
                                                     "x-amz-content-sha256": hashlib.sha256(b"Welcome to Amazon S3.").hexdigest()},
                               calendar.timegm((2013, 5, 24, 0, 0, 0)))
        self.assertEqual(headers["authorization"].rpartition("=")[2], "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd")

    def test_storage_refuses_another_key(self):
        self.key("other")
        self.assertFalse(self.run_upload())
        self.assertEqual((self.server.objects, len(self.server.requests)), ({}, 1))

    def test_failure_of_the_storage_for_one_file(self):
        """The oldest file fails in each run. The other files are delivered."""
        names = [NAME.replace("T10", f"T{hour}") for hour in (11, 12)]
        for name in names:
            self.write(name, b"next", age=60)
        self.server.failing = {NAME}
        self.assertFalse(self.run_upload())
        self.assertEqual(sorted(self.server.objects), names)

    def test_storage_that_fails_ends_the_run(self):
        for hour in range(11, 16):
            self.write(NAME.replace("T10", f"T{hour}"), b"next", age=60 - hour)
        self.server.fault = 500
        self.assertFalse(self.run_upload())
        self.assertEqual(len(self.server.requests), upload.FAILURES)
        self.server.fault, self.server.requests, self.server.failing = None, [], {NAME.replace("T10", "T12"), NAME.replace("T10", "T14")}
        self.assertFalse(self.run_upload())
        self.assertEqual(len(self.server.requests), 6, "failures that are not in a row do not end the run")

    def test_help(self):
        sys.argv, argv, sys.stdout, out = ["holoscope-upload", "--help"], sys.argv, io.StringIO(), sys.stdout
        try:
            upload.main()
            self.assertIn("Usage: holoscope-upload [CONFIG]", sys.stdout.getvalue())
        finally:
            sys.argv, sys.stdout = argv, out

    def test_storage_has_the_file(self):
        self.server.objects[NAME] = self.data
        self.assertTrue(self.run_upload())
        self.assertEqual([("if-none-match" in r, "if-match" in r) for r in self.server.requests], [(True, False), (False, True)])

    def test_storage_has_another_file(self):
        self.server.objects[NAME] = b"other"
        second = self.write(NAME.replace("T10", "T11"), b"next")
        self.assertFalse(self.run_upload())
        self.assertEqual(self.server.objects[NAME], b"other")
        self.assertIn(NAME.replace("T10", "T11"), self.server.objects, "the other files are sent")
        self.now += 30 * 86400
        self.run_upload()
        self.assertEqual((os.path.exists(self.path), os.path.exists(second)), (True, False))

    def test_file_that_changed_after_the_delivery(self):
        self.run_upload()
        self.write(NAME, b"changed")
        os.utime(self.path, (1, 1))
        self.now += 30 * 86400
        self.assertFalse(self.run_upload())
        self.assertTrue(os.path.exists(self.path))

    def test_links(self):
        os.symlink("/etc/passwd", os.path.join(os.path.dirname(self.path), "link"))
        self.run_upload()
        self.assertEqual(list(self.server.objects), [NAME])


if __name__ == "__main__":
    unittest.main()
