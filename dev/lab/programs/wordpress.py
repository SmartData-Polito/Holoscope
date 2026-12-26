#!/usr/bin/env python3
"""Log in to the WordPress honeypot, upload a plugin and request its files. Print one JSON object with the observations.

Usage: wordpress.py ADDRESS SOURCE USER PASSWORD
"""
import hashlib, http.client, io, json, sys, urllib.parse, zipfile

address, source, user, password = sys.argv[1:]
SCRIPT = "<?php\n/*\nPlugin Name: Lab Tool\n*/\necho 'canary of the lab';\n"
cookies, out = "", {}


def ask(method, path, body=None, kind=None):
    c = http.client.HTTPConnection(address, 80, timeout=10, source_address=(source, 0))
    c.request(method, path, body, {"Cookie": cookies, **({"Content-Type": kind} if kind else {})})
    answer = c.getresponse()
    return answer, answer.read().decode("utf-8", "replace")


def login(word):
    return ask("POST", "/wp-login.php", urllib.parse.urlencode({"log": user, "pwd": word}), "application/x-www-form-urlencoded")[0]


data = io.BytesIO()
with zipfile.ZipFile(data, "w") as z:
    z.writestr("lab-tool/lab-tool.php", SCRIPT)
    z.writestr("lab-tool/note.txt", "canary of the lab")
archive = data.getvalue()
out["sha256"] = hashlib.sha256(archive).hexdigest()
out["refused"] = login("no-" + password).status
answer = login(password)
out["login"] = [answer.status, answer.getheader("Location")]
cookies = "; ".join(v.split(";")[0] for k, v in answer.getheaders() if k.lower() == "set-cookie")
answer, text = ask("GET", "/wp-admin/plugin-install.php?tab=upload")
out["form"] = [answer.status, 'name="pluginzip"' in text]
body = (b'--lab\r\nContent-Disposition: form-data; name="pluginzip"; filename="lab-tool.zip"\r\nContent-Type: application/zip\r\n\r\n' + archive
        + b"\r\n--lab--\r\n")
answer, text = ask("POST", "/wp-admin/update.php?action=upload-plugin", body, "multipart/form-data; boundary=lab")
out["upload"] = [answer.status, "Plugin installed successfully." in text]
for name in ("lab-tool.php", "note.txt", "absent.php"):
    answer, text = ask("GET", f"/wp-content/plugins/lab-tool/{name}")
    out[name] = [answer.status, "canary" in text]
print(json.dumps(out))
