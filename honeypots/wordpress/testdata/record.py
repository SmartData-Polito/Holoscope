#!/usr/bin/env python3
"""Send the probes of probes.json to a web server and record its answers.

Usage: record.py ADDRESS PORT PERSONA.json OUTPUT.json

PERSONA.json gives the name of the site, the users, the plugins, the theme and the accepted passwords. Text such as
{host} or {user} in probes.json stands for them. The readme.txt of each plugin is recorded as "plugin:NAME".

With a password the script logs in as the first user, and records the pages of the menu of the administration as
"page:PATH" and the styles and scripts that the pages load as "file:PATH". The probes that change the site come last.
"""
import html
import io
import json
import os
import re
import socket
import sys
import urllib.parse
import zipfile

LARGEST = 256 << 10  # bytes of a style, a script or a page of the administration. Larger ones are left out.
UNKNOWN, WRONG = "nobody-here", "not-the-password"
NONCE = r'name="_wpnonce" value="([0-9a-f]+)"'
# Pages of the administration that its menu does not link, or links under another name
PAGES = ["/wp-admin/", "/wp-admin/plugin-install.php?tab=upload", "/wp-admin/theme-install.php", "/wp-admin/theme-install.php?upload",
         "/wp-admin/plugins.php?activate=true", "/wp-admin/plugins.php?deactivate=true", "/wp-admin/users.php?update=add&id=3",
         "/wp-admin/upload.php?mode=list", "/wp-admin/options.php", "/wp-admin/options-general.php?settings-updated=true",
         "/wp-admin/profile.php", "/wp-admin/about.php", "/wp-admin/update-core.php", "/wp-admin/post-new.php"]
SKIPPED = ("customize.php", "site-editor.php")  # they consist of scripts
SCRIPTS = ("index.php", "404.php", "header.php", "footer.php", "functions.php", "single.php", "page.php", "archive.php", "search.php",
           "comments.php", "sidebar.php")


def archive(files):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            z.writestr(name, text)
    return data.getvalue()


FILES = {
    "plugin": lambda: archive({"sample-plugin/sample-plugin.php": "<?php\n/*\nPlugin Name: Sample Plugin\nVersion: 1.0\n*/\n"}),
    "theme": lambda: archive({"sample-theme/style.css": "/*\nTheme Name: Sample Theme\n*/\n", "sample-theme/index.php": "<?php\n"}),
    "other": lambda: archive({"sample-other/readme.txt": "text"}),
    "text": lambda: b"text", "php": lambda: b"<?php\n", "empty": lambda: b"", "large": lambda: b"A" * (9 << 20),
    "gif": lambda: bytes.fromhex("47494638396101000100800000000000ffffff21f90401000000002c00000000010001000002024401003b")}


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


def multipart(fields, file):
    line, out = b"----WebKitFormBoundaryk3qB7YtXn0sVbL2d", b""
    for name, value in fields.items():
        out += b'--%s\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n' % (line, name.encode(), value.encode())
    field, name, content = file
    out += b'--%s\r\nContent-Disposition: form-data; name="%s"; filename="%s"\r\nContent-Type: application/octet-stream\r\n\r\n%s\r\n--%s--\r\n' % (
        line, field.encode(), name.encode(), FILES[content](), line)
    return out, "multipart/form-data; boundary=" + line.decode()


class Site:
    def __init__(self, address, port, persona):
        self.server, self.host = (address, port), persona["host"]
        self.user = persona["users"][0]
        self.password = next(iter(persona.get("passwords", {}).get(self.user, [])), None)
        self.names = {"host": self.host, "user": self.user, "unknown": UNKNOWN, "wrong": WRONG, "password": self.password or "",
                      "theme": persona.get("theme", "")}
        self.cookies, self.pages = {}, {}

    def fill(self, text, **more):
        return re.sub(r"\{(\w+)\}", lambda m: {**self.names, **more}.get(m[1], m[0]), text)

    def ask(self, p):
        """Send a probe and return the answer. The probe of a session has its cookies, and the nonce of the page "form"."""
        found = re.search(p.get("nonce", NONCE), self.page(self.fill(p["form"]))) if "form" in p else None
        nonce = {"nonce": found[1]} if found else {}
        if "raw" in p:
            request = p["raw"].encode("latin-1")
        else:
            body, kind = self.fill(p.get("body", ""), **nonce).encode(), p.get("type")
            if "file" in p:
                body, kind = multipart({k: self.fill(v, **nonce) for k, v in p.get("fields", {}).items()}, p["file"])
            cookies = p.get("cookie") or ("; ".join(f"{k}={v}" for k, v in self.cookies.items()) if p.get("session") else "")
            h = [f"{p['method']} {self.fill(p['path'], **nonce)} HTTP/1.1", f"Host: {self.host}", "User-Agent: Mozilla/5.0", "Accept: */*"]
            h += [f"Cookie: {cookies}"] if cookies else []
            h += [f"Content-Type: {kind}", f"Content-Length: {len(body)}"] if body else []
            request = "\r\n".join(h).encode() + b"\r\n\r\n" + body
        with socket.create_connection(self.server, 60) as s:
            data = b""
            try:
                s.sendall(request)
            except OSError:  # an answer can come before the end of a large request
                pass
            try:
                data = read_answer(s, p.get("method") == "HEAD")
            except OSError:
                pass
        head, _, body = data.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        return {"status": lines[0], "headers": [l.split(": ", 1) for l in lines[1:] if ": " in l], "body": body.decode("utf-8", "replace")}

    def page(self, path):
        if path not in self.pages:
            self.pages[path] = self.ask({"method": "GET", "path": path, "session": True})["body"]
        return self.pages[path]

    def login(self, answer):
        for name, value in answer["headers"]:
            if name.lower() == "set-cookie":
                key, _, value = value.split(";")[0].partition("=")
                self.cookies[key] = value
        return any(name.startswith("wordpress_logged_in") for name in self.cookies)


def links(text, base, host):
    """Return the targets of the links to this site, relative to a page."""
    for found in re.finditer(r"""(?:href|src)=(["'])(.*?)\1""", text):
        url = urllib.parse.urlsplit(urllib.parse.urljoin(f"http://{host}{base}", html.unescape(found[2])))
        if url.netloc == host and "{{" not in found[2]:
            yield url.path + ("?" + url.query if url.query else "")


def administration(site, persona):
    """Record the pages of the menu, the editors and the styles and scripts. Return {name: answer}."""
    result, collected, menu = {}, {}, re.search(r'(?s)<ul id="adminmenu".*?</ul>\s*</div>', site.page("/wp-admin/"))
    pages = PAGES + [t for t in links(menu[0] if menu else "", "/wp-admin/", site.host) if t.startswith("/wp-admin/")]
    themes = dict.fromkeys([persona["theme"]] if persona.get("theme") else [])
    themes.update(dict.fromkeys(re.findall(r'<option value="([\w-]+)"', site.page("/wp-admin/theme-editor.php").partition('id="theme"')[2].partition("</select>")[0])))
    pages += [f"/wp-admin/theme-editor.php?theme={theme}" for theme in themes]
    listed = [t for t in links(site.page("/wp-admin/theme-editor.php"), "/wp-admin/", site.host) if "theme-editor.php?file=" in t]
    pages += [t for t in listed if t.partition("file=")[2].partition("&")[0] in SCRIPTS]
    editor = site.page("/wp-admin/plugin-editor.php").partition('id="plugin"')[2].partition("</select>")[0]
    pages += [f"/wp-admin/plugin-editor.php?plugin={urllib.parse.quote(p, safe='')}" for p in re.findall(r'<option value="([^"]+)"', editor)]
    for path in dict.fromkeys(pages):
        if not any(word in path for word in SKIPPED):
            answer = site.ask({"method": "GET", "path": path, "session": True})
            if len(answer["body"]) <= (LARGEST if "-editor.php" not in path else 2 * LARGEST):
                result[f"page:{path}"] = answer
    outside = [site.ask({"method": "GET", "path": path}) for path in ("/wp-login.php", "/", "/hello-world/")]
    for page in [*outside, *result.values()]:
        for target in links(page["body"], "/", site.host):
            path = target.partition("?")[0]
            name = f"file:{target if path.endswith('.php') else path}"
            if name not in result and (path.endswith((".css", ".js", ".svg")) or re.search(r"/load-(styles|scripts)\.php$", path)):
                collected[name] = target
    for name, target in collected.items():
        answer = site.ask({"method": "GET", "path": target})
        if answer["status"].split()[1:2] == ["200"] and len(answer["body"]) <= LARGEST:
            result[name] = answer
    return result


def main():
    if len(sys.argv) != 5:
        sys.exit(__doc__.strip())
    with open(sys.argv[3], encoding="utf-8") as f:
        persona = json.load(f)
    if not re.fullmatch(r"[A-Za-z0-9.-]+", persona["host"]):
        sys.exit("host: a name of letters, digits, dots and hyphens")
    site = Site(sys.argv[1], int(sys.argv[2]), persona)
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "probes.json"), encoding="utf-8") as f:
        probes = json.load(f)
    plugins = [{"name": f"plugin:{n}", "method": "GET", "path": f"/wp-content/plugins/{n}/readme.txt"} for n in persona.get("plugins", {})]
    outside = [p for p in probes if not p.get("account") and not p.get("session")]
    answers = {p["name"]: site.ask(p) for p in outside + plugins}
    if site.password:
        inside = sorted((p for p in probes if p not in outside), key=lambda p: bool(p.get("late")))
        first = next(p for p in inside if p["name"] == "login-accepted")
        answers["login-accepted"] = site.ask(first)
        if not site.login(answers["login-accepted"]):
            sys.exit("the site refuses the first password of the first user")
        administrator = administration(site, persona)
        for p in inside:
            if p is not first:
                answers[p["name"]] = site.ask(p)
        answers.update(administrator)
    with open(sys.argv[4], "w", encoding="utf-8") as f:
        json.dump(answers, f, indent=1)


if __name__ == "__main__":
    main()
