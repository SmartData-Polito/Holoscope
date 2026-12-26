# WordPress honeypot

The honeypot replays the recorded answers of a genuine WordPress site and logs every request. A client with a weak
password reaches the recorded administration of the site and can upload files. The honeypot keeps these files as data.

## Persona

A persona is a site with its own name, title, users, passwords, theme and plugins. `make-persona.sh` installs a genuine
WordPress with these settings in temporary local containers, sends it the requests of `testdata/probes.json` and records
the answers. It also records the pages of the administration, and the styles and scripts that the pages load:

```sh
./make-persona.sh persona.example.json persona/
```

| Setting | Content |
|---|---|
| `host`, `title` | Name and title of the site |
| `users` | Accounts. The first one is the administrator, the others are authors |
| `passwords` | Accepted passwords of the accounts: `{"editor": ["garden2024", "editor123"]}`. Without this setting every login fails |
| `theme`, `theme_version` | Theme of wordpress.org. Default: the theme of the WordPress version |
| `plugins` | Plugins of wordpress.org with their version |
| `ajax` | Answers to AJAX actions of plugins |
| `email` | Address of the administrator |
| `wordpress` | Tag of the WordPress image |

The recorded pages are those of the administrator, so `passwords` should name the first user. Choose the passwords from
lists of common passwords, so that some of the usual login attempts succeed.

The directory has two files: `persona.json` with the settings and `answers.json.gz` with the recorded answers. The inventory
gives it a name in `platform_contents`, and an experiment uses this name in `settings.content`. The cluster stores a persona
in one object of at most 1 MiB. The script therefore limits the answers to 850 kB: it leaves out styles and scripts, first
the large ones that few pages load, and prints their number. The honeypot also reads the personas of earlier releases.

Scanners read the version of a plugin from its `readme.txt`. A persona should contain plugins that scanners look for, in
a vulnerable version. [wpvulnerability.net](https://www.wpvulnerability.net/) lists
the vulnerable versions of a plugin (`https://www.wpvulnerability.net/plugin/NAME/`). The script reports and skips
plugins that wordpress.org has closed.

`ajax` in the settings gives the answer to an AJAX action of a plugin, for exploits that expect one:
`"ajax": {"example_upload": "{\"success\":true}"}`.

A persona contains WordPress files under the GPL and identifies the honeypot. Keep it in the private repository of the
site.

## Behaviour

- The answers contain the host name of the request, so one persona serves any number of addresses.
- A login with a password of the persona succeeds, on the login page and through XML-RPC. Known and unknown users get
  different messages for a failed login, as in WordPress.
- XML-RPC `system.multicall` and REST `batch/v1` return one result for each call, up to 500 and 25 results. After a failed
  login in a `system.multicall` its later logins fail, as in WordPress.
- For an installed plugin, `readme.txt` is the recorded one and any `.php` returns an empty page, as most plugins do
  when called directly. Other files and plugins return the 404 page.
- Malformed requests get the error page of Apache. HTTPS uses a self-signed certificate.

### Administration

A login returns the cookies of WordPress. They have the name of the user, the end of the session (2 days, or 14 with
"Remember Me") and a signature with a random key of the process, so a restart of the honeypot ends all sessions. Each
session has its own nonces in the pages, and the honeypot accepts a request with any nonce.

| Request of a session | Answer |
|---|---|
| Pages of the menu, editors of themes and plugins | Recorded page |
| Upload of a plugin or a theme | Page of WordPress for a success, an archive without a plugin or theme, a broken archive, another type of file, an empty file or one above 8 MiB |
| Activation of an installed or uploaded plugin, activation of a theme | Redirection to the list with the message of WordPress |
| Changed file in an editor | Success. The page of the editor keeps the recorded content |
| Upload to the media library | Address of the file, for the types that WordPress accepts |
| New user, changed settings, new post | Redirection of WordPress. The lists keep the recorded content |
| Installation of a plugin or a theme by name | Message of WordPress for a name that wordpress.org does not have |

### Files from clients

The honeypot writes these files to the directory `/uploads` under their SHA-256, with or without a login and for any path:

- every file of a multipart request
- the body of a `PUT` request
- the content that the editors save (`newcontent`)
- the base64 content of an XML-RPC upload

The files are data:

- The program starts no process and opens no connection to another host. The image contains only this program.
- An answer never has the content of an uploaded file. The `.php` files of an uploaded plugin or theme return an empty page,
  as those of installed plugins do. Its other files and media return an empty body.
- The honeypot reads the list of files in a ZIP archive, up to 5000 entries and 512 KiB, and the first 8 KiB of up to 20
  files to find the name of a plugin or a theme.
- It remembers the paths of the uploaded files, up to 20000, until it restarts.

The directory holds up to 24 MiB and 1000 files. A larger file, or one that finds the directory full, stays outside it and
has `kept: false` in the event. The client then gets the message of WordPress for this case. The sensor collects the
directory, see [Logs and captured files](../../docs/design.md#logs-and-captured-files).

## Log

One JSON object for each request, on standard output.

| Field | Content |
|---|---|
| `@timestamp`, `session`, `sequence` | Time, connection, position in the connection |
| `source_ip`, `source_port`, `tls`, `tls_sni` | Client |
| `method`, `target`, `http_version`, `headers` | Request as sent, with the headers in their order |
| `head_base64` | Complete head, for malformed requests |
| `body` or `body_base64`, `body_bytes`, `body_sha256`, `body_truncated` | Body of the request. The honeypot reads up to 16 MiB and stores up to 256 KiB |
| `answer`, `status` | Name and status of the recorded answer |
| `username`, `password`, `plugin`, `action` | Extracted from login, XML-RPC, plugin paths, AJAX and pages of the administration |
| `login` | `accepted` or `refused`, for a request with a user and a password |
| `user` | Account of the session that sent the request |
| `files` | Files in the body: `field` of the form, `name` as sent, `bytes`, `sha256`, `kept`, and `truncated` for a request that ended early |

## Limits

256 connections, 32 for each client address, 100 requests for each connection, 32 KiB of headers, 16 MiB of bodies in
memory for all connections, 500 results for one `system.multicall`, 60 s for each request. Each connection has a send
buffer of 64 KiB for the answers that its client has not read. A connection that the honeypot has closed keeps the
content of that buffer in the system until its client leaves. The honeypot holds 64 KiB of requests that a client sends
during an answer, and disconnects a client that sends more while it reads no answer. The receive buffer of a connection
has 64 KiB.

The table shows the memory under gVisor with the persona of the example, the memory of the sandbox and the uploaded files
included. The clients have 40 addresses and send without a pause, one test after the other.

| Test | Highest memory |
|---|---|
| Idle | 36 MiB |
| 256 uploads of a plugin with 4000 files | 208 MiB |
| 1000 incomplete uploads of 250 KiB, repeated three times | 319 MiB |
| 256 XML-RPC uploads of 1 MiB, repeated three times | 332 MiB |
| 256 requests of `system.multicall` with 500 logins | 334 MiB |

The memory limit of the container is 384 MiB. At a limit of 256 MiB the kernel ends the honeypot during the incomplete
uploads.

## Tests

```sh
go test ./...
go test -fuzz FuzzExchange -fuzztime 1m .
go test -fuzz FuzzUploads -fuzztime 1m .
python3 testdata/record.py ADDRESS PORT persona/persona.json answers.json        # record a running honeypot
python3 testdata/compare.py persona/answers.json.gz answers.json                # compare it with the genuine site
```

The comparison reports one difference, `admin-expired`: the honeypot accepts a request with a wrong nonce.
