# WordPress honeypot

The honeypot replays the recorded answers of a genuine WordPress site and logs every request.

## Persona

A persona is a site with its own name, title, users and plugins. `make-persona.sh` installs a genuine WordPress with
these settings in temporary local containers, sends it the requests of `testdata/probes.json` and records the answers:

```sh
./make-persona.sh persona.example.json persona/
```

The directory has two files: `persona.json` with the settings and `answers.json.gz` with the recorded answers. The inventory
gives it a name in `platform_contents`, and an experiment uses this name in `settings.content`.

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
- Every login fails. Known and unknown users get different messages, as in WordPress.
- XML-RPC `system.multicall` and REST `batch/v1` return one result for each call, up to 500 and 25 results.
- For an installed plugin, `readme.txt` is the recorded one and any `.php` returns an empty page, as most plugins do
  when called directly. Other files and plugins return the 404 page.
- Malformed requests get the error page of Apache. HTTPS uses a self-signed certificate.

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
| `username`, `password`, `plugin`, `action` | Extracted from login, XML-RPC, plugin paths and AJAX |

## Limits

256 connections, 32 for each client address, 100 requests for each connection, 32 KiB of headers, 16 MiB of bodies in
memory for all connections, 500 results for one `system.multicall`, 60 s for each request. Each connection has a send
buffer of 64 KiB for the answers that its client has not read. A connection that the honeypot has closed keeps the
content of that buffer in the system until its client leaves. The honeypot holds 64 KiB of requests that a client sends
during an answer, and disconnects a client that sends more while it reads no answer. Under gVisor it uses 40 MB of
memory when idle and 114 MB with 1000 incomplete uploads from 249 addresses.

## Tests

```sh
go test ./...
go test -fuzz FuzzExchange -fuzztime 1m .
python3 testdata/record.py ADDRESS PORT HOST answers.json PLUGIN...        # record a running honeypot
python3 testdata/compare.py <(zcat persona/answers.json.gz) answers.json      # compare it with the genuine site
```
