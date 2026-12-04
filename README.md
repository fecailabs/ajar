# ajar

A fast, dependency-free CORS misconfiguration scanner. ajar sends a battery of crafted
`Origin` headers and analyses the `Access-Control-Allow-Origin` and
`Access-Control-Allow-Credentials` responses to decide whether a site can be read
cross-origin by an attacker.

## Features

- Origin-reflection detection with probes that reveal the common server-side validation
  mistakes:
  - an arbitrary attacker origin (and an insecure `http://` variant),
  - the `null` origin (reachable from sandboxed iframes and `data:` documents),
  - the site's own `http://` origin (TLS-downgrade trust) and a port-only variant,
  - host-derived bypasses: `host.attacker` (prefix), an `endsWith`-matching suffix,
    `sub.host` (any-subdomain), an unescaped-dot regex variant, a trailing-dot host and a
    lenient-parser variant.
- An OPTIONS preflight probe that reads `Access-Control-Allow-Credentials` and
  `Access-Control-Allow-Methods`, so a credentialed misconfiguration that only appears on
  preflight is still graded critical.
- Passive detection of a reflected unrelated third-party origin.
- Severity grading from the reflected origin class and whether credentials are allowed: a
  reflected attacker origin with credentials is critical, without credentials high, an
  any-subdomain reflection is medium, and a bare wildcard is informational.
- Targets from arguments, a list file (`-l`) or standard input.
- Repeatable headers, cookies, proxy, insecure TLS and concurrency.
- Human-readable and JSON output.
- A single static binary with no third-party dependencies.

## Install

```bash
go install github.com/fecailabs/ajar@latest
```

Or build from source:

```bash
git clone https://github.com/fecailabs/ajar
cd ajar
go build -o ajar .
```

## Usage

```bash
ajar https://api.target.example/account
```

From a list or a pipeline:

```bash
ajar -l urls.txt
cat urls.txt | ajar -json
```

### Options

| Flag | Description |
| --- | --- |
| `-l` | File with one URL per line |
| `-H` | Custom header, repeatable |
| `-b` | Cookie header |
| `-c` | Concurrent requests (default 30) |
| `-t` | Per-request timeout in seconds (default 10) |
| `-k` | Skip TLS certificate verification |
| `-proxy` | HTTP or SOCKS proxy URL |
| `-a` | User-Agent |
| `-json` | Write results as JSON |
| `-o` | Write output to a file |
| `-nc` | Disable coloured output |
| `-q` | Suppress the banner |
| `-version` | Print the version and exit |

## Scope

ajar is for authorised security testing and research. Only test applications you own or are
explicitly permitted to assess.

## License

MIT, see [LICENSE](LICENSE).
