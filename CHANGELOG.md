# Changelog

## 0.1.0

Initial release.

- CORS misconfiguration detection via Origin reflection analysis.
- Attacker, insecure-scheme and null origin probes, plus host-derived prefix, suffix,
  startswith and subdomain bypass origins.
- Severity grading from the reflected origin class and the Access-Control-Allow-Credentials
  flag: reflected attacker origin with credentials is critical, without credentials high,
  any-subdomain is medium, wildcard is informational.
- Targets from arguments, a list file or standard input.
- Repeatable headers, cookies, proxy, insecure TLS and concurrency.
- Human-readable and JSON output.
