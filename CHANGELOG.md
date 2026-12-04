# Changelog

## 0.3.0

- Added more lenient-parser bypass origins (underscore, vertical tab and fragment-injected
  variants) to catch servers whose origin parser is permissive.

## 0.2.0

- Added an OPTIONS preflight probe that reads credentials and allow-methods, so a
  credentialed misconfiguration surfaced only on preflight is no longer downgraded.
- Fixed the suffix bypass origin, which previously glued the whole host to the attacker
  label and produced an origin that did not actually trip an endsWith check.
- Added TLS-downgrade (the site's own http origin), port-only, unescaped-dot regex,
  trailing-dot and lenient-parser origin probes.
- Added passive detection of a reflected unrelated third-party origin.
- Reported allow-methods on findings and refined per-class severity.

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
