# Contributing

Contributions are welcome. Please open an issue to discuss significant changes before
sending a pull request.

## Development

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
```

`gofmt -l .` must print nothing and `go vet ./...` must pass before a pull request.

## Structure

- `internal/cli` parses flags, files, standard input and targets.
- `internal/httpx` sends a GET with a chosen Origin and returns the response headers.
- `internal/probe` derives the attacker, null and host-based origin probes.
- `internal/scan` evaluates the Access-Control-Allow-Origin and credentials reflection into
  a severity.
- `internal/output` renders human-readable and JSON findings.

Add an origin bypass probe in `internal/probe` and cover its evaluation in `internal/scan`
with a test.

## Scope

ajar is for authorised security testing and research. Only test applications you own or are
explicitly permitted to assess.
