# Contributing to ELSEWHERE

## Development Prerequisites
- Linux x86_64 with unprivileged user namespaces enabled
- Go 1.19+ (standard library only; keep `go.mod` dependency-free unless approved)
- `strace` 5.10+ (tested on 6.1) supporting `-ff -yy`
- `bubblewrap` (`bwrap`) 0.8+
- `git` (optional, for tracked/untracked project file classification)

## Verification Before Opening a PR
Run the full local verification suite:
```bash
go vet ./...
go test -v ./...
go test -race ./...
go build ./cmd/elsewhere
```

## Coding Standards
- Always pass command arguments to `os/exec.Command` as explicit arrays; never construct shell strings.
- Never claim `ENOENT` or `EACCES` for `ro_bind_empty_file` masking; label intervention semantics accurately.
- Never report skipped tests as passed.
- Preserve host files untouched; compare SHA-256 digests before and after every masking experiment.
