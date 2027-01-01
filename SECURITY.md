# Security Policy

## Scope and Trust Model
ELSEWHERE is designed strictly for **user-owned, local, trusted commands**. It uses Bubblewrap (`bwrap`) with read-only host mounts (`--ro-bind / /`) to prevent accidental writes and isolate temporary state, **not** to create a confidentiality or hostile-code security boundary.

- Do **not** run untrusted or adversarial repositories under ELSEWHERE.
- Reports redact home paths, project root paths, and common credential patterns, and are written with `0600` permissions.
- Environment variable values and raw stdout are not persisted in v1 reports by default.

## Reporting a Vulnerability
Please report security issues privately to the repository owner (`lowlevelbtw`) rather than opening a public issue. Include reproduction steps, OS/kernel version, `bwrap` version, and `strace` version.
