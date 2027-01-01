# Launch Materials — DRAFT (DO NOT PUBLISH WITHOUT OWNER APPROVAL)

> **Release Gate:** All community posts, GitHub releases, and social announcements are held pending owner approval and final naming decision (`DEF-001`).

## 1. 15-Second Real Demo Script
```bash
go build -o /tmp/elsewhere ./cmd/elsewhere
/tmp/elsewhere doctor

# 1. Audit (observe-only, no masking reruns) -> exit 0
/tmp/elsewhere audit --root ./testdata/fixtures -- /bin/sh ./demo_workload.sh

# 2. Verify required file (passes unmasked, fails under verified 0-byte mask) -> exit 1
/tmp/elsewhere verify --root ./testdata/fixtures \
  --candidate ./testdata/fixtures/required_config.txt \
  --confirm-rerun \
  -- /bin/sh ./demo_workload.sh

# 3. Verify optional cache (no behavioral change observed) -> exit 0
/tmp/elsewhere verify --root ./testdata/fixtures \
  --candidate ./testdata/fixtures/optional_cache.txt \
  --confirm-rerun \
  -- /bin/sh ./demo_workload.sh
```

## 2. Draft Show HN / Community Post (For Owner Review Only)
**Title:** Show HN: ELSEWHERE – Prove whether a passing local Linux command hides a file dependency

**Body:**
Passing tests on a developer laptop don't prove portability—commands often silently read untracked config files, home-directory state, or local assets. Tools like ReproZip and `fsatrace` can trace every file a process touches, but hundreds of observed reads (locales, caches, optional dotfiles) don't tell you which ones actually change behavior.

ELSEWHERE is a small, zero-dependency Go CLI for Linux x86_64 that combines:
1. `strace -ff -yy` per-process tracing (`audit` mode, read-only),
2. Git/project/external/system classification (`git ls-files` + explicit system allowlist), and
3. Matched experimental verification (`verify` mode with explicit `--confirm-rerun`): it runs two unmasked baselines (`A1`, `A2`), two masked runs (`B1`, `B2`) using Bubblewrap (`--ro-bind` of an empty read-only file over the candidate), and a restored control (`A3`), verifying the original file's SHA-256 is untouched before and after.

Honest limits for v1.0.0: Linux x86_64 only, user-owned trusted commands only (read-only mounts are not a confidentiality sandbox), and empty-file bind masking tests content sensitivity rather than `ENOENT`.
