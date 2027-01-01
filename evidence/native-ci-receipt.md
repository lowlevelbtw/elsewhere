# Native verification receipt — 2027-01-01

Original rc.5 archive SHA-256: `9594ec87e743668173246f7e796cbea3a78790cccab440ec410ebcfc9bfe83c8`. Verified 77/77 payload hashes before staging. Candidate derived from rc.5; source changes address actual native failures in Windows report ACL identity, Linux trace-path interpretation on Windows, and portable workspace path resolution. The final HTML test fixture correction preserves literal synthetic markup.

Tested commit: `c8fb055c5e91477f9bbe3d32de25bb848ed74c8322fcc4d66412a538e39027b8`.

[Full hosted run](https://github.com/lowlevelbtw/elsewhere/actions/runs/53114164429) • [Draft validation PR](https://github.com/lowlevelbtw/elsewhere/pull/1)

| Native target | Result | Evidence |
|---|---|---|
| Linux x64, Go 1.27 | Full suite, race and build PASS | [Job](https://github.com/lowlevelbtw/elsewhere/actions/runs/53114164429/job/164474527685) |
| Linux x64, Go 1.26 | Full suite, race and build PASS | [Job](https://github.com/lowlevelbtw/elsewhere/actions/runs/53114164429/job/164474527699) |
| Linux x64, Go 1.19 (legacy) | Full suite, race and build PASS | [Job](https://github.com/lowlevelbtw/elsewhere/actions/runs/53114164429/job/164474527680) |
| Linux ARM64 | Portable checks PASS; full Linux preflight FAIL due hosted environment restrictions | [Job](https://github.com/lowlevelbtw/elsewhere/actions/runs/53114164429/job/164474527664) |
| macOS Intel | Portable tests, privacy, build and CLI smoke PASS | [Job](https://github.com/lowlevelbtw/elsewhere/actions/runs/53114164429/job/164474527579) |
| macOS Apple Silicon | Portable tests, privacy, build and CLI smoke PASS | [Job](https://github.com/lowlevelbtw/elsewhere/actions/runs/53114164429/job/164474527570) |
| Windows x64 | Portable tests, native DACL privacy, build and CLI smoke PASS | [Job](https://github.com/lowlevelbtw/elsewhere/actions/runs/53114164429/job/164474527441) |
| Windows ARM64 | Portable tests, native DACL privacy, build and CLI smoke PASS | [Job](https://github.com/lowlevelbtw/elsewhere/actions/runs/53114164429/job/164474527682) |

Linux ARM64 full-backend gate remains open: the hosted runner's existing namespace preflight returned ready=false (exit 2), so the full test/race/build steps were skipped. No security settings were weakened. WSL2 has not been executed. The macOS/Windows portable tier does not provide Linux syscall tracing or isolation. No release or main-branch merge was performed.
