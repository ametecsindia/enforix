# Release checklist

One release = one clean commit, built once, signed once, published once. Production steps need Ejaz's written approval.

| # | Step | Command / evidence |
|---|---|---|
| R1 | Tree is clean and pushed; tag created | `git status` empty; `git tag v<ver>`; binaries show `vcs.modified=false` in `go version -m` |
| R2 | Full test suite passes, race detector clean | `ENFX_TEST_PG=... go test -race -p 1 ./...` |
| R3 | `go vet ./...` and `govulncheck ./...` clean (or findings accepted in writing) | output attached |
| R4 | Windows binaries built with `-trimpath`, version stamped | see WINDOWS-BUILD-AND-TEST.md |
| R5 | SBOM regenerated from those binaries | `python3 scripts/sbom.py docs dist/windows-amd64/*.exe /tmp/lm` (docs/SBOM.md) |
| R6 | MSI built | `bash packaging/msi/build.sh <ver> dist/windows-amd64` |
| R7 | **Approval:** production code-signing ([CODE-SIGNING.md](CODE-SIGNING.md)) | `release-sign` workflow (SSL.com eSigner); `SIGNED=1 packaging/handover/build.sh` (runs `packaging/sign/check.sh`) |
| R8 | Windows test matrix passed on real machines: Win11, Win10 22H2, Win10 LTSC 2021; Pro / Ent / Edu | windows-test/checklist results, signed by tester |
| R9 | Upgrade from previous version keeps policies, admin and licence | tester sign-off |
| R10 | Uninstall gate works (refused without key; allowed with authorisation / recovery key) | tester sign-off |
| R11 | Signed update manifest created with the production update key (key ceremony: two people, offline key) | `enfx-keytool` output, manifest hash |
| R12 | SHA-256 of MSI recorded in release notes | `sha256sum` |
| R13 | **Approval:** publish MSI to the portal (`ENFX_PORTAL_MSI`) and the update manifest | change record |
| R14 | Website / release notes updated | **Approval** before publishing enforix.in |
| R15 | Rollback ready: previous MSI and manifest kept | SERVER-DEPLOYMENT.md, rollback section |

Never: dev keys in a customer build, sandbox payments on production, a PASS without a Windows tester's name.
