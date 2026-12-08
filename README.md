<p align="left"><img src="assets/brand/ENFORIX_Logo.png" width="140" alt="ENFORIX by AMETECS"></p>

# ENFORIX by AMETECS

Standalone endpoint security, policy enforcement and compliance for Windows.
**Enforce. Protect. Comply.** — Ametecs India Private Limited — https://enforix.in

Start with **[STATUS.md](STATUS.md)** (feature matrix and next actions).

```
cmd/enforix-service       Windows Security Service (LocalSystem)
cmd/enforixctl            admin CLI (same IPC as the desktop UI)
cmd/enforix-consolidator  offline multi-PC audit consolidation
cmd/licence-manager       Ametecs-hosted licence API
cmd/enfx-keytool          signing key generation
pkg/…                     security core (policy, engine, store, licence, posture, reports)
server/licensing          Licence Manager handlers + PostgreSQL schema
docs/                     architecture, threat model, licensing, keys, Windows test guide, test report
deployment/               draft server deployment (not deployed)
```

Build and test:

```sh
go test ./...                                   # PostgreSQL tests need ENFX_TEST_PG=postgres://…
GOOS=windows GOARCH=amd64 go build -o dist/ ./cmd/enforix-service ./cmd/enforixctl ./cmd/enforix-consolidator
```

ENFORIX contains no screenshot, screen recording, keylogging, webcam/microphone capture,
browsing-history, clipboard-content or productivity-monitoring code, and uploads no security logs.
