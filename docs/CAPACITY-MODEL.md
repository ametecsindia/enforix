# Capacity and cost model (1,000 to 100,000 PCs)

Estimates from the code as built (0.1.0), not load-tested. Re-check with a load test before signing a
contract above 20,000 PCs. No cloud prices are quoted here: multiply the resource lines by the provider's
current rate card on the day.

## What each PC sends to Ametecs

| Traffic | When | Size (approx.) |
|---|---|---|
| Activation | once per install | ~2 KB request + ~2 KB signed licence |
| Licence refresh | every 7 days + 0–72 h random jitter (`server/licensing/server.go`); local check every 6–12 h makes **no** network call until due | ~2 KB + ~2 KB |
| Admin reset e-mail | on request only, max 3 per PC per hour | ~2 KB + one e-mail |
| Software update | once per release: signed manifest + MSI | ~1 KB + **13.5 MB** |
| Logs, reports, employee data | **never** (stay on the PC) | 0 |

## Load by fleet size

Refresh rate = PCs ÷ 8.5 days (mean interval).

| PCs | Refreshes/day | Avg req/s | Peak req/s (×20, office-hours burst) | Licence traffic/month | One release (MSI) |
|---|---|---|---|---|---|
| 1,000 | ~120 | 0.001 | 0.03 | ~15 MB | 13.5 GB |
| 10,000 | ~1,200 | 0.014 | 0.3 | ~150 MB | 135 GB |
| 50,000 | ~5,900 | 0.07 | 1.4 | ~750 MB | 675 GB |
| 100,000 | ~11,800 | 0.14 | 2.8 | ~1.5 GB | 1.35 TB |

Each refresh is one Ed25519 verify, one sign and two or three indexed PostgreSQL statements: well under 10 ms
of CPU. The licence API is not the bottleneck at any of these sizes. **The MSI download is.**

## Database size

Per PC: one `activations` row plus `audit_log` entries (activation, refresh, release) — budget ~1 KB/PC/year
for refresh audit rows. 100,000 PCs ≈ 100 MB/year plus indexes. Customers, orders, invoices, tickets are
per customer, not per PC, and are negligible.

## Recommended sizing

| Fleet | Licence Manager + Central + Portal | PostgreSQL | MSI / updates |
|---|---|---|---|
| up to 10,000 | 1 VM, 2 vCPU, 4 GB RAM, 40 GB SSD (app and DB together) | same VM, daily encrypted backup off-site | served from the same VM is acceptable |
| 10,000–50,000 | 1 VM, 2 vCPU, 4 GB | separate managed PostgreSQL, 2 vCPU, 4 GB, PITR on | object storage + CDN |
| 50,000–100,000 | 2 VMs behind a load balancer (sessions are in PostgreSQL; the per-IP and reset-mail rate limits are in memory today, so move them to PostgreSQL first or use sticky routing) | managed PostgreSQL with standby replica | object storage + CDN, staged rollout (10% per day) |

All in an India region (CERT-In log retention in India; DPDP).

## Cost lines to price

1. Compute: VMs above, 24×7.
2. Managed PostgreSQL + backup storage (100 MB/year data; backups dominate).
3. Egress: 13.5 MB × PCs per release. At 100k PCs and 4 releases/year ≈ 5.4 TB/year. Use a CDN or ask
   large customers to host the MSI internally (offline update folder is supported) to cut this.
4. TLS certificates (free via ACME), DNS, e-mail (Google Workspace sender already owned by Ametecs).
5. Code-signing certificate (annual) and HSM/token for it.
6. Payment gateway fees (percentage of each order; not infrastructure).

## Revenue check

At ₹1,500 per PC per year, 1,000 PCs = ₹15 lakh/year before GST. Infrastructure in the first row of the
sizing table is a small fraction of that; support staff, not servers, will be the main running cost.
