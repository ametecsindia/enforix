# Testing & QA report

## Windows CI, 2026-12-09 ~09:50 IST (GitHub Actions, windows-latest = Windows Server 2025)
Workflow `.github/workflows/windows.yml`, script `packaging/ci/windows-smoke.ps1`, run
https://github.com/ametecsindia/enforix/actions/runs/48227083391. **All checks PASS**: 57 Go tests on Linux (race,
PostgreSQL) and the Go suite on real Windows; then on the Windows VM: silent MSI install with ENFORIX admin; service as
LocalSystem; named-pipe IPC; data-folder ACL; Windows admin without ENFORIX sign-in refused; diagnostics zip free of PC
and user names; posture assessment; PDF reports; evaluation licence picked up from `enforix-licence.json` next to the MSI;
Banking Recovery Agency template in enforce mode writes RemovableStorageDevices Deny_Read/Deny_Write and Chrome + Edge
URLBlocklist (82 entries) + DnsOverHttpsMode=off; readback; foreign change reported as REVIEW and not overwritten;
deleted value reported as FAIL and restored at service start; App Control (WDAC) audit policy deployed via CiTool;
rollback removes all values; 1-minute exception expires across a service restart; policy export/import round trip;
tampered policy refused; Audit Consolidator rejects tampered evidence; desktop app (WebView2) opens and renders;
unauthorised uninstall refused (1603, event 20); authorised uninstall with REMOVEDATA=1 leaves no service, files,
registry keys, policy values or App Control policy.

Bugs found by this CI and fixed: update public key missing from Git (clean checkout could not build the service);
REMOVEDATA=1 left ProgramData\ENFORIX (service still held the database); uninstall left empty policy keys (fixed
after the 824033a handover build).

**Not covered:** Windows 10/11 client editions, a real USB device (USB results stay NOT VERIFIED), real browser
blocking, the setup wizard and UI flows, signed binaries. CI builds trust an extra throwaway per-run licence key.

## Update 2026-12-09 ~07:00 IST
**56 tests passed, 0 failed**, race detector on, `go vet` clean. Added: reset code expiry and the
5-wrong-tries limit, lockout backoff (attempts while locked are not counted), uninstall gate end to end
(Windows admin and standard user refused, signed-in ENFORIX admin authorises once, recovery key works,
rotated key refused), licence import rules (other PC, unknown issuer, employee, downgrade refused;
expired licence reported as FAIL with a limitation). Windows test matrix still **NOT RUN**.

## Update 2026-12-09 ~06:30 IST
Same command, same container: **54 tests passed, 0 failed**, race detector on. New since Milestone 1:
admin account and recovery (e2e), signed updates (e2e + pkg/update), Central sign-in/MFA/licences,
Customer Portal (sign-up, verification limits, domain claim, trial zip, CGST/SGST and IGST, sandbox
payment via signed webhook, replay idempotency, invoices, tenant isolation, tickets), all 14 report
types and the Consolidator rejecting focused reports. Windows test matrix still **NOT RUN**.

## Milestone 1

Executed 2026-12-09 (IST) in a Linux container (Go 1.26 toolchain, PostgreSQL 16.x local), command:

    ENFX_TEST_PG=postgres://postgres@localhost:5433/enforix_test go test -race -count=1 -p 1 -v ./...

Result: **38 tests passed, 0 failed, 0 skipped**, with the Go race detector on.
Additionally: `go vet ./...` clean for linux and `GOOS=windows`; Windows x64 executables built
(`enforix-service.exe`, `enforixctl.exe`, `enforix-consolidator.exe`); licence-manager binary smoke-tested
(health check, admin auth rejection, customer creation).

**Not executed:** any test on Windows. The Windows test matrix (W-01…W-21 in
WINDOWS-BUILD-AND-TEST.md) is **NOT RUN**. Registry effects were verified against an in-memory
registry only; Windows behaviour is unverified.

## What the tests cover

| Area | Tests (package) | Key assertions |
|---|---|---|
| Signing | sign | tamper, type-confusion, untrusted key rejected; ECDSA self-signed; multi-key PEM |
| Policy engine | policy | 8 templates valid; specific approved device beats category block; empty target never matches; subdomain matching without suffix confusion; meet.google.com never blocked by templates; exception expiry; mandatory beats exception; audit mode never blocks; validation & conflict detection; user scope |
| Enforcement engine | engine | banking template writes expected values; no PASS without functional evidence; probe decides PASS/FAIL; foreign GPO values never overwritten (REVIEW); readback mismatch → rollback; invalid policy → no change; exception expiry restores policy and is logged; drift repaired; rollback; recovery removes only ENFORIX values; audit mode writes nothing |
| Local store | store | hash chain detects edit and deletion; prune keeps chain verifiable; clock rollback ignored |
| Licence client | licence | active/expiring/grace/expired/not-yet-valid; other device and forged issuer rejected; expiry feature gates; state transitions; device request tamper |
| Licence Manager (PostgreSQL) | server/licensing | 40 concurrent activations for 10 seats → exactly 10 succeed; idempotent retry; wrong code; renewal picked up by refresh; replay rejected; foreign device refresh rejected; release frees seat; released licence cannot refresh; revoke needs reason; invalid transition; offline activation with old request; stale online request rejected; offline endpoint requires auth; unpaid → 402; GSTIN checksum; GST CGST/SGST/IGST |
| Posture | posture | fixture classification of 17 checks; missing data never PASS; Windows 11 lifecycle by edition |
| Consolidator | consolidator | compliant, needs-attention, duplicate superseded, stale, other org, forged-issuer unlicensed, tampered/junk invalid, missing from inventory; PDF and CSV produced |
| End-to-end | tests/e2e | employee/auditor denied admin commands; no policy without licence; online + offline activation; seat exhaustion; audit→enforce; temporary exception recorded with caller identity; report PDF + signed evidence; policy export/import same org, refused cross-org and tampered; consolidation; rollback; recovery; releasing licence keeps protection; audit trail contains all admin events |

## Raw result lines

```
--- PASS: TestConsolidate (2.88s)
PASS
ok  	enforix.in/enforix/pkg/consolidator	3.912s
--- PASS: TestApplyBankingTemplate (0.07s)
--- PASS: TestProbeDecidesPassOrFail (0.10s)
--- PASS: TestNeverOverwriteForeignPolicy (0.05s)
--- PASS: TestReadbackMismatchRollsBack (0.05s)
--- PASS: TestInvalidPolicyRejectedWithoutChanges (0.03s)
--- PASS: TestExceptionExpiryRestoresPolicy (2.18s)
--- PASS: TestDriftIsReapplied (0.06s)
--- PASS: TestRecoveryRemovesOnlyOurValuesAndRollback (0.13s)
--- PASS: TestAuditModeWritesNothing (0.05s)
PASS
ok  	enforix.in/enforix/pkg/engine	3.751s
--- PASS: TestVerifyAndClassify (0.01s)
--- PASS: TestTransitions (0.00s)
--- PASS: TestDeviceRequestIdentity (0.00s)
PASS
ok  	enforix.in/enforix/pkg/licence	1.022s
--- PASS: TestTemplatesValid (0.00s)
--- PASS: TestSpecificApprovedDeviceBeatsCategoryBlock (0.00s)
--- PASS: TestDisplayNameNeverIdentifiesDevice (0.00s)
--- PASS: TestWebSubdomainsAndMeetUnaffected (0.00s)
--- PASS: TestTemporaryExceptionExpires (0.00s)
--- PASS: TestMandatoryBeatsException (0.00s)
--- PASS: TestAuditModeNeverBlocks (0.00s)
--- PASS: TestValidationRejectsBadPolicies (0.00s)
--- PASS: TestCompileExpandsCategories (0.00s)
--- PASS: TestUserScopedRule (0.00s)
PASS
ok  	enforix.in/enforix/pkg/policy	1.019s
--- PASS: TestAssessFixture (0.00s)
--- PASS: TestMissingDataNeverPasses (0.00s)
--- PASS: TestOSLifecycle (0.00s)
PASS
ok  	enforix.in/enforix/pkg/posture	1.025s
--- PASS: TestEd25519RoundTripAndTamper (0.01s)
--- PASS: TestECDSASelfSigned (0.00s)
--- PASS: TestPEMRoundTrip (0.00s)
PASS
ok  	enforix.in/enforix/pkg/sign	1.021s
--- PASS: TestChainDetectsTampering (0.05s)
--- PASS: TestPruneKeepsChainVerifiable (0.03s)
--- PASS: TestTrustedClockIgnoresRollback (0.02s)
PASS
ok  	enforix.in/enforix/pkg/store	1.113s
--- PASS: TestGSTIN (0.00s)
--- PASS: TestComputeGST (0.00s)
--- PASS: TestConcurrentSeatAllocation (0.17s)
--- PASS: TestLifecycle (0.11s)
--- PASS: TestOfflineAndUnpaid (0.05s)
PASS
ok  	enforix.in/enforix/server/licensing	1.355s
--- PASS: TestEndToEnd (9.08s)
PASS
ok  	enforix.in/enforix/tests/e2e	10.130s
```
