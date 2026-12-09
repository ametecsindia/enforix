# Requirements traceability (SRS)

Each requirement from the Blueprint (v1.0) and from Ametecs' instructions, where it is implemented, and the
automated test that checks it. **Linux test = logic only.** The "Windows" column stays NO until a named tester
passes it on a real PC (docs/windows-test/).

| # | Requirement | Implementation | Automated test | Windows |
|---|---|---|---|---|
| R01 | Policies validated before anything changes; invalid policy changes nothing | pkg/policy, pkg/engine | TestValidationRejectsBadPolicies, TestInvalidPolicyRejectedWithoutChanges | NO |
| R02 | Audit mode records but never blocks | pkg/engine | TestAuditModeNeverBlocks, TestAuditModeWritesNothing | NO |
| R03 | Every applied setting read back; mismatch rolls back | pkg/engine | TestReadbackMismatchRollsBack, TestProbeDecidesPassOrFail | NO |
| R04 | Never overwrite policy values ENFORIX did not set | pkg/engine | TestNeverOverwriteForeignPolicy | NO |
| R05 | Drift re-applied; expired exceptions restore policy | pkg/engine | TestDriftIsReapplied, TestExceptionExpiryRestoresPolicy | NO |
| R06 | Emergency recovery removes only ENFORIX values; uninstall leaves PC unlocked | pkg/engine, setup_windows.go teardown | TestRecoveryRemovesOnlyOurValuesAndRollback | NO |
| R07 | Device control: approved device beats category block; display names never identify devices | pkg/policy | TestSpecificApprovedDeviceBeatsCategoryBlock, TestDisplayNameNeverIdentifiesDevice | NO |
| R08 | Application control (App Control for Business / restrictions) | pkg/engine/appcontrol | TestAppControlRulesAndDeploy, TestAppRestrictions | NO |
| R09 | Web control by domain incl. subdomains; Google Meet etc. unaffected | pkg/policy | TestWebSubdomainsAndMeetUnaffected | NO |
| R10 | Mandatory rules beat exceptions; temporary exceptions expire | pkg/policy | TestMandatoryBeatsException, TestTemporaryExceptionExpires | NO |
| R11 | Tamper-evident local log (hash chain, signed checkpoints, clock rollback detected) | pkg/store | TestChainDetectsTampering, TestPruneKeepsChainVerifiable, TestTrustedClockIgnoresRollback | NO |
| R12 | Windows posture assessment; missing data never shown as PASS | pkg/posture | TestAssessFixture, TestMissingDataNeverPasses, TestOSLifecycle | NO |
| R13 | 14 audit report types, client logo + name on top, "Powered by ENFORIX" footer | pkg/report, pkg/agent/reports.go | TestEndToEnd (all kinds, logo) | NO |
| R14 | Signed evidence; Audit Consolidator rejects tampered or focused reports | pkg/evidence, pkg/consolidator | TestConsolidate, TestEndToEnd | n/a (runs anywhere) |
| R15 | Device identity: TPM when available, DPAPI fallback, never silently switches | pkg/devkey | TestCNGConversions, TestSoftwareFallbackStable | NO |
| R16 | Licence: signed, bound to PC, grace 15 days, expiry reported, no downgrade | pkg/licence, pkg/agent | TestVerifyAndClassify, TestLicenceImportRules | NO |
| R17 | Licence server: seat limits under concurrency, release/transfer, offline, unpaid | server/licensing | TestConcurrentSeatAllocation, TestLifecycle, TestOfflineAndUnpaid | n/a (server) |
| R18 | 3-day trial, one per PC (hashed hardware ID) and per customer | server/licensing, pkg/hwid | TestTrial, TestDerive, TestParseSMBIOS | NO |
| R19 | Licence Manager receives machine details only; employee/asset data stays local | pkg/agent (activation request) | none yet (code review: request struct has no asset fields) | NO |
| R20 | ENFORIX administrator separate from Windows; others read-only; lockout; recovery key then e-mail code | pkg/agent/admin.go | TestAdminAccount | NO |
| R21 | Uninstall only when ENFORIX admin authorises (15 min, single use) or with recovery key | pkg/agent/uninstall.go, MSI EnfxAuthUninstall | TestUninstallAllowed, TestAdminAccount | NO |
| R22 | Installation certificate PDF, never containing password or recovery key | pkg/agent/certificate.go | by construction: `report.Installation` has no password or recovery-key field (only `RecoveryKeyCreated bool`) | NO |
| R23 | Signed updates: manifest signature, SHA-256 + size pinned, no downgrade | pkg/update | TestManifest, TestSignedUpdate | NO |
| R24 | Central: staff sign-in with TOTP MFA | server/central | TestCentralSignInAndLicences, TestTOTP | n/a (server) |
| R25 | Portal: verified sign-up, one org per domain, GST (CGST/SGST vs IGST), sandbox payment via signed webhook, idempotent, tenant isolation | server/portal, server/licensing/gst | TestPortalFlow, TestQuoteGST, TestComputeGST, TestGSTIN | n/a (server) |
| R26 | Support diagnostics contain no personal data | pkg/diag, pkg/agent/diagnostics.go | TestScrubAndBundle | NO |
| R27 | No surveillance features (screenshots, keylogging, webcam, browsing history, etc.) | absence; reviewed in SECURITY-REVIEW.md | code review only | n/a |

Gaps with no automated test yet: R19, MSI custom actions (only Windows can run them), WebView2 host, named-pipe
caller identification, Windows event log writes. These are covered by the manual Windows checklist.
