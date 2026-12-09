# Regulatory mapping (India) — ENFORIX 0.1.0

**Read this first.** ENFORIX is not approved or certified by RBI, CERT-In, MeitY or any authority. This table
shows which ENFORIX controls and checks produce evidence relevant to a requirement. Meeting a requirement
always also needs the organisation's own policies, people and processes. Clause numbers were checked
against the official texts on 9 Dec 2026 where marked ✔; items marked ◐ are cited at document/topic level
only and must be confirmed against the official PDF before quoting clause numbers to an auditor.

## Sources
| Short name | Official document | Applies to |
|---|---|---|
| RBI-ITGRCA | RBI Master Direction on Information Technology Governance, Risk, Controls and Assurance Practices, RBI/2023-24/107, DoS.CO.CSITEG/SEC.7/31.01.015/2023-24, 7 Nov 2023, effective 1 Apr 2024 ([rbi.org.in](https://www.rbi.org.in/Scripts/NotificationUser.aspx?Id=12562)) | Commercial banks; NBFCs in Top, Upper and Middle layers; CICs; AIFIs. Recovery agencies are third parties of these entities (clause 10, vendor risk) |
| RBI-CSF | RBI Cyber Security Framework in Banks, RBI/2015-16/418, DBS.CO/CSITE/BC.11/33.01.001/2015-16, 2 Jun 2016, Annex 1 baseline controls ([rbi.org.in](https://www.rbi.org.in/Scripts/NotificationUser.aspx?Id=10435)) | Banks |
| CERT-In 2022 | CERT-In Directions under section 70B(6) of the IT Act, 2000, 28 Apr 2022 | All service providers, intermediaries, data centres, body corporates and government organisations |
| DPDP | Digital Personal Data Protection Act, 2023 and DPDP Rules, 2025 (notified Nov 2025; Rule 6 reasonable security safeguards) ([PIB](https://pib.gov.in/PressReleasePage.aspx?PRID=2190655)) | Data fiduciaries and processors; phased commencement — confirm Rule 6 commencement date before relying on it |
| ISO 27001 | ISO/IEC 27001:2022 Annex A (references already printed in ENFORIX reports) | Voluntary standard |

## Mapping
| Requirement theme | Reference | ENFORIX evidence (report / check IDs) | Gap or note |
|---|---|---|---|
| Removable media control | RBI-CSF Annex 1 (removable media) ◐; ISO A.7.10 | USB/SD/CD/MTP rules (Device Control report), ENFX-DEV-* | Machine-wide only; approved-device exceptions by device ID |
| Prevent unauthorised software, remote-access tools | RBI-CSF Annex 1 (unauthorised software) ◐; ISO A.8.19 | App Control rules (Application Security report), ENFX-APP-*; Software Inventory report | Deny-list only, not full allow-listing |
| Patch management, no unsupported software | RBI-ITGRCA cl. 9(d), 13 ✔; ISO A.8.8 | SYS-OS-001/002, SYS-PATCH-001/002 | Reports state; does not install patches |
| Anti-malware | RBI-CSF Annex 1 (anti-malware) ◐; ISO A.8.7 | SYS-AV-001/002 | Checks Windows-reported AV; not an AV product |
| Access control, privileged users, MFA | RBI-ITGRCA cl. 19(a)–(c) ✔; DPDP Rule 6(1)(b) ✔; ISO A.5.17, A.8.2 | SYS-ACC-001…005, SYS-RDP-001; ENFORIX administrator role separation | Windows MFA is outside ENFORIX's scope |
| Encryption of data at rest | RBI-ITGRCA cl. 16 ✔; DPDP Rule 6(1)(a) ✔; ISO A.8.24 | SYS-ENC-001 (BitLocker + recovery protector) | Reports state; does not enable BitLocker |
| Audit trails and their monitoring | RBI-ITGRCA cl. 15(a), 15(c) ✔; DPDP Rule 6(1)(c) ✔; ISO A.8.15 | Administrator Audit report; tamper-evident hash-chained log; SYS-LOG-002 | ENFORIX logs its own actions; it is not a SIEM |
| Log retention | CERT-In 2022: 180 days within India ✔; DPDP Rule 6(1)(e): one year ✔ | ENFORIX keeps its local log 365 days by default, on the PC in India | Windows event-log retention is the organisation's setting |
| Clock synchronisation | CERT-In 2022: NIC/NPL NTP or traceable ✔; ISO A.8.17 | SYS-LOG-001 (W32Time running); SYS-LOG-003 (time source is a NIC/NPL server: PASS; other or domain source: REVIEW; unsynchronised: FAIL); trusted clock detects roll-back | Domain-joined PCs show REVIEW: the domain's root source must be confirmed by the customer |
| Data leakage prevention | RBI-CSF Annex 1 (DLP) ◐; DPDP Rule 6(1) ✔; ISO A.8.12 | Cloud storage/file-sharing/webmail blocking (Data Protection report), USB control | No content inspection, clipboard or screen-capture control |
| Internet access control | ISO A.8.23 | Website/category rules, DoH bypass prevention (Internet Security report) | Chrome and Edge only |
| Secure configuration / host firewall | ISO A.8.9, A.8.20 | SYS-FW-001, SYS-HW-001/002 | Firewall assessed, not managed |
| Third-party (vendor) assurance | RBI-ITGRCA cl. 10, 12(g) ✔ | Signed evidence, Consolidator report for the regulated entity's audit of its agency | Evidence supports, does not replace, the RE's vendor assessment |
| Continuity / backups | DPDP Rule 6(1)(d) ✔ | Not covered | Out of scope |
| Incident reporting within 6 hours | CERT-In 2022 ✔ | Security Events report helps reconstruct events | Reporting is the organisation's process |

## What auditors should not be told
- Not "RBI compliant", "CERT-In certified" or "DPDP compliant". Say: "ENFORIX provides technical evidence for the controls listed."
- Bank-specific checklist clause numbers are not in ENFORIX until the bank's checklist is supplied and mapped.
