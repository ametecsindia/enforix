# ENFORIX: what to tell the auditor (honest summary)

**What it is.** ENFORIX 0.1.0 is an endpoint security policy and assessment tool from Ametecs India Private Limited, used here under an evaluation licence. It checks each Windows PC's security settings, can restrict USB storage, applications and websites, and produces signed reports per PC plus a combined report for the office. Reports carry the organisation's own name and logo; "Powered by ENFORIX" appears in the footer.

**What the reports show.**
- **PASS**: ENFORIX read the setting directly from Windows at the time shown, or saw the control working (for example firewall on, Defender real-time protection on, Secure Boot, TPM).
- **FAIL**: the setting was read from Windows and does not meet the check (for example BitLocker off or weak account lockout).
- **REVIEW**: the policy runs in Audit mode (recorded, not blocked), or a person needs to judge it.
- **NOT VERIFIED**: configured but not functionally tested. Never shown as PASS.
- **UNSUPPORTED**: a requested control this build cannot enforce.
- 14 report types: the full Endpoint Security Assessment and focused reports (device, application, internet, data protection, antivirus/Windows security, account security, exceptions, security events, administrator audit, software and hardware inventory, service health, control mapping).
- Every report has a limitations section and the Installation ID of the PC. Each PC also has an Installation Certificate (PC, administrator, assigned user, licence, policy).

**Who can change settings.** Each PC has its own ENFORIX administrator login, separate from Windows. Other users, including Windows administrators, can only view. Changes, exceptions and uninstalling need the ENFORIX administrator, and every change is in the Administrator Audit report.

**Evidence integrity.** Each PC signs its reports with its own device key, so the `.enfxevidence` file is tamper-evident. The local event log is hash-chained. The Consolidator checks every signature and licence before counting a PC, accepts only full assessments, and never counts missing, stale or invalid PCs as compliant.

**Privacy.** No screenshots, screen recording, keylogging, webcam or microphone capture, browsing history or productivity tracking. PC assignment details (user, employee ID, manager) are typed in by the administrator and stay on the PC and in the reports. Nothing is uploaded to Ametecs.

**Say clearly, do not overstate.**
- ENFORIX is **not** RBI-approved or certified by any authority. Reports are technical evidence, not a certification or audit opinion.
- The Control Mapping report groups controls by common audit themes; it does not quote any bank's checklist clauses.
- This is an **evaluation build**: files are not yet code-signed and full validation on Windows is still in progress.
- The PCs run in **Audit mode** unless the organisation has chosen Enforce.
- Web controls cover Chrome and Edge only. Controls apply machine-wide, not per user.
- A Windows administrator with full control of a PC can still disable software controls; staff should use standard Windows accounts.
- ENFORIX complements antivirus; it does not replace it.
