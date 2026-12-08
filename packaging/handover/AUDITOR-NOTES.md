# ENFORIX: what to tell the auditor (honest summary)

**What it is.** ENFORIX 0.1.0 is an endpoint security policy and assessment tool from Ametecs, used here under an evaluation licence. It checks each Windows PC's security settings and produces a signed assessment report per PC, plus a combined report for the office.

**What the reports show.**
- **PASS**: ENFORIX read the setting directly from Windows at the time shown, or saw the control working. Examples are firewall on, Defender real-time protection on, Secure Boot and TPM.
- **FAIL**: the setting was read from Windows and does not meet the check. Examples are BitLocker off or weak account lockout.
- **REVIEW**: the policy runs in Audit mode, so activity is recorded but not blocked. It also covers items that need a person's judgement.
- **NOT VERIFIED**: configured but not functionally tested. ENFORIX never marks these as PASS.
- Every report has a limitations section and the Installation ID of the PC.

**Evidence integrity.** Each PC signs its report with its own device key, so the `.enfxevidence` file is tamper-evident. The local event log is hash-chained. The Consolidator checks every signature and licence before counting a PC, and never counts missing, stale or invalid PCs as compliant.

**Privacy.** ENFORIX has no screenshots, screen recording, keylogging, webcam or microphone capture, browsing history or productivity tracking. Assessment data and the PC assignment details (user, employee ID, manager) are typed in by the administrator. They stay on the PC and in the reports. Nothing is uploaded to Ametecs.

**Say clearly, do not overstate.**
- ENFORIX is **not** RBI-approved or certified by any authority. The reports are technical evidence, not a certification or audit opinion.
- This is an **evaluation build**. The program files are not yet code-signed, and full validation on Windows is still in progress.
- The PCs run in **Audit mode** today. Restrictions such as USB blocking are recorded, not enforced, until the organisation chooses Enforce.
- Web controls cover Chrome and Edge only. Controls apply machine-wide, not per user.
- ENFORIX complements antivirus; it does not replace it.
