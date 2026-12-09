# ENFORIX Central: staff guide

https://central.enforix.in, Ametecs staff only. Roles: **support** (read-only), **admin** (customers, licences, orders, tickets, settings, exports), **owner** (also staff accounts and trial resets).

| Page | What you do there |
|---|---|
| Dashboard | Counts with links: paid licences, active and trial PCs, subscriptions ending in 30 days, orders awaiting payment, tickets waiting for us, PCs silent for 14+ days. |
| Customers | Search, create. Customer page: edit details, **suspend / close** (reason required; blocks new activations, licence renewals and portal sign-in), subscriptions, PCs, portal users (unlock, mark verified, disable), orders, tickets. |
| Subscription actions | Grant (new subscription, paid offline or complimentary), renew 1 year with payment reference, **extend end date by days**, **change number of PCs** (not below PCs in use), **new activation code** (optionally disable earlier codes), cancel / revoke with reason. |
| PC actions | Revoke (or "replacement PC" = transfer), **extend a trial PC** by days. |
| Licences | Every subscription with type, derived state (active, expiring soon, in grace period, expired) and filters. |
| PCs | Search all activations by PC name, licence ID, customer, version or hardware ID; "no check-in for 14+ days" filter. |
| Free trials | One trial per PC (hashed hardware ID). Owners can reset a PC's trial with a reason. |
| Orders & invoices | No payment gateway: create an order for an offline sale on the customer page (optional negotiated price), then **Record payment** (NEFT/UPI/cheque + reference). That creates the paid subscription and a numbered GST invoice (ENFX/FY/nnnnn). Cancel unpaid orders. Download invoice PDFs. **Refund (credit note)** on a paid order: full refund, revokes that order's licences and issues a GST credit note (ENFX-CN/FY/nnnnn) against the invoice; audited as order.refunded; credit notes CSV under Reports. |
| Support tickets | Customer tickets from the portal: reply, set status, assign to yourself. The customer gets an e-mail that a reply is waiting (when SMTP is configured). Customers and staff can attach one file per message (PNG, JPG, PDF, TXT, LOG, CSV, ZIP; 5 MB). All active staff get an e-mail when a customer opens a ticket. |
| Offline activation | Upload a PC's activation request, renewal request or release receipt; download the licence file. |
| Releases & updates | The MSI the portal serves and the published update manifest, with signature (key 9a4352d89348ce33) and file checks; ENFORIX versions on active PCs; owner upload of a new MSI (the version inside the MSI must match the version typed) (an upload older than the current portal download is staged but not made the portal download), Delete for installers that are neither the portal download nor the published update (audited as release.deleted); publishing steps (signing stays on the server CLI). |
| Reports & exports | FY invoice totals, new customers / PCs, trial conversion; CSV downloads (customers, subscriptions, PCs, trials, orders, invoices, tickets, audit). Exports are audited and neutralise spreadsheet formulas. |
| Audit log | Search by who / action / item, date range, paging. Append-only. |
| Settings & system | Trial length and PCs, SMTP, **prices and GST rate**, system health (version, signing key, DB, e-mail, GSTIN, sandbox flag, MSI). |
| Staff accounts | Add, change role (at least one owner stays; not your own), new one-time password, reset authenticator, MFA on/off, disable / enable. |

Every change goes through the Licence Manager or is written to the audit log with the staff member's e-mail.

## Automatic e-mails (when SMTP is configured)

- Paid licences: 30 days, 7 days and 1 day before the end date, and the day after it ends (grace period), to the customer's billing e-mail and verified portal users. Each reminder is sent once.
- Free trials: the day before the trial ends.
- Portal users can reset a forgotten password (e-mailed link, 30 minutes) and invite colleagues under **Account & team**. Staff can send a set-password link from the customer page (**E-mail password link**).
