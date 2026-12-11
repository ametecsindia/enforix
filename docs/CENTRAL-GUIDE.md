# ENFORIX Central: staff guide

https://central.enforix.in, Ametecs staff only. Roles: **support** (read-only), **admin** (customers, licences, orders, tickets, settings, exports), **owner** (also staff accounts and trial resets).

| Page | What you do there |
|---|---|
| Dashboard | Counts with links: paid licences, active and trial PCs, subscriptions ending in 30 days, orders awaiting payment, tickets waiting for us, PCs silent for 14+ days. |
| Customers | Search, create. Customer page: edit details, **suspend / close** (reason required; blocks new activations, licence renewals and portal sign-in), subscriptions, PCs, portal users (unlock, mark verified, disable), orders, tickets. |
| Subscription actions | Every subscription is the one **Standard** licence with every feature (subscriptions from the old Starter / Business / Enterprise plans are shown and treated as Standard). Grant (new subscription, paid offline or complimentary), renew 1 year with payment reference, **extend end date by days**, **change number of PCs** (not below PCs in use), **new activation code** (optionally disable earlier codes), cancel / revoke with reason. |
| PC actions | Revoke (or "replacement PC" = transfer), **extend a trial PC** by days. |
| Licences | Every subscription with type, derived state (active, expiring soon, in grace period, expired) and filters. |
| PCs | Search all activations by PC name, licence ID, customer, version or hardware ID; "no check-in for 14+ days" filter. |
| Free trials | One trial per PC (hashed hardware ID). Owners can reset a PC's trial with a reason. |
| Orders & invoices | Customers pay on the portal through **Razorpay** (card/UPI/netbanking, one-time or auto-renew); the webhook marks the order paid, issues the licence and a numbered GST invoice (ENFX/FY/nnnnn). Test-mode payments get SBX- invoices and never use a real number. The Razorpay card shows the mode, the webhook address and every **auto-renew** subscription, with **Cancel at period end**. For offline sales, create an order on the customer page (plan, 1/2/3 years or monthly, PCs, optional negotiated price per PC), then **Record payment** (NEFT/UPI/cheque + reference). Cancel unpaid orders. Download invoice PDFs. **Refund (credit note)**: policy is a full refund within 7 days of the first purchase only, no pro-rata. Refunding revokes that order's licences, refunds a Razorpay payment through Razorpay automatically, and issues a GST credit note (ENFX-CN/FY/nnnnn); audited as order.refunded. |
| Plans & pricing | The single **Standard** licence: price per PC per year (default ₹999, GST extra), name, tagline, features shown to customers, min/max PCs. No other plans and no monthly billing. Saved changes show on the portal Buy page at once and apply to new orders only; existing auto-renew subscriptions keep their price. Give customers **30 days' notice** before raising prices. |
| Support tickets | Customer tickets, each with a category (Technical, Licence and activation, Billing, Grievance, Other) from the portal: reply, set status, assign to yourself. The customer gets an e-mail that a reply is waiting (when SMTP is configured). Customers and staff can attach one file per message (PNG, JPG, PDF, TXT, LOG, CSV, ZIP; 5 MB). All active staff get an e-mail when a customer opens a ticket. |
| Offline activation | Upload a PC's activation request, renewal request or release receipt; download the licence file. |
| Releases & updates | The MSI the portal serves and the published update manifest, with signature (key 9a4352d89348ce33) and file checks; ENFORIX versions on active PCs; owner upload of a new MSI (the version inside the MSI must match the version typed) (an upload older than the current portal download is staged but not made the portal download), Delete for installers that are neither the portal download nor the published update (audited as release.deleted); publishing steps (signing stays on the server CLI). |
| Reports & exports | FY invoice totals, new customers / PCs, trial conversion; CSV downloads (customers, subscriptions, PCs, trials, orders, invoices, tickets, audit). Exports are audited and neutralise spreadsheet formulas. |
| Audit log | Search by who / action / item, date range, paging. Append-only and tamper-evident: **Verify audit trail** re-checks every entry's fingerprint and its link to the entry before it. Export CSV (admin). |
| Application log | Admin and owner. What the server did, kept 30 days in the database (also across restarts): every request (app, path, result, time taken, address), sign-ins and failed sign-ins, PC activations and check-ins, refused requests with the reason, audit actions, e-mails sent or failed (address masked), warnings and errors. Filter Everything / Warnings and errors / Errors only, search text, 100–1000 lines, **Copy for developer**. No passwords, codes or tokens. |
| Settings & system | **Payments (Razorpay)** (owner only): Key ID, Key Secret, Webhook Secret (stored encrypted, never shown again, live at once), Test connection, webhook URL and events with Copy; a server keys file (ENFX_RAZORPAY_FILE) overrides it. Trial length and PCs, SMTP, **GST rate** (prices are under Plans & pricing), system health (version, signing key, DB, e-mail, GSTIN, sandbox flag, MSI). |
| Staff accounts | Add, change role (at least one owner stays; not your own), new one-time password, reset authenticator, MFA on/off, disable / enable. |

Every change goes through the Licence Manager or is written to the audit log with the staff member's e-mail.

## Automatic e-mails (when SMTP is configured)

- Paid licences: 30 days, 7 days and 1 day before the end date, and the day after it ends (grace period), to the customer's billing e-mail and verified portal users. Each reminder is sent once.
- Free trials: the day before the trial ends.
- Portal users can reset a forgotten password (e-mailed link, 30 minutes) and invite colleagues under **Account & team**. Staff can send a set-password link from the customer page (**E-mail password link**).
- Auto-renew: an advance notice 24 hours before each Razorpay charge (RBI pre-debit rule), and an e-mail if Razorpay stops retrying a failed charge (the licence then lapses at its end date; settings on the PCs are kept).
- Passwords everywhere (portal and Central) need at least 8 characters, and every password box has a show/hide eye.
