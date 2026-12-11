# Office Network Reports (ENFORIX 0.1.8)

One combined report for every ENFORIX PC in the office, collected over the office network. It has an overall summary, then one section per PC with that PC's checks (PASS / FAIL / REVIEW / NOT VERIFIED). Nothing goes to the internet or to Ametecs.

## Who can do what

- The **Office Network Reports** page is on every install, but only a signed-in **ENFORIX administrator** can change sharing or collect. Employees and standard Windows users cannot.
- One PC is the **collecting PC**. Each other PC shares only with the collecting PC whose Installation ID its administrator typed in.

## Set up (once)

1. On the PC that will build the report (for example the IT or branch manager's PC), open **Office Network Reports** and note **this PC's Installation ID** (ENFX-XXXX-XXXX-XXXX-XXXX).
2. On every other PC, sign in as the ENFORIX administrator, open **Office Network Reports**, type that Installation ID under **Share this PC's reports** and click **Share with this PC**.
   ENFORIX opens TCP port 47820 for the ENFORIX service only, on Domain and Private networks (never Public).
3. Back on the collecting PC, list the PCs by name or IP address (one per line), or click **Find sharing PCs on this network**, then **Save list**.

## Build the report

On the collecting PC, click **Collect and build combined report**. Each PC runs a fresh assessment and sends it. The PDF and CSV are saved to `Documents\ENFORIX`. The table on the page shows each PC's result:

| Result | Meaning |
|---|---|
| Working | Every check passed |
| Check this | Some checks failed or need review (see that PC's section) |
| Not collected | PC switched off, sharing off, firewall blocked it, or it refused (the reason is shown) |
| Not genuine / No valid licence / Other organisation | The report failed its signature, licence or organisation check and is not counted |

Command line (same rules): `enforixctl lan status`, `lan share ENFX-…`, `lan stop`, `lan collect -out DIR PC1 PC2 …`.

## Security

- Sharing is off by default; while it is off no port is open and no firewall rule exists. Turning sharing off, or uninstalling ENFORIX, removes the rule.
- The connection is encrypted (TLS 1.3). The collecting PC proves its identity with its device key and its Ametecs-signed licence. A member PC answers only if that licence is genuine and belongs to the same organisation, and the PC is the one named in its settings. Each proof is tied to that one connection, so a recorded request cannot be reused.
- Each answer is the same signed evidence that the Audit Consolidator checks: device signature, licence binding and organisation.
- Employee and asset details (PC Details) stay on each PC and are not sent.
- Every share, refusal and collection is recorded in the Audit Log and Security Events.

## Limits

- "Find sharing PCs" searches the addresses next to the collecting PC's own address (the same /24). PCs on other office subnets or VLANs can still be added by name or IP if the network routes between them.
- To move collection to a different PC, type the new Installation ID on each member PC.
