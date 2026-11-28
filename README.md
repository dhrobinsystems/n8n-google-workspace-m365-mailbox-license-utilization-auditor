# n8n Google Workspace and M365 Mailbox License Utilization Auditor

A read-only n8n workflow and a zero-dependency Node.js suite that compare the paid seats in **Google Workspace** and **Microsoft 365** with the sending mailboxes connected to **Smartlead** and **Instantly**.

It answers three questions:

- Which paid seats are not connected to any active sequencer mailbox, and what do they cost?
- Which sequencer mailboxes point at a user that no longer exists, is suspended, disabled, or unlicensed?
- Which aliases belong to seats that are unused or deprovisioned?

The audit never suspends, deletes, or unassigns anything. It only reads.

## Architecture

![Workflow Overview](./assets/workflow-overview.png)

```
 Schedule Trigger (weekly) --+
                             +--> Load Config & Fixtures --> Sandbox Mode?
 Manual Trigger -------------+                                 |      |
                                                       true    |      | false
                                                               v      v
                                       Use Sandbox Fixtures   Google Workspace Users (Live)
                                       (synthetic data,                 |
                                        no network)                     v
                                                |            Microsoft 365 Users (Live)
                                                |                       |
                                                |                       v
                                                |            Smartlead & Instantly Mailboxes (Live)
                                                |                       |
                                                +-----------+-----------+
                                                            v
                                                   Run Reconciliation
                                                            |
                                                            v
                                                Build Summary & Reports
                                                (audit-report.json, audit-report.csv)
                                                            |
                                                            v
                                                   Send Slack Alert?
                                                   |               |
                                         DRY_RUN=false,            +--> Skip Notification
                                         SANDBOX_MODE=false,
                                         webhook set, findings
                                                   v
                                         Send Slack Notification
```

All decision logic lives in `lib/auditor.js`. `scripts/build-workflow.js` embeds it into the workflow's Code nodes, so the workflow, the local runner, and the tests make identical decisions.

| File | Purpose |
|---|---|
| `lib/auditor.js` | Normalization, seat matching, protected accounts, cost calculation, report builders, `redact()` |
| `lib/connectors.js` | Read-only API clients (Google Admin SDK, Microsoft Graph, Smartlead, Instantly) with retry and paging |
| `scripts/build-workflow.js` | Generates `workflow.json` deterministically |
| `scripts/validate-workflow.js` | Hygiene and schema check for `workflow.json` |
| `scripts/run-local.js` | Runs the same audit from the command line |
| `workflow.json` | Import-ready n8n workflow (generated) |
| `fixtures/` | Synthetic inputs and the expected report |
| `config/` | Example pricing and protected account lists |
| `test/auditor.test.js` | Unit, fixture parity, workflow parity, and hygiene tests |

## What gets flagged

| Finding | Definition |
|---|---|
| Unused paid seat | An active, mailbox-enabled Google Workspace user, or an enabled and licensed Microsoft 365 user, whose primary address and aliases match no **active** sequencer mailbox. Protected accounts are excluded. The reason is `not_in_sequencer`, or `sequencer_mailbox_inactive` when a matching mailbox exists but is paused or failing. |
| Orphaned sequencer mailbox | A Smartlead or Instantly mailbox with no valid seat behind it. Reasons: `not_found_in_directory`, `directory_user_suspended`, `directory_user_archived`, `directory_user_disabled`, `directory_user_unlicensed`, `directory_user_no_mailbox`. |
| Orphaned alias | A secondary alias of an unused seat (`unused_seat`), or of a suspended, archived, or disabled account (`deprovisioned_seat`). |

Mailboxes on domains that neither directory manages are reported as `out_of_scope` and are not flagged. Set `MANAGED_DOMAINS` to control which domains count as managed.

## Prerequisites

**Google Workspace** (read-only)

1. Create a service account in a Google Cloud project and enable the Admin SDK API.
2. In the Admin console, grant the service account domain-wide delegation for the single scope `admin.directory.user.readonly`.
3. Base64 encode the key file (`base64 -w0 key.json`) and put it in `GOOGLE_SERVICE_ACCOUNT_JSON_B64`.
4. Set `GOOGLE_ADMIN_SUBJECT` to an admin address the service account can impersonate.

**Microsoft 365** (read-only)

1. Register an app in Microsoft Entra ID.
2. Add the Microsoft Graph **application** permission `User.Read.All` and grant admin consent.
3. Create a client secret. Set `M365_TENANT_ID`, `M365_CLIENT_ID`, and `M365_CLIENT_SECRET`.

**Sequencers** (read-only keys)

- Smartlead: an API key, set as `SMARTLEAD_API_KEY`.
- Instantly: an API v2 key limited to reading accounts, set as `INSTANTLY_API_KEY`.

You need at least one directory (Google Workspace or Microsoft 365) and at least one sequencer. Providers without credentials are skipped.

**n8n host** (self-hosted)

- `N8N_BLOCK_ENV_ACCESS_IN_NODE=false`, because the Code nodes read settings from `$env`.
- `NODE_FUNCTION_ALLOW_BUILTIN=crypto`, because the Google token request is signed with the Node.js `crypto` module.

## Setup

Local, offline:

```bash
git clone <your-fork-url>
cd n8n-google-workspace-m365-mailbox-license-utilization-auditor
npm test
npm run check:workflow
cp .env.example .env
npm run audit
```

`npm run audit` audits the synthetic fixtures and prints a summary. To write `output/audit-report.json` and `output/audit-report.csv`, set `DRY_RUN=false`. To audit live tenants, fill in the credentials and set `SANDBOX_MODE=false`. The local runner never posts to Slack.

In n8n:

1. Set the variables from `.env.example` on the n8n host. Keep `SANDBOX_MODE=true` and `DRY_RUN=true` for the first runs.
2. Import `workflow.json`.
3. Run **Manual Trigger**. It audits the bundled synthetic data. Open **Build Summary & Reports** to see the JSON and CSV files.
4. Activate the workflow to run every Monday at 07:00 (change the Schedule Trigger as needed).
5. To audit real tenants set `SANDBOX_MODE=false`. To get Slack alerts also set `DRY_RUN=false` and `SLACK_WEBHOOK_URL`.

The workflow contains no credential blocks, no webhook URLs, no instance metadata, and no email addresses. The bundled sample addresses are stored with `[at]` in place of the at sign and restored when the workflow runs, so `npm run check:workflow` can enforce a strict zero-email rule.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `SANDBOX_MODE` | `true` | Audit bundled synthetic data. No network access. |
| `DRY_RUN` | `true` | Never send Slack alerts and never write report files. |
| `GOOGLE_SERVICE_ACCOUNT_JSON_B64` | placeholder | Service account key, base64 encoded. |
| `GOOGLE_ADMIN_SUBJECT` | placeholder | Admin address to impersonate (read-only call). |
| `GOOGLE_CUSTOMER_ID` | `my_customer` | Optional customer ID. |
| `M365_TENANT_ID`, `M365_CLIENT_ID`, `M365_CLIENT_SECRET` | placeholders | Entra ID app credentials. |
| `SMARTLEAD_API_KEY`, `INSTANTLY_API_KEY` | placeholders | Read-only sequencer keys. |
| `SLACK_WEBHOOK_URL` | placeholder | Incoming webhook for the gated alert. |
| `SLACK_INCLUDE_ADDRESSES` | `false` | Add up to 10 addresses to the Slack message. Default is counts and cost only. |
| `GOOGLE_SEAT_COST_MONTHLY`, `M365_SEAT_COST_MONTHLY`, `CURRENCY` | file values | Override `config/pricing.example.json`. |
| `NORMALIZE_STRIP_PLUS` | `true` | Treat `user+tag@domain` as `user@domain`. |
| `NORMALIZE_IGNORE_DOTS` | `false` | Ignore dots in the local part when matching. |
| `MANAGED_DOMAINS` | empty | Comma separated domains the tenants manage. Empty means every domain seen in the directories. |
| `PROTECT_GOOGLE_ADMINS` | `true` | Never flag Google Workspace admins. |
| `PRICING_PATH`, `PROTECTED_ACCOUNTS_PATH`, `OUTPUT_DIR` | example files, `output` | Local runner paths. |
| `PRICING_JSON`, `PROTECTED_ACCOUNTS_JSON` | bundled defaults | n8n only. Override the bundled config with one-line JSON. |

Placeholder values that start with `replace_with` are treated as unset.

### Pricing

`config/pricing.example.json` holds example per-seat prices (USD 7.20 per month for Google Workspace Business Starter style seats, USD 6.00 per month for Microsoft 365 Business Basic style seats). Replace them with your own contracted prices. Waste is `unused seats x price`, annual is monthly x 12. All money math runs in whole cents, so results never drift.

### Protected accounts

`config/protected-accounts.example.json` lists executive, billing, and catch-all mailboxes that must never be flagged as unused, plus regular expressions for role addresses such as `accounts@` or `support@`. A protected seat is matched on its primary address or any alias. Protected seats that are not in a sequencer are listed under `protected_excluded` in the report so you can still see them. Copy the file to `config/protected-accounts.local.json` for real data (git ignores `config/*.local.json`).

### Matching rules

- Addresses are lowercased and trimmed.
- Google aliases and non-editable aliases, and Microsoft 365 `proxyAddresses` (the `SMTP:` entry is the primary), are all match keys. System aliases on `.onmicrosoft.com` and Google's `.test-google-a.com` are ignored.
- Plus tags are stripped by default. Dot removal is optional.
- A seat is in use when any key matches an **active** sequencer mailbox. Smartlead is active when SMTP and IMAP checks pass. Instantly is active when status is `1`.
- Suspended and archived Google users, disabled and unlicensed Microsoft 365 users, and guests are never counted as seats.

## Outputs

`audit-report.json` has `generated_at`, `mode`, `pricing`, `counts`, `utilization`, `waste`, `findings` (`unused_paid_seats`, `orphaned_sequencer_mailboxes`, `orphaned_aliases`), `protected_excluded`, `out_of_scope_mailboxes`, and `warnings`. `audit-report.csv` has one row per finding with the columns `category, provider, address, primary_address, reason, sequencer_status, monthly_cost, currency`. Text cells that start with `=`, `+`, `-`, or `@` get a leading apostrophe so spreadsheets do not run them as formulas.

## Sample output

Produced from `fixtures/` with the example config (see `fixtures/expected-audit-report.sample.json`):

| Metric | Google Workspace | Microsoft 365 | Total |
|---|---|---|---|
| Seats (active, mailbox enabled) | 9 | 5 | 14 |
| Seats in use | 3 | 2 | 5 |
| Utilization | 33.3% | 40.0% | |
| Unused paid seats flagged | 3 | 2 | 5 |
| Protected seats excluded | 3 | 1 | 4 |
| Estimated waste per month | USD 21.60 | USD 12.00 | USD 33.60 |
| Estimated waste per year | USD 259.20 | USD 144.00 | USD 403.20 |

Unused paid seats

| Provider | Address | Reason |
|---|---|---|
| google | casey.lin@send.example.org | `not_in_sequencer` |
| google | jo.rivera@send.example.org | `not_in_sequencer` |
| google | kim.nguyen@send.example.org | `sequencer_mailbox_inactive` |
| m365 | drew.young@outbound.example.net | `not_in_sequencer` |
| m365 | robin.shah@outbound.example.net | `not_in_sequencer` |

Orphaned sequencer mailboxes

| Platform | Address | Reason |
|---|---|---|
| instantly | jamie.fox@outbound.example.net | `directory_user_unlicensed` |
| smartlead | ghost.sender@send.example.org | `not_found_in_directory` |
| smartlead | pat.ellis@send.example.org | `directory_user_suspended` |
| smartlead | taylor.reed@outbound.example.net | `directory_user_disabled` |

Orphaned aliases

| Provider | Alias | Seat | Reason |
|---|---|---|---|
| google | jo.sales@send.example.org | jo.rivera@send.example.org | `unused_seat` |
| google | jo@send.example.org | jo.rivera@send.example.org | `unused_seat` |
| google | pat@send.example.org | pat.ellis@send.example.org | `deprovisioned_seat` |
| m365 | rshah@outbound.example.net | robin.shah@outbound.example.net | `unused_seat` |
| m365 | t.reed@outbound.example.net | taylor.reed@outbound.example.net | `deprovisioned_seat` |

Protected and excluded: `ceo@example.com`, `billing@example.com` (by address), `admin.root@example.com` (Google admin), `accounts@outbound.example.net` (by pattern). Out of scope: `warm@relay.example.net` (domain not managed by either directory).

## Safety model

- **Read-only.** The only POST requests are the two OAuth token requests needed to read. There is no code path that changes a user, license, mailbox, or alias.
- **Sandbox first.** `SANDBOX_MODE=true` makes no network calls. `DRY_RUN=true` blocks Slack alerts and report files.
- **Fail closed.** If a configured provider fails or returns zero users, or the configured sequencers return zero mailboxes, the run stops with a redacted error. Partial data is never reported as waste.
- **Least privilege.** Only `admin.directory.user.readonly` and `User.Read.All` are used.
- **Redaction.** `redact()` masks bearer tokens, API keys in URLs, JWTs, private key blocks, Slack webhook URLs, and email addresses. Every connector error goes through it.
- **Privacy.** Slack messages contain counts and cost only, unless you opt in to addresses.

## Testing

```bash
npm test                   # unit, fixture parity, workflow parity, hygiene
npm run check:workflow     # schema and hygiene check for workflow.json
npm run build:workflow     # regenerate workflow.json after changing lib/*.js
```

The suite uses Node's built-in `node:test` and `node:assert` and needs no packages. It covers normalization, alias and plus-tag matching, protected accounts, cost math, every finding type, report and CSV output, Slack gating, connector paging and retries against fake API servers (including a verified RS256 Google assertion), fixture parity with `expected-audit-report.sample.json`, and workflow parity (the workflow's Code nodes produce the same report as the library in both sandbox and live branches). A hygiene scan fails the build on non-reserved domains or emails, real-looking secrets, instance metadata, em-dashes, or banned words in the docs.

## Limitations

- The Directory API with the read-only scope does not expose license SKUs, so a Google seat is an active, mailbox-enabled user priced at the flat per-seat value you configure. Microsoft 365 seats use `assignedLicenses` the same way.
- Suspended and disabled accounts can still be billed by the vendor. They are counted separately in the report and are not part of the unused-seat waste figure.
- Waste estimates use your inputs. They may differ from invoices, prorated billing, or enterprise agreement terms.
- Orphaned mailboxes and aliases are reported for review. They do not add to the waste figure.

## Author

- Architect: DH Robin ([https://dhrobinsystems.com](https://dhrobinsystems.com))
- GitHub: [https://github.com/dhrobinsystems](https://github.com/dhrobinsystems)
- LinkedIn: [https://linkedin.com/in/dhrobin](https://linkedin.com/in/dhrobin)

## ⚠️ Disclaimer & Liability Limitation

**Use at your own risk.** The code, workflows, and scripts in this repository (n8n-google-workspace-m365-mailbox-license-utilization-auditor) are provided for educational and architectural demonstration purposes.

**No Liability:** The author and dhRobin Systems accept no responsibility or liability for any direct, indirect, incidental, or consequential damages that result from using, misusing, or deploying these scripts.

**No Warranty:** All software, n8n JSON blueprints, and JavaScript modules are provided "AS IS", without warranty of any kind, express or implied. This includes, but is not limited to, warranties of merchantability, fitness for a particular purpose, and non-infringement.

**Production Testing Required:** Always test in an isolated environment with `SANDBOX_MODE=true` and `DRY_RUN=true` before you connect live Google Workspace, Microsoft 365, Smartlead, Instantly, or Slack credentials. Treat every finding as a lead that a person must verify before any license, mailbox, or alias is changed.

**Third-Party APIs & Compliance:** You alone are responsible for complying with the terms of service, rate limits, data privacy regulations (GDPR/CCPA), and security policies of Google, Microsoft, Smartlead, Instantly, Slack, n8n, and any other connected service. The audit output lists user email addresses, so store and share it according to your own data handling rules.

The full disclaimer is also available in [DISCLAIMER.md](DISCLAIMER.md).

## Disclaimer

This software and workflow template are provided by dhRobin Systems ("the Author") on an "as is" and "as available" basis without warranties of any kind, express or implied.

- **Read-Only Audit Design:** This workflow is engineered for read-only license and mailbox utilization auditing. Do not modify it to execute automated license revocation, mailbox deletion, or user suspension in Google Workspace or Microsoft 365 without an explicit human approval gate and change-management sign-off.
- **No Financial or Legal Guarantee:** Cost-savings estimates are calculated from user-supplied seat pricing inputs and may differ from actual vendor invoices, prorated billing cycles, or enterprise agreement terms.
- **Credential & Tenant Security:** You are solely responsible for provisioning least-privilege API scopes (`admin.directory.user.readonly`, `User.Read.All`), securing environment variables, and validating outputs in a sandbox or dry-run mode before running against production tenants.
- **Limitation of Liability:** In no event shall dhRobin Systems or DH Robin be liable for any direct, indirect, incidental, or consequential damages, service interruptions, or unintended SaaS configuration changes resulting from the use or misuse of this repository.

MIT © 2026 dhRobin Systems

## License

Released under the MIT License. Copyright (c) 2026 dhRobin Systems. See [LICENSE](LICENSE).

Full text: [DISCLAIMER.md](DISCLAIMER.md) · Licensed under the MIT License. MIT © 2026 dhRobin Systems · Provided as-is, see the disclaimer.
