# Disclaimer & Liability Limitation

**Use at your own risk.** The code, workflows, and scripts in this repository (n8n-google-workspace-m365-mailbox-license-utilization-auditor) are provided for educational and architectural demonstration purposes.

**No Liability:** The author and dhRobin Systems accept no responsibility or liability for any direct, indirect, incidental, or consequential damages that result from using, misusing, or deploying these scripts.

**No Warranty:** All software, n8n JSON blueprints, and JavaScript modules are provided "AS IS", without warranty of any kind, express or implied. This includes, but is not limited to, warranties of merchantability, fitness for a particular purpose, and non-infringement.

**Production Testing Required:** Always test in an isolated environment with `SANDBOX_MODE=true` and `DRY_RUN=true` before you connect live Google Workspace, Microsoft 365, Smartlead, Instantly, or Slack credentials. Treat every finding as a lead that a person must verify before any license, mailbox, or alias is changed.

**Third-Party APIs & Compliance:** You alone are responsible for complying with the terms of service, rate limits, data privacy regulations (GDPR/CCPA), and security policies of Google, Microsoft, Smartlead, Instantly, Slack, n8n, and any other connected service. The audit output lists user email addresses, so store and share it according to your own data handling rules.

The text below is the operational disclaimer for this repository.

## Disclaimer

This software and workflow template are provided by dhRobin Systems ("the Author") on an "as is" and "as available" basis without warranties of any kind, express or implied.

- **Read-Only Audit Design:** This workflow is engineered for read-only license and mailbox utilization auditing. Do not modify it to execute automated license revocation, mailbox deletion, or user suspension in Google Workspace or Microsoft 365 without an explicit human approval gate and change-management sign-off.
- **No Financial or Legal Guarantee:** Cost-savings estimates are calculated from user-supplied seat pricing inputs and may differ from actual vendor invoices, prorated billing cycles, or enterprise agreement terms.
- **Credential & Tenant Security:** You are solely responsible for provisioning least-privilege API scopes (`admin.directory.user.readonly`, `User.Read.All`), securing environment variables, and validating outputs in a sandbox or dry-run mode before running against production tenants.
- **Limitation of Liability:** In no event shall dhRobin Systems or DH Robin be liable for any direct, indirect, incidental, or consequential damages, service interruptions, or unintended SaaS configuration changes resulting from the use or misuse of this repository.

MIT © 2026 dhRobin Systems
