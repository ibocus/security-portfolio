# Microsoft 365 security baseline review

> **Status: planned.** Needs a test tenant. Steps and the results template are below.

**Goal:** assess a Microsoft 365 tenant against recognised baselines, fix the gaps, and show the improvement with before-and-after evidence.

## Plan

1. **Get a test tenant.** Join the [Microsoft 365 Developer Program](https://developer.microsoft.com/microsoft-365/dev-program) if you qualify for a sandbox, or start a Microsoft 365 Business Premium trial. Never use a production or employer tenant.
2. **Record the baseline.**
   - Microsoft Secure Score (Defender portal → Exposure management → Secure Score). Screenshot the score and the top actions.
   - Run [ScubaGear](https://github.com/cisagov/ScubaGear), CISA's open-source assessment against its secure configuration baselines for Microsoft 365.
   - Run [Maester](https://maester.dev), an open-source PowerShell test framework for Entra ID and Microsoft 365 security settings.
   - Cross-check key items against the [CIS Microsoft 365 Foundations Benchmark](https://www.cisecurity.org/benchmark/microsoft_365).
3. **Fix the gaps**, in this order:
   - Identity: MFA for all users, phishing-resistant MFA for admins, block legacy authentication, Conditional Access baseline policies
   - Privileged access: separate admin accounts, Privileged Identity Management where licensed, break-glass accounts
   - Email: Defender for Office 365 preset policies, SPF, DKIM and DMARC
   - Data: external sharing limits in SharePoint and OneDrive, sensitivity labels
   - Monitoring: unified audit log on, alert policies for risky sign-ins and role changes
4. **Re-run** Secure Score, ScubaGear and Maester. Record the results.
5. **Write it up** using the template below.

## Results template

| Area | Finding before | Change made | Evidence | ISO 27001:2022 |
|---|---|---|---|---|
| Identity | *[e.g. legacy auth allowed]* | *[e.g. Conditional Access policy blocks it]* | *[screenshot / report link]* | 8.5 |
| Privileged access | | | | 8.2 |
| Email | | | | 8.7, 8.23 |
| Data sharing | | | | 5.14, 8.12 |
| Logging | | | | 8.15, 8.16 |

| Measure | Before | After |
|---|---|---|
| Microsoft Secure Score | *[%]* | *[%]* |
| ScubaGear failed checks | *[n]* | *[n]* |
| Maester failed tests | *[n]* | *[n]* |

## Why this matters

Most incidents at small and mid-size firms start in identity or email. This project shows the hands-on side of the controls in the [threat model](../02-threat-model) (T1, T9, T12).
