# Threat model: KYC client-onboarding portal

A threat model of a fictional client-onboarding portal for a Mauritius management company. The scenario is invented and based on no real organisation.

**Method:** STRIDE per data flow, attacks mapped to [MITRE ATT&CK](https://attack.mitre.org/) (Enterprise), controls mapped to ISO/IEC 27001:2022 Annex A, risk rated likelihood × impact on a 1–5 scale.

**Bottom line:** the three highest risks are account takeover of compliance staff, exposure of stored KYC documents, and a compromised screening-API supplier. Phishing-resistant MFA, private storage with per-case access, and supplier controls bring all three from High to Medium or Low.

---

## 1. System in scope

Corporate clients use the portal to submit onboarding files: certified passports, proof of address, company documents and ultimate beneficial owner (UBO) structures. Compliance officers review each file, run sanctions and PEP screening, and the MLRO approves or rejects.

| Component | Description | Hosted |
|---|---|---|
| Client portal | Web app where clients register, upload documents and track status | Azure App Service |
| Review console | Internal web app for compliance officers and the MLRO | Azure App Service, staff-only |
| API | Business logic, case workflow, audit trail | Azure App Service |
| Database | Client profiles, case records, risk ratings | Azure SQL |
| Document store | Uploaded KYC documents | Azure Blob Storage |
| Identity | Staff sign-in through Microsoft Entra ID; clients sign in with email, password and MFA | Microsoft Entra ID / Entra External ID |
| Screening provider | Third-party sanctions and PEP screening API | External SaaS |
| Case archive | Approved files exported for retention | SharePoint Online |

**Out of scope:** the core accounting system, email gateway and staff endpoints (covered by their own assessments).

**Data classification:** KYC documents and UBO data are *Confidential – Personal data* under the Mauritius Data Protection Act 2017. A breach could trigger notification duties to the Data Protection Commissioner and regulatory scrutiny from the FSC.

## 2. Data flow diagram

```mermaid
flowchart LR
    subgraph Internet["Trust boundary: Internet"]
        C[Client user]
        A[Attacker]
    end

    subgraph Edge["Trust boundary: Azure front door / WAF"]
        WAF[Web application firewall]
    end

    subgraph App["Trust boundary: Application tier"]
        P[Client portal]
        R[Review console]
        API[Case API]
    end

    subgraph Data["Trust boundary: Data tier (private endpoints)"]
        DB[(Azure SQL<br/>case records)]
        BLOB[(Blob storage<br/>KYC documents)]
    end

    subgraph Corp["Trust boundary: Corporate tenant"]
        IDP[Microsoft Entra ID]
        S[Compliance officer / MLRO]
        SP[SharePoint archive]
    end

    subgraph Third["Trust boundary: Third party"]
        SCR[Screening API]
    end

    C -- "1. Upload documents (HTTPS)" --> WAF --> P
    S -- "2. Sign in (SSO + MFA)" --> IDP
    IDP -- "3. Token" --> R
    P -- "4. Create case" --> API
    R -- "5. Review, approve" --> API
    API -- "6. Read / write records" --> DB
    API -- "7. Store / fetch documents" --> BLOB
    API -- "8. Screen names" --> SCR
    API -- "9. Export approved file" --> SP
    A -. "attack paths" .-> WAF
```

## 3. STRIDE analysis

Each threat is tied to the data flow it affects (numbers from the diagram). Risk = likelihood (L) × impact (I), each 1–5. High ≥ 15, Medium 8–14, Low ≤ 7.

| ID | STRIDE | Flow | Threat | L | I | Risk |
|---|---|---|---|---|---|---|
| T1 | Spoofing | 2, 3 | Phishing steals a compliance officer's credentials and session token, giving access to every client file | 4 | 5 | **20 High** |
| T2 | Spoofing | 1 | Password spraying or credential stuffing against client accounts | 4 | 3 | 12 Medium |
| T3 | Tampering | 1, 7 | Malicious file upload (macro document, polyglot PDF) that later runs on a reviewer's machine | 3 | 4 | 12 Medium |
| T4 | Tampering | 5, 6 | Insider or compromised account changes a risk rating or approval after the fact | 2 | 5 | 10 Medium |
| T5 | Repudiation | 5 | Reviewer denies approving a high-risk client; logs are missing or editable | 3 | 4 | 12 Medium |
| T6 | Information disclosure | 7 | Blob container made public, or a long-lived shared access signature (SAS) link leaks, exposing passports in bulk | 3 | 5 | **15 High** |
| T7 | Information disclosure | 4, 6 | Broken access control (IDOR) lets one client view another client's case | 3 | 5 | **15 High** |
| T8 | Information disclosure | 8 | Screening provider is breached, or sends more personal data than needed | 3 | 5 | **15 High** |
| T9 | Information disclosure | 9 | Archive in SharePoint shared too widely or with external guests | 3 | 4 | 12 Medium |
| T10 | Denial of service | 1 | Volumetric or application-layer flooding blocks onboarding near a deadline | 2 | 3 | 6 Low |
| T11 | Denial of service | 6, 7 | Ransomware encrypts or deletes the database and documents | 2 | 5 | 10 Medium |
| T12 | Elevation of privilege | 3, 5 | Reviewer role abused to grant MLRO rights, or admin roles left standing | 2 | 5 | 10 Medium |
| T13 | Elevation of privilege | 4 | Injection or a vulnerable dependency in the API gives code execution | 2 | 5 | 10 Medium |

## 4. Attacker techniques (MITRE ATT&CK)

How a realistic attacker would chain the top threats.

```mermaid
flowchart LR
    A1["Phishing<br/>T1566"] --> A2["Valid Accounts<br/>T1078"]
    A2 --> A3["Data from Information<br/>Repositories T1213"]
    A3 --> A4["Exfiltration Over<br/>Web Service T1567"]
    B1["Exploit Public-Facing<br/>Application T1190"] --> B2["Data from Cloud<br/>Storage T1530"]
    B2 --> A4
    C1["Trusted Relationship<br/>T1199"] --> B2
```

| Threat | ATT&CK technique | What the attacker does |
|---|---|---|
| T1 | [T1566 Phishing](https://attack.mitre.org/techniques/T1566/), [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) | Adversary-in-the-middle phishing page captures password and session; signs in as reviewer |
| T2 | [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/), [T1110.004 Credential Stuffing](https://attack.mitre.org/techniques/T1110/004/) | Tries common or leaked passwords across many client accounts |
| T6 | [T1530 Data from Cloud Storage](https://attack.mitre.org/techniques/T1530/) | Lists and downloads documents from an exposed container |
| T7, T13 | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) | Changes a case ID in the request or exploits an injection flaw |
| T8 | [T1199 Trusted Relationship](https://attack.mitre.org/techniques/T1199/) | Uses a compromised supplier connection to reach data |
| T11 | [T1486 Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/), [T1485 Data Destruction](https://attack.mitre.org/techniques/T1485/) | Encrypts or wipes storage after gaining admin access |
| T12 | [T1098 Account Manipulation](https://attack.mitre.org/techniques/T1098/) | Adds roles to a compromised account to keep access |
| T1, T3, T6 | [T1567 Exfiltration Over Web Service](https://attack.mitre.org/techniques/T1567/) | Sends stolen documents out over a cloud service |

## 5. Controls and ISO 27001:2022 mapping

| Threat | Control | ISO 27001:2022 Annex A | Residual risk |
|---|---|---|---|
| T1 | Phishing-resistant MFA (FIDO2 / Windows Hello) for staff; Conditional Access requiring compliant devices; token protection; awareness training with phishing simulation | 5.17, 8.5, 6.3 | 8 Medium |
| T2 | MFA for clients; rate limiting and lockout; breached-password check | 8.5, 5.17 | 4 Low |
| T3 | File-type allowlist; malware scanning on upload; documents viewed in a sandboxed viewer, never opened locally | 8.7, 8.26 | 4 Low |
| T4 | Four-eyes approval for high-risk clients; immutable audit trail; segregation of duties | 5.3, 8.15 | 4 Low |
| T5 | Centralised, write-once logging to a SIEM; logs retained per the retention policy | 8.15, 8.16 | 4 Low |
| T6 | Private endpoints; public access disabled by policy; short-lived, user-scoped SAS links; encryption at rest | 8.3, 8.20, 8.24, 5.23 | 5 Low |
| T7 | Object-level authorisation checks on every request; security testing for IDOR before release | 8.26, 8.28, 8.29 | 5 Low |
| T8 | Supplier due diligence and contract clauses; send only the fields screening needs; review supplier SOC 2 / ISO certificates yearly | 5.19, 5.20, 5.22, 5.34 | 9 Medium |
| T9 | Sensitivity labels; external sharing disabled on the archive site; quarterly access reviews | 5.12, 5.13, 5.18 | 4 Low |
| T10 | WAF and DDoS protection; autoscaling | 8.6, 8.20 | 3 Low |
| T11 | Immutable, offsite backups; tested restores; separate admin accounts | 8.13, 8.2, 5.30 | 5 Low |
| T12 | Privileged Identity Management with time-bound roles; alert on role changes | 8.2, 5.18 | 4 Low |
| T13 | SAST, dependency scanning and secret scanning in CI (see [project 03](../03-secure-sdlc-pipeline)); patching SLA | 8.8, 8.25, 8.28 | 4 Low |

## 6. Risk summary

```mermaid
quadrantChart
    title Top risks before and after controls
    x-axis Low likelihood --> High likelihood
    y-axis Low impact --> High impact
    quadrant-1 Treat first
    quadrant-2 Monitor
    quadrant-3 Accept
    quadrant-4 Reduce
    T1 before: [0.75, 0.93]
    T6 before: [0.56, 0.95]
    T7 before: [0.6, 0.89]
    T8 before: [0.64, 0.83]
    T1 after: [0.35, 0.75]
    T6 after: [0.1, 0.93]
    T7 after: [0.16, 0.87]
    T8 after: [0.56, 0.55]
```

Points sit at likelihood × impact on the 1–5 scales, offset slightly where they overlap. Residual scores: T1 2 × 4 = 8, T6 1 × 5 = 5, T7 1 × 5 = 5, T8 3 × 3 = 9. Controls mostly cut likelihood; impact stays high because the data is still sensitive.

**Accepted residual risk:** T8 (supplier) stays Medium because the firm cannot control the provider's own security. It is accepted by the MLRO and reviewed each year at supplier review.

## 7. Assumptions and limits

- Scenario and architecture are fictional and simplified.
- Ratings are qualitative and would be calibrated with the business owner in a real assessment.
- Regulatory points are a summary, not legal advice.
