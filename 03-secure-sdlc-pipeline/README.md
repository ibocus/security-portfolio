# Secure development pipeline

A GitHub Actions pipeline that blocks any change introducing a known vulnerability, an insecure code pattern or a leaked secret. It runs against a small case-status API built with the controls from the [threat model](../02-threat-model).

**Result:** four automated gates on every pull request. On its first run, the dependency gate caught a real published vulnerability in Flask 3.1.2 (PYSEC-2026-2151), fixed by upgrading to 3.1.3 before release.

## How it works

```mermaid
flowchart LR
    Dev[Developer opens<br/>pull request] --> CI{GitHub Actions}
    CI --> T[Unit and<br/>security tests]
    CI --> S[Static analysis<br/>Bandit]
    CI --> D[Dependency audit<br/>pip-audit]
    CI --> G[Secret scan<br/>Gitleaks]
    T & S & D & G --> Gate{All pass?}
    Gate -- yes --> Merge[Merge to main]
    Gate -- no --> Block[Merge blocked<br/>developer fixes]
    Block --> Dev
```

| Gate | Tool | Fails the build when | Threat model link |
|---|---|---|---|
| Tests | pytest | Authorisation or injection tests fail | T7 (IDOR), T13 (injection) |
| Static analysis | Bandit | Any MEDIUM or HIGH severity finding | T13 |
| Dependencies | pip-audit | Any dependency has a known vulnerability | T13 |
| Secrets | Gitleaks | A key, password or token is committed | T1, T6 |

The workflow is in [`.github/workflows/secure-pipeline.yml`](../.github/workflows/secure-pipeline.yml).

## Evidence that the gates work

**Dependency gate, real finding (first run):**

```text
$ pip-audit -r requirements.txt
Name  Version ID              Fix Versions
flask 3.1.2   PYSEC-2026-2151 3.1.3
```

Fix: pinned `flask==3.1.3`. Re-run: `No known vulnerabilities found`.

**Static analysis gate, deliberately vulnerable code:**

```text
$ bandit -r app -ll
app/bad_demo.py:6  B608 [MEDIUM] Possible SQL injection vector through string-based query construction.
app/bad_demo.py:10 B602 [HIGH] subprocess call with shell=True identified, security issue.
exit code 1  -> merge blocked
```

With the file removed: exit code 0.

**Security tests** (`tests/test_main.py`):

- a client cannot read another client's case, and gets the same 404 as for a case that does not exist
- an SQL injection payload in the case ID returns nothing
- requests without a valid key are rejected
- security headers are set on every response

## Controls met (ISO/IEC 27001:2022 Annex A)

| Control | How the pipeline meets it |
|---|---|
| 8.25 Secure development life cycle | Security checks are built into every change, not added at the end |
| 8.26 Application security requirements | Authorisation and injection requirements are written as tests |
| 8.27 Secure system architecture and engineering principles | Deny by default: unknown key → 401, foreign case → 404 |
| 8.28 Secure coding | Bound SQL parameters; static analysis blocks unsafe patterns |
| 8.29 Security testing in development and acceptance | Automated security tests and scans on every pull request |
| 8.8 Management of technical vulnerabilities | Dependency audit blocks known-vulnerable libraries |
| 8.32 Change management | Changes reach main only through a reviewed, passing pull request |

## Run it yourself

```bash
cd 03-secure-sdlc-pipeline
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest -q            # 6 tests
bandit -r app -ll              # static analysis gate
pip-audit -r requirements.txt  # dependency gate
```

To make the gates mandatory on GitHub: **Settings → Branches → Add branch protection rule** for `main`, tick **Require status checks to pass before merging**, and select the four jobs.

## Demo for interviews

1. Open a pull request that adds string-formatted SQL (as in the evidence above).
2. Show the Static analysis job failing and the merge button blocked.
3. Fix it with a bound parameter and show the checks turn green.
