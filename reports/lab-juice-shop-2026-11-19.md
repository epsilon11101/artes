# Security Assessment Report — Local Lab (Smoke Test)

**Engagement type:** Internal validation / tooling smoke test
**Date:** 2026-11-19
**Tester (orchestrator):** Claude Code, driving the ARTEX toolbox container
**Target:** OWASP Juice Shop — local practice instance (owned by tester)
**Host/IP:** `juice` / 192.168.166.2:3000 (Docker internal network `artex_lab`)
**Authorization:** Target is a disposable lab container stood up by the tester. No external authorization required.
**Isolation:** Toolbox and target run on an `internal` Docker network with no route to the internet or the LAN. Egress to the internet was tested and blocked.

> Purpose: validate the orchestrator + toolbox workflow end to end before testing authorized production domains. This is not an assessment of any real system.

---

## Summary of findings

| # | Finding | Severity | Status |
|---|---------|----------|--------|
| 1 | SQL injection in login leads to authentication bypass (admin) | Critical | Confirmed (exploited) |
| 2 | Overly permissive CORS policy (`Access-Control-Allow-Origin: *`) | Medium | Confirmed |
| 3 | Missing Content-Security-Policy and HSTS headers | Low–Medium | Confirmed |

Positive observations: `X-Content-Type-Options: nosniff` and `X-Frame-Options: SAMEORIGIN` are present.

---

## 1. SQL injection → authentication bypass (Critical)

**Endpoint:** `POST /rest/user/login`
**Class:** CWE-89 (SQL Injection), resulting in CWE-287 authentication bypass.

The `email` field is concatenated into a SQL query without parameterization. A crafted
value closes the string and comments out the password check, authenticating as the first
matching user — the administrator.

**Request (payload):**
```
POST /rest/user/login
Content-Type: application/json

{"email":"' OR 1=1--","password":"x"}
```

**Result:** `HTTP/1.1 200 OK`, 784-byte JSON body containing a valid session token.
Decoding the returned JWT payload yields:
```
"email":"admin@juice-sh.op"  "role":"admin"
```

**Control (proves the bypass):** a normal invalid login
(`{"email":"nope@x.com","password":"wrong"}`) returns `HTTP/1.1 401`.
Same endpoint, same shape — only the injection returns 200 with an admin token.

**Impact:** full authentication bypass and administrative account takeover with no credentials.

**Remediation:**
- Use parameterized queries / prepared statements or an ORM; never concatenate user input into SQL.
- Add input validation and a server-side allowlist for the email field format.
- Enforce generic auth errors and rate limiting on the login endpoint.

---

## 2. Overly permissive CORS (Medium)

**Evidence:** every response includes `Access-Control-Allow-Origin: *`.

**Impact:** any origin can read responses from the API in a browser context. Combined with
token handling, this widens the blast radius of XSS and token theft.

**Remediation:** reflect only an explicit allowlist of trusted origins; never pair `*` with credentialed requests.

---

## 3. Missing CSP and HSTS headers (Low–Medium)

**Evidence (headers present on `GET /`):**
```
X-Content-Type-Options: nosniff
X-Frame-Options: SAMEORIGIN
Feature-Policy: payment 'self'
```
No `Content-Security-Policy` and no `Strict-Transport-Security` were returned.

**Impact:** absence of CSP removes a key defense-in-depth layer against XSS; absence of HSTS
allows downgrade/stripping on a TLS deployment.

**Remediation:** add a strict `Content-Security-Policy`, and `Strict-Transport-Security` once served over TLS.

---

## Methodology

1. Service discovery — `nmap -Pn -sT -sV -p 3000` against the target.
2. Passive analysis — HTTP response header review.
3. Active testing — targeted authentication-bypass probe on the login API, with a control request.

## Tooling

ARTEX toolbox image (`artex:local`): nmap, curl, nuclei, httpx, sqlmap, ffuf, dalfox, bbot, katana, subfinder, Playwright.
Note: nuclei template-based scanning was unavailable in the isolated lab (no egress to fetch templates). Templates will be pre-seeded for controlled-egress production testing.
