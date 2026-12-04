# Security Assessment — ADI Platform (dev)

**Target:** https://adi-platform.dev.coru.com/
**Environment:** Development (AWS ALB, sa-east-1 — `coru-ai-dev-alb`)
**Scope:** Single host, **unauthenticated surface only**
**Date:** 2026-11-18
**Authorization:** Owner-authorized (internal dev environment)
**Method:** Passive recon + low-noise active probing from an isolated toolbox container with egress restricted to the target host. No high-volume (WAF-threshold) testing, no destructive HTTP methods.

---

## Executive summary

The application is **well hardened** for a development environment. It is built on Next.js + Auth.js (NextAuth) with two identity providers (Keycloak OIDC and a direct email/password `credentials` provider), fronted by an AWS ALB. All routes are gated behind authentication middleware, MFA is enforced on accounts, and the HTTP security-header posture is strong.

Three findings were identified on the unauthenticated surface — none critical. The authenticated surface (~90% of the real attack surface: `/api/*`, access control, IDOR, injection) was **not tested** because MFA correctly blocked automated authentication.

| # | Finding | Severity |
|---|---------|----------|
| 1 | No application-layer rate limiting / brute-force protection on login | Medium |
| 2 | CSP `script-src` allows `'unsafe-inline'` and `'unsafe-eval'` | Low-Medium |
| 3 | Auth response discloses a valid credential pair (`mfa_required`) | Low |

---

## Findings

### 1. No brute-force protection on the credentials login (Medium)

**Endpoint:** `POST /api/auth/callback/credentials`

Twelve rapid invalid login attempts against the same account were all processed (HTTP `302 -> /login?error=CredentialsSignin`). No `429`, no account lockout, no backoff, and no rate-limit headers (`RateLimit-*`, `Retry-After`) were observed.

**Evidence:**
```
12 rapid invalid logins -> 302 302 302 302 302 302 302 302 302 302 302 302
rate-limit headers       -> none present
```

**Caveat (honest scope):** This was confirmed at **low volume (12 requests)**. An AWS WAF / ALB rate-based rule could trigger at higher thresholds (hundreds–thousands of requests per window); that threshold was deliberately **not** tested, as it approaches denial-of-service behavior and was outside the agreed low-noise scope.

**Impact:** Without app-layer throttling, credential-stuffing and online brute-force are only limited by whatever (unverified) WAF rule exists. MFA mitigates account takeover, but the login remains an abuse vector (resource consumption, credential validation at scale).

**Remediation:**
- Add application-layer rate limiting + progressive lockout / exponential backoff keyed on account and source IP.
- Add a CAPTCHA or proof-of-work step after N failed attempts.
- Confirm (and document) a WAF rate-based rule as defense-in-depth, not the only control.

---

### 2. CSP allows `unsafe-inline` and `unsafe-eval` in `script-src` (Low-Medium)

**Observed header:**
```
content-security-policy: default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' data: blob: https://widget.dev.coru.com https://connect.facebook.net https://www.facebook.com; ...
```

**Impact:** The CSP is otherwise strong (`frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`), but `'unsafe-inline'` + `'unsafe-eval'` in `script-src` is the weakest link: if an XSS injection point is ever introduced, inline/injected script would execute, nullifying much of the CSP's XSS value.

**Remediation:**
- Move to a **nonce-based** (or hash-based) CSP for scripts. Next.js supports per-request nonces via middleware.
- Remove `'unsafe-eval'` if no dependency strictly requires it.

---

### 3. Authentication response discloses a valid credential pair (Low)

For a **correct** email + password awaiting a second factor, the response is `302 -> /login?error=CredentialsSignin&code=mfa_required`, which is distinguishable from the generic `&code=credentials` returned for invalid credentials.

**Impact:** An attacker who already guessed a valid email/password combination receives explicit confirmation that the pair is valid (the `mfa_required` signal). Value to an attacker is limited (the password is already correct), but ideally the stage error is generic.

**Remediation:** Return a generic error at the MFA stage, or accept as low residual risk given MFA enforcement.

---

## Controls verified as effective (strong posture)

- **MFA enforced** on accounts — valid password alone does not grant a session.
- **HSTS:** `max-age=31536000; includeSubDomains; preload`.
- **CSP present** with `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`.
- **Clickjacking:** `X-Frame-Options: SAMEORIGIN` + CSP `frame-ancestors 'none'` (double protection).
- **Cookies:** `__Host-` / `__Secure-` prefixes, `HttpOnly`, `Secure`, `SameSite=Lax`.
- **MIME sniffing:** `X-Content-Type-Options: nosniff`.
- **Referrer-Policy:** `strict-origin-when-cross-origin`.
- **Permissions-Policy:** restrictive (camera/mic self, geolocation/payment/usb/serial disabled).
- **Cross-Origin-Resource-Policy:** `same-origin`.
- **No version disclosure:** `server: coru` (no stack/version leak). `x-correlation-id` present for traceability.
- **No source maps:** `*.js.map` returns `404`.
- **No client-side secret leaks:** no `NEXT_PUBLIC_*`, `buildId`, or secrets in login HTML.
- **No user enumeration** via login error (generic for invalid credentials).
- **No timing oracle** on login (0.60–0.85s, within network noise).
- **TRACE disabled** (`405`).
- **Clean unauth handling:** protected routes `307 -> /login`; `/api/status` returns `401 {"message":"not authenticated"}`; `/api/auth/session` returns `null`.

---

## Reconnaissance summary

- **DNS:** `adi-platform.dev.coru.com` -> AWS ALB (`coru-ai-dev-alb-701239785.sa-east-1.elb.amazonaws.com`, 15.229.107.176 / 54.207.36.255).
- **Stack:** Next.js + Auth.js (NextAuth); providers: `keycloak` (OIDC) + `credentials` (email/password).
- **Exposed unauthenticated endpoints:** `/login` (200), `/api/auth/providers` (200), `/api/auth/session` (200 `null`), `/api/auth/csrf` (200), `/api/health` (200 `{"status":"ok"}`), `/api/status` (401).
- **All other routes** redirect `307 -> /login` (middleware auth guard).

---

## Scope limitations (not tested)

- **Entire authenticated surface (~90%)**: `/api/*` business endpoints, access control, IDOR, injection, SSRF, file handling — **not tested** (MFA blocked automated auth; owner opted to close at the unauthenticated phase).
- **Keycloak OIDC flow** not traversed.
- **WAF / high-volume thresholds** not probed (DoS-adjacent, out of scope).
- **No destructive methods** issued.

## Recommended next steps

1. Address finding #1 (rate limiting) — highest-value fix.
2. Tighten CSP to nonce-based (finding #2).
3. For a complete assessment, run an **authenticated phase** using a session token from a manually MFA-completed login (or a dedicated throwaway test account), covering `/api/*`, access control and IDOR.

---

## Operational note

A real account password was shared in plaintext during this engagement and confirmed valid. **Rotate that credential.** MFA currently mitigates exposure, but the password should not be reused and should be changed.

---

*Assessment performed with an isolated tooling container (egress restricted to the in-scope host). Findings reflect the unauthenticated surface as of 2026-11-18.*
