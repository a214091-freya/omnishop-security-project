# OmniShop Security Audit & Remediation

Course project for **TTTN3133 Secure Programming** — Case Study 6: *OmniShop Cloud E-Commerce & Merchant Microservice API*.

This repository contains two builds of the same demo application:

- **`vulnerable/`** — the original app, running on **port 3000**, containing six deliberate security flaws.
- **`secure/`** — the refactored app, running on **port 3001**, with all six flaws fixed.

Running both side by side lets you launch each attack against `:3000` and watch the same attack be blocked on `:3001`.

> ⚠️ **For educational use only.** The `vulnerable/` build is intentionally insecure. Run it locally on your own machine — never deploy it to a public server.

---

## Group 4 — FOUR MANGO

| Member | Matric No. | Role |
|---|---|---|
| HAN XIZHE | A214063 | Security Architect |
| ZHANG XIAOYUE | A214091 | Web & DB Auditor |
| LEI TANQUANZI | A214090 | Systems & Ops Engineer |
| HE HOULE | A214085 | API & Crypto · SAST Lead |

---

## Requirements

- **Node.js ≥ 22.5** (the app uses the built-in `node:sqlite` module — older versions will not run it).
- No external database needed; each build creates its own in-memory / local SQLite data.

Check your version:

```bash
node -v
```

---

## How to run

Open **two terminals** — one for each build.

**Terminal 1 — vulnerable build (port 3000):**

```bash
cd omnishop-demo/vulnerable
npm install
node server.js
```

**Terminal 2 — secure build (port 3001):**

```bash
cd omnishop-demo/secure
npm install
node server.js
```

Then open:
- Vulnerable app → http://localhost:3000
- Secure app → http://localhost:3001

---

## The six vulnerabilities

| # | Vulnerability | OWASP Top 10 (2021) | Fixed in |
|---|---|---|---|
| 1 | DOM-based XSS | A03 Injection | `secure/public/product.html` |
| 2 | IDOR (unauthorized invoice access) | A01 Broken Access Control | `secure/server.js` |
| 3 | Insecure file upload → RCE | A04 Insecure Design | `secure/server.js` |
| 4 | Permissive CORS | A05 Security Misconfiguration | `secure/server.js` |
| 5 | SQL Injection (ORDER BY) | A03 Injection | `secure/server.js` |
| 6 | Missing CSRF protection | A01 Broken Access Control | `secure/server.js` |

---

## Demo commands (attack on :3000 vs blocked on :3001)

### Flaw 1 — DOM-based XSS
Open in a browser:
```
http://localhost:3000/product.html#comment=< img src=x onerror=alert(document.cookie)>
```
`:3000` runs the script and leaks the session cookie. On `:3001` the same link is shown as plain text (fixed with `textContent` instead of `innerHTML`).

### Flaw 2 — IDOR
```bash
curl http://localhost:3000/api/orders/2/pdf
curl http://localhost:3000/api/orders/1/pdf
```
`:3000` returns other users' invoices. On `:3001` the request requires login and returns 403 if the order is not yours.

### Flaw 3 — Insecure file upload
```bash
echo hello > shell.php
curl -F "avatar=@shell.php" http://localhost:3000/merchant/avatar/upload
curl http://localhost:3000/uploads/shell.php
```
`:3000` stores and serves `shell.php`. On `:3001` the upload is rejected by an extension allow-list and a file magic-number check.

### Flaw 4 — Permissive CORS
```bash
curl -I -H "Origin: http://evil.com" http://localhost:3000/merchant/sales
```
`:3000` returns `Access-Control-Allow-Origin: *` with credentials. On `:3001` no CORS headers are returned for an untrusted origin (origin allow-list).

### Flaw 5 — SQL Injection (ORDER BY)
```bash
curl "http://localhost:3000/api/products?sort=price%20DESC"
curl "http://localhost:3000/api/products?sort=price%20ASC"
```
On `:3000` the sort input is executed as SQL (row order changes). On `:3001` the sort parameter is validated against a column allow-list.

### Flaw 6 — Missing CSRF protection
```bash
curl -c cookie.txt -X POST -d "username=alice&password=password123" http://localhost:3000/login
curl -b cookie.txt -X POST -d "bank_account=HACKER-ACCOUNT-999" http://localhost:3000/merchant/settings/bank-account
curl -b cookie.txt http://localhost:3000/me
```
On `:3000` the payout account is changed with only a session cookie. On `:3001` login issues a CSRF token, the request is rejected without it, and the session cookie is set to `SameSite=strict`.

---

## Static analysis (SAST)

We scanned both builds with **Semgrep** (Docker, rule sets `p/javascript` + `p/owasp-top-ten`):

```bash
docker run --rm -v "%cd%:/src" semgrep/semgrep semgrep scan \
  --config "p/javascript" --config "p/owasp-top-ten" /src/vulnerable
```

Semgrep flagged session-cookie hardening and a hard-coded secret, but **missed all six core flaws (false negatives)** — they were found by manual review. Full analysis is in the project report.

---

## Deliverables

- **Source code:** this repository
- **Report & slides:** submitted separately via the course platform
