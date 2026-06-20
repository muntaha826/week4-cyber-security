# Week 4: Advanced Threat Detection & Web Security Enhancements

> Cybersecurity Internship — Node.js Express Application  
> Building on Week 2 & 3 foundations with advanced security layers

---

## Goal

Implement advanced security measures, detect threats in real-time, and secure API endpoints against brute-force attacks, unauthorized access, and script injection.

---

## Tasks Completed

| # | Task | Status |
|---|------|--------|
| 1 | Intrusion Detection & Monitoring | ✅ Done |
| 2a | Rate Limiting (express-rate-limit) | ✅ Done |
| 2b | CORS Configuration | ✅ Done |
| 2c | API Key Authentication | ✅ Done |
| 3 | CSP & HSTS Security Headers | ✅ Done |

---

## Tech Stack

- **Runtime:** Node.js
- **Framework:** Express.js
- **Security Packages:**
  - `helmet` — security headers (CSP, HSTS, XSS protection)
  - `express-rate-limit` — brute-force protection
  - `cors` — cross-origin request control
  - `bcrypt` — password hashing
  - `jsonwebtoken` — JWT authentication
  - `validator` — input validation
  - `winston` — security logging

---

## Project Structure

```
week4-cyber-security/
├── app.js           # Main application with all security features
├── security.log     # Auto-generated log file (created on first run)
├── package.json
└── README.md
```

---

## Setup & Installation

### 1. Clone the repository
```bash
git clone https://github.com/YOUR_USERNAME/week4-cyber-security.git
cd week4-cyber-security
```

### 2. Install dependencies
```bash
npm install
```

### 3. Run the application
```bash
node app.js
```

App runs on: `http://localhost:4000`

---

## API Endpoints

| Method | Route | Protection | Description |
|--------|-------|------------|-------------|
| POST | `/signup` | Rate limit | Register new user |
| POST | `/login` | Rate limit + Intrusion detection | Login and get JWT token |
| GET | `/profile` | JWT token required | View logged-in user profile |
| GET | `/show-users` | API key required | List all users (admin only) |

---

## Security Features

### Task 1 — Intrusion Detection & Monitoring

Tracks failed login attempts per email address in memory. After **5 failed attempts**, the account is locked for **15 minutes** and an alert is written to `security.log`.

**How it works:**
- Every wrong password/email increments a counter
- At 5 failures → `INTRUSION ALERT` logged + account blocked
- Successful login resets the counter
- Block expires automatically after 15 minutes

**Note:** Fail2Ban and OSSEC are Linux-only system tools and cannot run on Windows. This implementation achieves the same result inside Node.js, which is the standard approach for Express applications.

**Test:**
```bash
for i in {1..6}; do
  curl -s -X POST http://localhost:4000/login \
  -H "Content-Type: application/json" \
  -d '{"email":"test@test.com","password":"wrong"}'
  echo ""
done
```

Expected: attempts 1–5 return `Invalid email or password`, attempt 6 returns `Account temporarily locked`.

Check the log:
```bash
cat security.log
```

---

### Task 2a — Rate Limiting

Uses `express-rate-limit` to restrict requests per IP address, preventing brute-force attacks even when the attacker rotates email addresses.

| Limiter | Route | Limit |
|---------|-------|-------|
| Global | All routes | 100 requests / 15 min |
| Auth | /login, /signup | 10 requests / 15 min |

**Test:**
```bash
for i in {1..12}; do
  curl -s -o /dev/null -w "%{http_code}\n" \
  -X POST http://localhost:4000/login \
  -H "Content-Type: application/json" \
  -d '{"email":"test@test.com","password":"wrong"}'
done
```

Expected: first 10 return `401`, requests 11–12 return `429 Too Many Requests`.

---

### Task 2b — CORS Configuration

Restricts which origins (websites) can make requests to the API from a browser. Only whitelisted origins receive the `Access-Control-Allow-Origin` header.

**Allowed origins:** `http://localhost:3000`, `http://localhost:4000`  
**Allowed methods:** GET, POST  
**Allowed headers:** Content-Type, Authorization, x-api-key

**Test — allowed origin:**
```bash
curl -I http://localhost:4000/signup \
-H "Origin: http://localhost:3000"
```
Expected: `Access-Control-Allow-Origin: http://localhost:3000` appears in response.

**Test — blocked origin:**
```bash
curl -I http://localhost:4000/signup \
-H "Origin: http://evil.com"
```
Expected: no `Access-Control-Allow-Origin` header in response.

---

### Task 2c — API Key Authentication

The `/show-users` admin route is protected by an API key sent in the `x-api-key` request header. Without the correct key, access is denied with a 401 error.

**Test — without key (blocked):**
```bash
curl http://localhost:4000/show-users
```

**Test — with wrong key (blocked):**
```bash
curl -H "x-api-key: wrongkey" http://localhost:4000/show-users
```

**Test — with correct key (allowed):**
```bash
curl -H "x-api-key: my-api-key-12345" http://localhost:4000/show-users
```

---

### Task 3 — Security Headers (CSP + HSTS)

Configured via `helmet()` with explicit directives.

**Content Security Policy (CSP)** — tells the browser which sources are trusted for scripts, styles, and resources. Blocks XSS attacks by rejecting inline scripts and external sources.

| Directive | Value | Purpose |
|-----------|-------|---------|
| default-src | 'self' | Only load resources from same origin |
| script-src | 'self' | No inline or external JavaScript |
| style-src | 'self' | No external stylesheets |
| object-src | 'none' | Block Flash and browser plugins |
| upgradeInsecureRequests | — | Auto-upgrade HTTP to HTTPS |

**HTTP Strict Transport Security (HSTS)** — forces browsers to always use HTTPS for 1 year, even if the user types `http://` manually.

| Option | Value | Purpose |
|--------|-------|---------|
| maxAge | 31536000 | Enforce for 1 year |
| includeSubDomains | true | Apply to all subdomains |
| preload | true | Allow browser preload list |

**Test:**
```bash
curl -I http://localhost:4000/signup
```

Expected headers in response:
```
Content-Security-Policy: default-src 'none'...
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
X-Content-Type-Options: nosniff
X-Frame-Options: SAMEORIGIN
```

**Note:** HSTS does not visually enforce on localhost since HTTPS is not configured locally. The header is correctly sent and would fully enforce on a production server with HTTPS.

---

## Security Log

All events are written to `security.log` automatically:

```
info: Server started
info: Signup attempt: test@test.com
info: New user registered: test@test.com
warn: Failed login attempt #1 for: test@test.com
warn: Failed login attempt #5 for: test@test.com
warn: INTRUSION ALERT: test@test.com blocked for 15 minutes after 5 failed attempts
warn: Blocked login attempt for: test@test.com
warn: Invalid API key attempt from IP: ::1
```

---

## What Changed from Week 3

| Feature | Week 3 | Week 4 |
|---------|--------|--------|
| Failed login handling | No tracking | Blocked after 5 attempts |
| Request limiting | None | 100 global / 10 auth per 15 min |
| CORS | None | Whitelisted origins only |
| Admin route protection | None | API key required |
| Security headers | Basic helmet() | Full CSP + HSTS configured |

---

## Dependencies

```json
{
  "express": "^4.x",
  "helmet": "^7.x",
  "express-rate-limit": "^7.x",
  "cors": "^2.x",
  "bcrypt": "^5.x",
  "jsonwebtoken": "^9.x",
  "validator": "^13.x",
  "winston": "^3.x"
}
```

Install all:
```bash
npm install express helmet express-rate-limit cors bcrypt jsonwebtoken validator winston
```
