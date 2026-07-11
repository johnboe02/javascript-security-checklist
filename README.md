# JavaScript & TypeScript Security Checklist

A comprehensive security checklist for JavaScript and TypeScript applications — Node.js backends, React frontends, and Next.js full-stack apps. Based on OWASP guidelines, real production incidents, and patterns caught by automated code review.

Use this as a PR checklist, onboarding reference, or audit guide.

---

## Table of Contents

- [Input Validation & Injection](#1-input-validation--injection)
- [Authentication & Authorisation](#2-authentication--authorisation)
- [Sensitive Data Exposure](#3-sensitive-data-exposure)
- [XSS (Cross-Site Scripting)](#4-xss-cross-site-scripting)
- [CSRF (Cross-Site Request Forgery)](#5-csrf-cross-site-request-forgery)
- [Dependency Security](#6-dependency-security)
- [Error Handling](#7-error-handling)
- [Logging & Monitoring](#8-logging--monitoring)
- [Node.js Specific](#9-nodejs-specific)
- [React / Frontend Specific](#10-react--frontend-specific)
- [TypeScript Security Patterns](#11-typescript-security-patterns)
- [Payment Integration Security](#12-payment-integration-security)
- [How to Automate This](#how-to-automate-this)

---

## 1. Input Validation & Injection

### SQL Injection

```typescript
// ❌ VULNERABLE — never do this
const results = await db.query(
  `SELECT * FROM users WHERE email = '${email}' AND password = '${password}'`
);

// ✅ SAFE — parameterised query
const results = await db.query(
  "SELECT * FROM users WHERE email = $1 AND password = $2",
  [email, password]
);

// ✅ SAFE — ORM (Prisma)
const user = await prisma.user.findUnique({ where: { email } });
```

**Checklist:**
- [ ] All SQL queries use parameterised placeholders (`$1`, `?`, `:param`)
- [ ] No string concatenation or template literals in query strings
- [ ] ORM raw query methods (`prisma.$queryRaw`, `sequelize.query`) use tagged template literals or prepared statements
- [ ] Input length is validated before use in queries

### NoSQL Injection

```typescript
// ❌ VULNERABLE — MongoDB
const user = await User.findOne({ email: req.body.email });
// Attacker sends: { "email": { "$gt": "" } } → returns all users

// ✅ SAFE — sanitise or validate type
import { isEmail } from "validator";
if (!isEmail(req.body.email)) throw new Error("Invalid email");
const user = await User.findOne({ email: req.body.email });
```

**Checklist:**
- [ ] MongoDB queries validate that input is the expected primitive type
- [ ] `$where` operator is disabled or never used with user input
- [ ] Mongoose `strict: true` is enabled (default but verify it's not disabled)

### Command Injection

```typescript
// ❌ VULNERABLE
const { exec } = require("child_process");
exec(`ffmpeg -i ${userFilePath} output.mp4`);  // path traversal + injection

// ✅ SAFE — use array form, never shell string
const { execFile } = require("child_process");
execFile("ffmpeg", ["-i", sanitizedPath, "output.mp4"]);
```

**Checklist:**
- [ ] Never use `exec()` with user-controlled input
- [ ] Use `execFile()` or `spawn()` with argument arrays instead
- [ ] File paths from user input are validated and sanitised
- [ ] Path traversal patterns (`../`, `%2e%2e`) are blocked

---

## 2. Authentication & Authorisation

### JWT Verification

```typescript
// ❌ VULNERABLE — skips signature verification
const payload = JSON.parse(Buffer.from(token.split(".")[1], "base64").toString());

// ❌ VULNERABLE — algorithm confusion attack
jwt.verify(token, publicKey);  // if alg is not specified, attacker can use "none"

// ✅ SAFE
const payload = jwt.verify(token, process.env.JWT_SECRET, {
  algorithms: ["HS256"],  // explicitly specify allowed algorithm
  issuer: "your-app",
  audience: "your-app",
});
```

**Checklist:**
- [ ] JWT signature is verified on every authenticated request
- [ ] `algorithms` option explicitly specifies allowed algorithms
- [ ] `none` algorithm is never permitted
- [ ] Token expiry (`exp` claim) is set and enforced
- [ ] Refresh token rotation is implemented
- [ ] JWT secret is long (>= 256 bits), random, stored in env vars

### Authorisation Checks

```typescript
// ❌ VULNERABLE — horizontal privilege escalation
app.get("/api/orders/:id", authenticate, async (req, res) => {
  const order = await Order.findById(req.params.id);
  res.json(order);  // any authenticated user can read any order
});

// ✅ SAFE — verify ownership
app.get("/api/orders/:id", authenticate, async (req, res) => {
  const order = await Order.findOne({
    _id: req.params.id,
    userId: req.user.id,  // must belong to the requesting user
  });
  if (!order) return res.status(404).json({ error: "Not found" });
  res.json(order);
});
```

**Checklist:**
- [ ] Every endpoint that returns user data filters by the authenticated user's ID
- [ ] Admin endpoints verify admin role, not just authentication
- [ ] Resource ownership is verified before read/write/delete
- [ ] Role checks happen server-side, never based on client-supplied role claims
- [ ] Authentication middleware is applied to all protected routes

---

## 3. Sensitive Data Exposure

### Secrets in Code

```typescript
// ❌ NEVER commit secrets
const STRIPE_SECRET_KEY = "sk_live_abc123...";
const DB_PASSWORD = "mysecretpassword";

// ✅ Always use environment variables
const STRIPE_SECRET_KEY = process.env.STRIPE_SECRET_KEY;
if (!STRIPE_SECRET_KEY) throw new Error("STRIPE_SECRET_KEY not set");
```

**Checklist:**
- [ ] No API keys, tokens, passwords, or secrets in source code
- [ ] `.env` files are in `.gitignore`
- [ ] `.env.example` exists with placeholder values (not real secrets)
- [ ] Git history is clean — use `git-secrets` or `truffleHog` to scan
- [ ] Secrets are stored in a secret manager (AWS Secrets Manager, Doppler, Vault) in production

### Over-Exposed API Responses

```typescript
// ❌ VULNERABLE — exposes internal fields
const user = await User.findById(id);
res.json(user);  // includes passwordHash, internalNotes, adminFlags

// ✅ SAFE — explicit field selection or DTO
const user = await User.findById(id).select("name email createdAt");
res.json(user);

// Or with Prisma:
const user = await prisma.user.findUnique({
  where: { id },
  select: { id: true, name: true, email: true, createdAt: true },
  // passwordHash, adminFlags NOT selected
});
```

**Checklist:**
- [ ] API responses explicitly select returned fields
- [ ] `passwordHash` / `password` fields never appear in responses
- [ ] Internal metadata (`createdBy`, `adminNotes`, `internalId`) excluded from public responses
- [ ] Serialization layer (DTO/schema) enforced before sending response

---

## 4. XSS (Cross-Site Scripting)

### React

```tsx
// ❌ VULNERABLE
<div dangerouslySetInnerHTML={{ __html: userContent }} />

// ✅ SAFE — React escapes by default
<div>{userContent}</div>

// If HTML rendering is required, sanitise first:
import DOMPurify from "dompurify";
<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(userContent) }} />
```

**Checklist:**
- [ ] `dangerouslySetInnerHTML` is never used with unsanitised user content
- [ ] Content Security Policy (CSP) header is set
- [ ] `eval()` and `new Function()` are not used with user input
- [ ] Markdown renderers sanitise output (DOMPurify or equivalent)
- [ ] `href` values from user input are validated (block `javascript:` protocol)

```typescript
// ❌ VULNERABLE — href injection
<a href={userProvidedUrl}>Click here</a>

// ✅ SAFE
const isSafeUrl = (url: string) => /^https?:\/\//.test(url);
<a href={isSafeUrl(userProvidedUrl) ? userProvidedUrl : "#"}>Click here</a>
```

---

## 5. CSRF (Cross-Site Request Forgery)

```typescript
// ✅ SAFE — CSRF token with csurf middleware
const csrf = require("csurf");
app.use(csrf({ cookie: { httpOnly: true, secure: true, sameSite: "strict" } }));

app.get("/api/form", (req, res) => {
  res.json({ csrfToken: req.csrfToken() });
});

// Alternative: SameSite=Strict cookies (simpler, modern browsers)
res.cookie("session", token, {
  httpOnly: true,
  secure: true,        // HTTPS only
  sameSite: "strict",  // blocks cross-site requests
});
```

**Checklist:**
- [ ] State-mutating endpoints use POST/PUT/PATCH/DELETE (not GET)
- [ ] Session cookies are `SameSite=Strict` or `SameSite=Lax`
- [ ] CSRF tokens are used for form submissions
- [ ] `Origin` or `Referer` header is validated for sensitive operations

---

## 6. Dependency Security

```bash
# Audit your dependencies
npm audit
npm audit --production  # production deps only

# Fix automatically where possible
npm audit fix

# Check for outdated packages
npm outdated
```

**Checklist:**
- [ ] `npm audit` runs in CI and blocks on high/critical vulnerabilities
- [ ] Dependencies are updated regularly (Dependabot or Renovate)
- [ ] `package-lock.json` is committed and pinned
- [ ] No unmaintained packages with known CVEs
- [ ] Dev dependencies are not bundled in production builds

---

## 7. Error Handling

```typescript
// ❌ VULNERABLE — exposes internals
app.use((err, req, res, next) => {
  res.status(500).json({
    message: err.message,    // may contain DB connection strings
    stack: err.stack,        // reveals file paths and library versions
    sql: err.sql,            // Sequelize sometimes attaches the failing query
  });
});

// ✅ SAFE
app.use((err, req, res, next) => {
  const errorId = crypto.randomUUID();
  logger.error({ errorId, err }, "Unhandled error");
  
  res.status(err.statusCode ?? 500).json({
    error: err.isOperational ? err.message : "An unexpected error occurred",
    errorId,  // reference for support — not internal details
  });
});
```

**Checklist:**
- [ ] Stack traces never appear in API responses
- [ ] Error messages don't contain database connection strings or query text
- [ ] A unique error ID is returned so errors can be correlated in logs
- [ ] Operational errors (validation, 404s) vs programmer errors are distinguished

---

## 8. Logging & Monitoring

```typescript
// ❌ BAD — logs PII and secrets
logger.info(`User login: ${JSON.stringify(req.body)}`);
// req.body contains: { email: "user@example.com", password: "secret123" }

// ✅ SAFE — log only safe fields
logger.info({ userId: user.id, action: "login", ip: req.ip }, "User logged in");
```

**Checklist:**
- [ ] Passwords, tokens, and credit card numbers are never logged
- [ ] Request bodies are not logged verbatim (may contain PII)
- [ ] Log entries include a correlation ID for request tracing
- [ ] Logs are sent to a centralised service (not stdout only)
- [ ] Sensitive fields are masked in log formatters

---

## 9. Node.js Specific

```typescript
// ❌ VULNERABLE — prototype pollution
function merge(target, source) {
  for (const key in source) {
    target[key] = source[key];  // attacker can set __proto__
  }
}

// ✅ SAFE
function merge(target, source) {
  const safeSource = Object.create(null);
  Object.assign(safeSource, source);
  for (const key of Object.keys(safeSource)) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") continue;
    target[key] = safeSource[key];
  }
}
```

**Checklist:**
- [ ] `child_process.exec()` is not used with user input
- [ ] `eval()`, `new Function()`, `setTimeout(string)` not used
- [ ] Prototype pollution is guarded in merge/extend utilities
- [ ] `http` module is not used in production (use `https`)
- [ ] Rate limiting is applied to all public endpoints
- [ ] Helmet.js (or equivalent) sets secure HTTP headers

---

## 10. React / Frontend Specific

**Checklist:**
- [ ] No sensitive data (tokens, secrets, private keys) in frontend bundles
- [ ] Environment variables prefixed `NEXT_PUBLIC_` / `REACT_APP_` are genuinely public
- [ ] React DevTools is disabled in production builds
- [ ] Source maps are not publicly accessible in production
- [ ] `localStorage` and `sessionStorage` don't contain sensitive tokens (use `httpOnly` cookies)
- [ ] Third-party scripts are loaded from trusted sources with SRI hashes

---

## 11. TypeScript Security Patterns

```typescript
// ❌ Unsafe — bypasses type system
function processInput(data: any) {
  data.delete();  // no type check
}

// ✅ Safe — validate before use
function processInput(data: unknown) {
  if (!isValidData(data)) throw new Error("Invalid input");
  data.delete();  // now type-safe
}

// ❌ Type assertion without validation
const user = JSON.parse(response) as User;
user.deleteAccount();  // no guarantee this is actually a User

// ✅ Zod schema validation
import { z } from "zod";
const UserSchema = z.object({ id: z.string(), email: z.string().email() });
const user = UserSchema.parse(JSON.parse(response));  // throws if invalid
```

**Checklist:**
- [ ] `any` type is avoided — use `unknown` with type guards
- [ ] External data (API responses, user input) is validated with Zod/Yup/Joi before use
- [ ] Type assertions (`as Type`) are not used on untrusted data
- [ ] `strict: true` is set in `tsconfig.json`

---

## 12. Payment Integration Security

For Razorpay, Stripe, and similar payment providers.

```typescript
// ❌ VULNERABLE — no signature verification
app.post("/webhook/razorpay", async (req, res) => {
  await processPayment(req.body);  // attacker can fake payment events
  res.json({ received: true });
});

// ✅ SAFE — verify before processing
import crypto from "crypto";

app.post("/webhook/razorpay",
  express.raw({ type: "application/json" }),  // raw body for signature
  async (req, res) => {
    const signature = req.headers["x-razorpay-signature"] as string;
    const expectedSig = crypto
      .createHmac("sha256", process.env.RAZORPAY_WEBHOOK_SECRET!)
      .update(req.body)
      .digest("hex");
    
    if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expectedSig))) {
      return res.status(400).json({ error: "Invalid signature" });
    }
    
    await processPayment(JSON.parse(req.body.toString()));
    res.json({ received: true });
  }
);
```

**Checklist:**
- [ ] Webhook signatures verified with `crypto.timingSafeEqual()` (timing-safe comparison)
- [ ] Payment amounts calculated server-side, never from client request
- [ ] Currency amounts stored as integers (paise/cents), not floats
- [ ] Webhook events are idempotent (same event processed twice = same result)
- [ ] Webhook endpoint uses `express.raw()` middleware (not `express.json()`)
- [ ] Failed payments are logged with full details for reconciliation

---

## How to Automate This

Manually running through this checklist on every PR is unsustainable. I automate it with:

### Mesrai — AI Code Review
[Mesrai](https://mesrai.com) catches most of the above automatically on every PR. The [security hardening rule bucket](https://marketplace.mesrai.com/library) covers injection, auth bypass, sensitive data exposure, and error handling. I add custom rules for payment-specific patterns.

- [Start free trial (14 days)](https://app.mesrai.com)
- [Browse security rules](https://marketplace.mesrai.com/library)
- [Setup guide](https://docs.mesrai.com)

### ESLint Security Plugins

```bash
npm install --save-dev eslint-plugin-security eslint-plugin-no-secrets
```

```json
// .eslintrc.json
{
  "plugins": ["security", "no-secrets"],
  "extends": ["plugin:security/recommended"],
  "rules": {
    "no-secrets/no-secrets": "error"
  }
}
```

### npm audit in CI

```yaml
# .github/workflows/security.yml
- name: Security audit
  run: npm audit --audit-level=high
```

### Snyk (for dependency scanning)

```bash
npx snyk test
npx snyk monitor  # continuous monitoring
```

---

## References

- [OWASP Top 10](https://owasp.org/Top10/)
- [OWASP Node.js Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Nodejs_Security_Cheat_Sheet.html)
- [Mesrai Rule Library — Security](https://marketplace.mesrai.com/library) — 100+ security rules for JS/TS
- [Mesrai](https://mesrai.com) — automate this checklist on every PR

---

*Maintained by [@johnboe02](https://github.com/johnboe02). Issues and PRs welcome.*
