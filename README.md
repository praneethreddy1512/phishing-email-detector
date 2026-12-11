# Phishing Email Detector

A web app that analyzes an email and tells you how likely it is to be phishing, **which rules fired and why**, and what to do.

- **Frontend:** Next.js 15 (App Router, React 19) — `client/`
- **Backend:** Express API with a rule-based detection engine — `server/`

Detection is entirely rule-based (regex/phrase patterns, domain and URL inspection, header analysis, and rule combinations). There is no machine learning.

## Features

- Paste raw email source, upload an `.eml` file, or enter From / To / Subject / Body by hand
- Score from 0 to 100 and a risk level (Low Risk, Needs Review, Suspicious, High Risk)
- Shows every rule that fired, how many points it added, and why
- Inspects links without visiting them (look-alike domains, IP addresses, shorteners, punycode, mismatched link text)
- Detects HR/payroll, IT help desk, executive (BEC) and brand impersonation
- Includes built-in sample emails for a quick demo
- Has no external services, API keys or database, so it runs fully offline

## Prerequisites

| Tool | Version | Check with |
|---|---|---|
| [Node.js](https://nodejs.org/) | 18 or newer (tested on 22) | `node -v` |
| npm | comes with Node.js | `npm -v` |
| Git | any recent version | `git --version` |

You don't need any other setup: no database, no API keys and no `.env` file.

## Installation and setup

**1. Clone the repository**

```bash
git clone https://github.com/praneethreddy1512/phishing-email-detector.git
cd phishing-email-detector
```

**2. Install dependencies**

This installs the root, `server/` and `client/` dependencies in one step:

```bash
npm run install:all
```

<details>
<summary>Or install each part manually</summary>

```bash
npm install
cd server && npm install && cd ..
cd client && npm install && cd ..
```
</details>

## Running the application

### Development mode (recommended for testing)

```bash
npm run dev
```

This starts both services together:

| Service | URL |
|---|---|
| Web app (Next.js) | http://localhost:3000 |
| API (Express) | http://localhost:4000 |

Open **http://localhost:3000** in your browser. Press `Ctrl + C` to stop both services.

### Production mode

```bash
npm run build   # build the Next.js frontend
npm start       # serve the API and the built frontend
```

### Running the services separately (optional)

```bash
# Terminal 1: API
cd server
npm run dev

# Terminal 2: Web app
cd client
npm run dev
```

## Using the app

1. Open http://localhost:3000.
2. Choose one of these inputs:
   - **Click one of the "Try a sample" emails.** This is the fastest way to see the detector in action.
   - **Paste raw email source.** In Gmail use *⋮ → Show original*. In Outlook use *View → View message source*.
   - **Upload an `.eml` file** with the *Upload .eml* button, or drag and drop it.
   - **Fill in the fields** (From, To, Subject, Body) manually.
3. Click **Analyze email**. The result shows the score, the risk level, each module's findings, any combination rules that fired, and advice.

Tip: filling in the **To** address turns on the checks for fake "internal" senders (HR, IT, executives) and look-alike company domains.

### Trying the API directly

```bash
curl http://localhost:4000/api/health

curl -X POST http://localhost:4000/api/analyze \
  -H "Content-Type: application/json" \
  -d "{\"from\":\"PayPal Security <alert@paypa1-secure.xyz>\",\"subject\":\"Urgent: verify your account\",\"body\":\"Your account will be suspended in 24 hours. Verify your password here: http://paypa1-secure.xyz/login\"}"
```

## Running tests

```bash
npm test
```

This runs the unit tests and the calibration tests (45 tests in total) with Node's built-in test runner. The calibration suite checks 24 realistic emails (phishing, BEC and legitimate look-alikes) against their expected risk levels.

## Project structure

```
phishing-email-detector/
├── package.json            # root scripts (install:all, dev, start, build, test)
├── client/                 # Next.js 15 frontend
│   ├── app/
│   │   ├── page.js         # main UI: input forms and samples
│   │   ├── components/Results.js
│   │   ├── layout.js
│   │   └── globals.css
│   └── next.config.mjs     # proxies /api/* to the Express server
└── server/                 # Express API
    ├── src/
    │   ├── index.js        # entry point (port 4000)
    │   ├── app.js          # routes: /api/analyze, /api/samples, /api/health
    │   ├── parser.js       # raw email / .eml parsing
    │   ├── samples.js      # demo emails
    │   └── engine/         # detection engine (see below)
    └── test/               # unit + calibration tests
```

## Troubleshooting

| Problem | Fix |
|---|---|
| `Port 3000/4000 is already in use` | Stop the other process, or run with a different port: `PORT=4001 npm --prefix server run dev`. Then start the client with `API_URL=http://localhost:4001`. |
| The page loads but analysis fails or shows a network error | Make sure the API is running on port 4000. `npm run dev` starts both services. |
| `concurrently: not found` or `next: not found` | Dependencies are missing. Run `npm run install:all` again. |
| Errors about unsupported syntax | Upgrade to Node.js 18 or newer. |
| Setting environment variables on Windows PowerShell | Use `$env:PORT=4001; npm --prefix server run dev` |

## Detection engine (`server/src/engine/`)

```
parsed email ─► context (sender, recipient org, SPF/DKIM/DMARC, identity claims)
             ─► 6 analyzer modules ─► capped, diminishing per-module scores
             ─► combination rules  ─► bonus points + minimum-score floors
             ─► score 0–100 + risk level + full explanation
```

| Module | Max | Looks at |
|---|---|---|
| `SenderRiskAnalyzer` | 20 | Look-alike / cousin domains (of brands *and* of your org), display-name tricks, Reply-To / Return-Path mismatch, SPF/DKIM/DMARC failures, lure-word domains, risky TLDs, random addresses |
| `URLRiskAnalyzer` | 25 | Parsed with the WHATWG `URL` API, never fetched: raw / encoded IPs, `@` userinfo trick, punycode, encoded hosts, double encoding, brand look-alikes and brand-in-subdomain, shorteners, free hosting, redirects / embedded URLs, link text ≠ destination, login paths on untrusted domains, `http://`, `javascript:`/`data:` links |
| `ContentRiskAnalyzer` | 20 | Password / OTP / personal-data requests (verb + object in the same sentence, negation-aware), account verification, employee / payroll detail verification, salary-account and bank-detail changes, gift cards, crypto, wire requests, confidential data (W-2), embedded forms. Topics such as salary, invoice, HR policy and IT are tracked as context but score 0 on their own |
| `ImpersonationAnalyzer` | 15 | Claims to be a brand, HR/payroll, IT/help desk or an executive, checked against the real sender (webmail, outside the recipient's org, redirected replies) |
| `SocialEngineeringAnalyzer` | 10 | Urgency, deadlines, account threats, **payroll-delay threats**, secrecy, authority pressure, rewards, unexpected bonus/raise notices, generic greetings |
| `AttachmentRiskAnalyzer` | 10 | Double extensions, executables/scripts, HTML/SVG, disk images, macro files, password-protected archives |

Within a module, the strongest finding counts in full and each further finding counts half as much as the one before, capped at the module maximum. This keeps related indicators from being double-counted.

### Combination rules (`combinations.js`)

These raise risk only when *related* indicators appear together. Each adds bonus points (30 at most in total) and can lift the score to a minimum level:

| Rule | Fires when | Min score |
|---|---|---|
| A. HR / payroll phishing | salary / portal / HR topic + HR claim or portal + link to an unrelated or suspicious domain + login request | 75 (50 if nothing else is anomalous) |
| Payroll diversion | salary-account / direct-deposit change + unverifiable sender | 75 |
| Payroll pressure | salary notice + payroll-delay threat + portal / login push | 30 |
| B. Account verification | verify account / credentials + urgency / deadline / threat + suspicious destination | 75 |
| Verification pressure | same as B, but the link can't be checked (e.g. a pasted "[Verify Your Account]" button whose web address was lost): verify request + threat + deadline/urgency + button | 65 (50 with fewer pressure tactics) |
| C. Invoice fraud (BEC) | invoice / wire + changed bank details + suspicious, mismatched or webmail sender | 75 |
| D. Brand + credentials | credential or verification request + brand claim + sender or links not that brand | 75 |
| Executive BEC | executive claim + money or data request + secrecy / urgency / webmail; or gift cards + pressure | 75 |
| IT credential phishing | IT claim or mailbox topic + login / verify + suspicious link, form or sender | 75 |
| Document lure | "shared document" / voicemail + login + unverified link | 75 / 50 |
| Threat + sensitive data, confidential data request, compensation lure, risky attachment + pretext, spoofed identity (SPF/DMARC fail + identity claim) | | 50–75 |

Business terms alone never trigger a rule. A real internal payslip notice that links to Workday scores 0.

### Risk levels

| Score | Level |
|---|---|
| 0–29 | Low Risk |
| 30–49 | Needs Review |
| 50–74 | Suspicious |
| 75–100 | High Risk |

### Tuning

All weights live in `server/src/engine/config.js`: module limits, per-rule points, combination bonuses and floors, the diminishing factor, and the level thresholds. Phrase patterns are in `lexicon.js`, and domain lists (brands, trusted HR/payroll SaaS, shorteners, free hosting, risky TLDs) are in `domains.js`. After changing weights, run `npm test`. `server/test/fixtures.js` contains 24 calibration emails (phishing, BEC and legitimate look-alikes) with their expected levels.

## API

`POST /api/analyze` with JSON, either the raw source:

```json
{ "raw": "From: ...\nSubject: ...\n\nbody" }
```

or individual fields (all optional except subject or body):

```json
{ "from": "\"HR\" <hr@example-hr.com>", "replyTo": "...", "to": "you@example.com", "subject": "...", "body": "text or HTML" }
```

The response includes:
- `score` and `riskLevel` (`{ key, label }`); `verdict` is kept for backward compatibility (`phishing` / `suspicious` / `safe`)
- `modules[]`: each module's score, its maximum, and its findings, with points and actual contribution
- `combinations[]`: the triggered rules, the conditions that met, bonus points and floor; `floorApplied` when a floor raised the score
- `suspiciousPhrases[]`, `sender` (addresses, SPF/DKIM/DMARC, identity claims), `urls[]` (per-link host and flags)
- `signals[]` (a flat list of every scored indicator) and `advice[]`

Also: `GET /api/samples` (demo emails) and `GET /api/health`.

## Configuration

| Variable | Where | Default |
|---|---|---|
| `PORT` | server | `4000` |
| `CORS_ORIGIN` | server | `http://localhost:3000` |
| `API_URL` | client (Next.js rewrite target) | `http://localhost:4000` |

## Limitations

- Links are never visited, so there is no live reputation check, domain-age lookup, or redirect following. Adding a reputation API (such as Google Safe Browsing) would be the natural next step.
- Without headers or a **To** address, sender and organization checks have less to work with. The engine leans on content and URL rules instead.
- Rules are tuned for English-language email.
- No automated check is perfect. Treat the result as guidance, not a guarantee.
