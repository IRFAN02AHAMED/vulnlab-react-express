# vulnerable-react-sample

A small React + Express storefront ("NovaShop"). The `prod`/`main` branches pin **deliberately old,
known-vulnerable npm packages**; this branch uses current, advisory-free versions. It exists to test dependency-vulnerability scanners — specifically, scanners that claim
to tell you whether a vulnerability is actually *reachable* in your code.

> This is the `dev` branch: the fully fixed version. The original vulnerable fixture lives on
> `prod`/`main`. See [VULNERABILITIES.md](VULNERABILITIES.md) for what was planted and how it was fixed.

## Branch levels

The same app exists at three vulnerability levels, one per branch.

| Branch | Level | State |
|---|---|---|
| `prod`, `main` | High | Original fixture: old pinned packages and every planted flaw |
| `uat` | Medium | Critical/high advisories and code flaws fixed; moderate/low items left in place |
| `dev` | None | Every dependency current, `npm audit` clean, every flaw in VULNERABILITIES.md fixed |

**This branch is `dev` (no known vulnerabilities).** `npm audit` reports 0 vulnerabilities. The sections
below describe the original fixture and the call paths it exercised; on this branch each of them is fixed.

## Why not just a package.json?

Because listing a vulnerable package proves nothing. The interesting question is whether your code
calls the vulnerable function. This sample deliberately does both:

- **server-side**, it calls `ejs.render()`, `lodash.merge()`, `jwt.verify()`, `axios.get()`,
  `qs.parse()`, `node-serialize.unserialize()` and `minimist()` on paths an attacker can trigger;
- **browser-side**, it calls `Handlebars.compile()`, `_.template()` and `marked()` on query-string
  input and injects the result with `dangerouslySetInnerHTML`, and drives `axios.get()` /
  `axios.post()` with a config built from the URL; and
- it **imports but never calls** the dangerous APIs of `nodemailer`, `express` and (for certain
  advisories) `lodash`, `moment`, `axios` and `marked`.

A scanner that only matches version numbers rates all of these the same. A scanner that reads code
should not. That gap is what this fixture measures.

## Layout

```
vulnerable-react-sample/
├── src/                 React UI — one button per vulnerable endpoint
│   ├── App.jsx          renders preview.js output via dangerouslySetInnerHTML
│   ├── preview.js       BROWSER-side sinks (handlebars / lodash.template / marked)
│   ├── api-client.js    BROWSER-side axios (prototype-pollution gadgets, credential leak)
│   ├── main.jsx
│   └── styles.css
├── server/
│   └── index.js         Express API — where the vulnerable calls live
├── docker-compose.yml   Topology: public ingress, Postgres (PII/PCI), Redis (sessions)
├── package.json         All versions pinned exactly, no ranges
├── package-lock.json    Committed on purpose — this is the fixture
├── audit-report.json    npm audit baseline
└── VULNERABILITIES.md   The answer key
```

## Run it

```bash
cp .env.example .env   # then replace the placeholder values
npm install
set -a; . ./.env; set +a
npm run server     # API  → http://localhost:4000 (needs JWT_SECRET and DATABASE_URL)
npm run dev        # UI   → http://localhost:5173
```

`GET /api/fetch` only calls hostnames listed in `FETCH_ALLOWLIST` (comma separated, empty blocks all).
The `?banner=`, `?label=` and `?notes=` query values are rendered as escaped text or sanitized markdown.

## Scan it

```bash
npm audit                 # baseline, human readable
npm run audit:json        # regenerate audit-report.json
```

Then point your scanner at this folder and compare against
[VULNERABILITIES.md](VULNERABILITIES.md) § 6.

Expected result: `found 0 vulnerabilities`.
