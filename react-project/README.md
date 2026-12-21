# vulnerable-react-sample

A small React + Express storefront ("NovaShop") pinned to **deliberately old, known-vulnerable npm
packages**. It exists to test dependency-vulnerability scanners — specifically, scanners that claim
to tell you whether a vulnerability is actually *reachable* in your code.

> ⚠️ **Deliberately insecure. Local use only.** Never deploy this, never expose it to a network,
> never copy its patterns. See [VULNERABILITIES.md](VULNERABILITIES.md) for the full list.

## Branch levels

The same app exists at three vulnerability levels, one per branch.

| Branch | Level | State |
|---|---|---|
| `prod`, `main` | High | Original fixture: old pinned packages and every planted flaw |
| `uat` | Medium | Critical/high advisories and code flaws fixed; moderate/low items left in place |
| `dev` | None | Every dependency current, `npm audit` clean, every flaw in VULNERABILITIES.md fixed |

**This branch is `uat` (medium).** Libraries were upgraded to the lowest versions with no critical or
high advisory, and the injection, deserialization, SSRF, SQL, JWT and XSS flaws in the code are fixed.
Hard-coded secret, MD5 token, `qs`/`minimist`/`moment`/`nodemailer` usage and the browser-side axios
options remain. See [VULNERABILITIES.md](VULNERABILITIES.md) section 9 for the status of each item.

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
npm install
npm run server     # API  → http://localhost:4000
npm run dev        # UI   → http://localhost:5173
```

Trigger the browser-side sinks with a crafted URL, e.g.
`http://localhost:5173/?banner=<p>{{user}}</p>&label=<span><%= user %></span>&notes=hello`.

## Scan it

```bash
npm audit                 # baseline, human readable
npm run audit:json        # regenerate audit-report.json
```

Then point your scanner at this folder and compare against
[VULNERABILITIES.md](VULNERABILITIES.md) § 6.

**Never run `npm audit fix`** on `prod`/`main` — it upgrades the pinned packages and destroys the fixture.
