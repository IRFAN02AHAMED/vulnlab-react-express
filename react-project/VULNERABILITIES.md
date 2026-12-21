# Known vulnerabilities in this sample

Every weakness in this project is **deliberate**. This file is the answer key: it lists what was
planted, where, and what a dependency scanner is expected to say about it.

> ⚠️ **Do not deploy this application. Do not run `npm audit fix`.** Both would invalidate the
> test. The pinned versions and the committed `package-lock.json` *are* the fixture.

> **Branch note:** sections 1-8 describe the original fixture on `prod`/`main`. This branch is `uat`
> (medium level): section 9 lists what is fixed and what is still open here.

---

## 1. Why this sample exists

Most scanners answer one question: *"does this project contain a package with a known CVE?"*
They read `package.json`, compare version numbers against an advisory database, and print a list.
They never open your source code.

This sample is built to test the harder question: **does the vulnerable code actually run?**

So it is not enough to list vulnerable packages in a manifest. The source code here deliberately
*calls* some vulnerable functions and deliberately *avoids* calling others, so a reachability-aware
scanner has something real to distinguish. A scanner that only matches version numbers will rate
every package below as equally dangerous. A scanner that reads code should not.

---

## 2. What's in the box

| | |
|---|---|
| Frontend | React 18.2.0 + Vite (`src/`) — browser-side sinks in `src/preview.js` |
| Backend | Express 4.17.1, 7 HTTP routes (`server/index.js`) |
| Topology | `docker-compose.yml` — internet-facing, talks to a Postgres (PII/credentials/PCI) and a Redis (sessions/PII) |
| Direct dependencies | 16 production + 2 dev, all pinned exactly |
| Total resolved packages | 204 |
| Packages with advisories | 20 (confirmed by `npm audit`) |

---

## 3. The planted packages, by expected verdict

### 3a. Reachable — server-side (`server/index.js`)

These should come back as **actionable**. Each has a call path from an HTTP route (or module
start-up) to the vulnerable API.

| Package | Version | Vulnerable symbol | Called from | Entry point | Headline CVE |
|---|---|---|---|---|---|
| `ejs` | 3.1.6 | `render()` | `renderTemplate()` | `POST /api/render` | CVE-2022-29078 — template injection → RCE |
| `node-serialize` | 0.0.4 | `unserialize()` | `restoreSession()` | `GET /api/session` | CVE-2017-5941 — code execution via IIFE |
| `lodash` | 4.17.15 | `merge()` | `savePreferences()` | `POST /api/preferences` | CVE-2020-8203 — prototype pollution |
| `axios` | 0.21.0 | `get()` | `fetchRemote()` | `GET /api/fetch` *(authenticated)* | CVE-2020-28168 — SSRF. Also reachable from the browser, see 3a-bis |
| `jsonwebtoken` | 8.5.1 | `verify()` | `requireAuth()` | `GET /api/profile` *(authenticated)* | CVE-2022-23539 / -23540 / -23541 |
| `qs` | 6.5.2 (+6.7.0 nested) | `parse()` | `searchCatalog()` | `GET /api/search` | CVE-2022-24999 — prototype pollution |
| `minimist` | 1.2.5 | `minimist()` | module scope | **service start-up** | CVE-2021-44906 — prototype pollution |
| `moment` | 2.29.1 | `moment()` | `savePreferences()` | `POST /api/preferences` | CVE-2022-31129 — ReDoS |

`minimist` is there on purpose as the one case whose entry point is **start-up**, not a route —
useful for checking that a scanner handles non-HTTP entry points.

`axios` carries ~19 separate advisories on this version. That is intentional: it demonstrates
"one upgrade closes many advisories."

### 3a-bis. Reachable — browser-side (`src/preview.js`)

These are **frontend** vulnerabilities. The attack vector is a crafted URL sent to a victim, not a
request to the API. All three sinks read the query string and their output is injected with
`dangerouslySetInnerHTML` in `App.jsx`.

| Package | Version | Vulnerable symbol | Called from | Entry point | Impact |
|---|---|---|---|---|---|
| `handlebars` | 4.7.6 | `compile()` | `compileBanner()` | module start-up | CVE-2021-23369 — RCE when compiling templates, plus 12 more |
| `lodash` | 4.17.15 | `template()` | `compileLabel()` | module start-up | CVE-2021-23337 — command injection / code execution in page |
| `axios` | 0.21.0 | `get()` | `loadFeed()` | module start-up | prototype-pollution gadgets in `mergeConfig`, XSRF-token leak |
| `axios` | 0.21.0 | `post()` | `sendTelemetry()` | module start-up | same config path, credentials attached |

Trigger them with `?banner=`, `?label=`, `?notes=`, `?feed=` and `?opts=` on the dev server.

Two deliberate design points:

1. **The calls sit at module scope.** A React component body is never invoked by traceable code, so
   a sink hidden inside a component will *not* chain to an entry point. Putting the calls at module
   scope anchors them to `service start-up`. This is worth knowing when you interpret results for
   any SPA.
2. **`lodash` and `axios` are reachable from both sides.** `lodash.merge()` is reachable from
   `POST /api/preferences` on the server and `lodash.template()` from page load in the browser.
   Every one of axios's 18 reachable advisories now carries **three** call chains:

   ```
   GET /api/fetch  ->  fetchRemote()    ->  axios.get(req.query.url)           server, SSRF
   service start-up (src/api-client.js) ->  loadFeed()     -> axios.get(...)   browser
   service start-up (src/api-client.js) ->  sendTelemetry() -> axios.post(...) browser
   ```

   Same package, same version, two entry points, different impact on each side — and **one upgrade
   closes both**. This is the strongest single demo in the fixture.

   Note that the axios *count* does not go up when you add the browser usage: findings are per
   (service, package, advisory), and this project is one service. What changes is the number of
   call chains and evidence lines per finding, which is the more honest thing to show.

#### A known gap: `marked`

`marked@0.3.6` is a production dependency, imported in `src/preview.js`, and its output goes
straight into `innerHTML` — a genuine XSS sink. But a reachability scan triages it as
**"imported, but none of the vulnerable functions (`reflinkSearch`) are called"**, because marked's
ReDoS advisories name an *internal* function rather than the public API.

This is a true negative-ish result and it is left in on purpose: it shows where symbol-level
reachability under-reports. If your scanner keeps a curated symbol knowledge base, adding
`marked → ["()"]` (the module itself is the vulnerable entry point) would promote this to reachable.

### 3b. Imported, but the vulnerable function is never called

The package is present and imported, but the dangerous API is not used. A reachability-aware
scanner should **deprioritise** these and say why. A version-matching scanner will flag them at
full severity — that difference is the point of the test.

| Package | Version | What the code actually calls | What it never calls |
|---|---|---|---|
| `nodemailer` | 6.4.16 | `createTransport()` in `server/index.js` | `sendMail()` — the vulnerable symbol |
| `express` | 4.17.1 | routing only | `redirect()`, `location()` — the XSS/open-redirect sinks |
| `moment` | 2.29.1 | `moment()` / `.format()` | `locale()` — so the path-traversal advisory is not reachable |
| `lodash` | 4.17.15 | `merge()`, `template()` | `toNumber()`, `trim()`, `trimEnd()` — so the ReDoS advisory stays unreachable |
| `marked` | 0.3.6 | `marked()` | `reflinkSearch()` — see the gap noted in 3a-bis |
| `axios` | 0.21.0 | `get()` | advisories whose text names no symbol stay here |

`lodash`, `moment`, `axios` and `marked` each appear in **both** 3a and 3b. Same package, same
version, different advisories, different verdicts. These are the best test cases in the project.

### 3c. Declared but never imported

| Package | Version | Expected verdict |
|---|---|---|
| `serialize-javascript` | 3.1.0 | **unused** — in `dependencies`, imported nowhere |

### 3d. Dev-only — never ships to production

| Package | Version | Note |
|---|---|---|
| `vite` | 5.4.11 | many critical dev-server advisories |
| `esbuild` | 0.21.5 | transitive, via vite |

These are real advisories with real severity ratings, but they are build-time only. A scanner that
reports them as production risk is producing noise.

### 3e. Transitive — pulled in by `express@4.17.1`, never imported directly

`body-parser@1.19.0` · `path-to-regexp@0.1.7` · `serve-static@1.14.1` · `send@0.17.1` · `cookie@0.4.0`

Expected to be reported with the dependency path that introduced them.

---

## 4. Code-level weaknesses (bonus, not dependency findings)

Planted so a SAST / secret-scanning layer has something to find.

| Issue | CWE | Location (`server/index.js` unless noted) | Note |
|---|---|---|---|
| Insecure deserialization | CWE-502 | `restoreSession()` | `unserialize()` on a base64 query param |
| SSRF | CWE-918 | `fetchRemote()` | `axios.get(req.query.url)` — caller picks the URL |
| SQL injection | CWE-89 | `searchCatalog()` | query string concatenated into `SELECT` |
| JWT verified without `algorithms` | CWE-347 | `requireAuth()` | enables alg-confusion / `none` on jsonwebtoken < 9 |
| Hard-coded credential | CWE-798 | `JWT_SECRET` constant | signing key committed to source |
| Weak hash (MD5) | CWE-328 | `legacyToken()` | MD5 used as a signature |
| DOM XSS via `dangerouslySetInnerHTML` | CWE-79 | `src/App.jsx` | three sinks, all fed from the query string |

---

## 5. Route map

| Route | Auth | Handler | Vulnerable call it reaches |
|---|---|---|---|
| `POST /api/preferences` | ✗ | `savePreferences` | `_.merge()`, `moment()` |
| `GET /api/profile` | ✓ | `requireAuth` → `getProfile` | `jwt.verify()` |
| `GET /api/fetch` | ✓ | `requireAuth` → `fetchRemote` | `axios.get()` |
| `POST /api/render` | ✗ | `renderTemplate` | `ejs.render()` |
| `GET /api/session` | ✗ | `restoreSession` | `serialize.unserialize()` |
| `GET /api/search` | ✗ | `searchCatalog` | `qs.parse()`, `pool.query()` |
| `GET /api/legacy-token` | ✗ | `legacyToken` | `crypto.createHash("md5")` |

Two routes sit behind `requireAuth` on purpose, so exposure scoring has a distinction to make.

### Browser-side entry points

| Trigger | Module-scope call | Sink |
|---|---|---|
| `?banner=` | `compileBanner()` | `Handlebars.compile()` |
| `?label=` | `compileLabel()` | `_.template()` |
| `?notes=` | `renderMarkdown()` | `marked()` |
| `?feed=` / `?opts=` | `loadFeed()`, `sendTelemetry()` | `axios.get()`, `axios.post()` |

The first three run on page load from `src/preview.js` and are rendered with
`dangerouslySetInnerHTML`. The axios calls run on page load from `src/api-client.js`.

---

## 6. Baseline: what a scanner should produce

Measured against this exact lockfile. Advisory databases grow over time, so **treat these as the
shape of the answer, not as fixed numbers** — re-run `npm audit` to get today's ground truth.

`npm audit` summary at the time of writing:

```
20 vulnerable packages
critical: 5   high: 11   moderate: 1   low: 3
```

A reachability-aware scan of the same tree should narrow it roughly like this:

| Stage | Count |
|---|---|
| Raw findings (every advisory + code + secret hit) | 122 |
| Ships to production (excludes dev-only) | 103 |
| Code actually uses it | 93 |
| **Reachable from an entry point** | **54** |
| Distinct fixes that close them | 15 |

Split by file: **39 reachable server-side** (`server/index.js`), **15 reachable browser-side**
(`src/preview.js`).

By tier: reachable 54 · imported-not-called 39 · transitive 8 · unused 2 · dev-only 19.

The headline: **122 alerts collapse to 15 things to actually do.**

---

## 7. Reproducing the baseline

```bash
cd vulnerable-react-sample
npm install           # lockfile is committed; this should not change it
npm audit             # human-readable
npm run audit:json    # writes audit-report.json
```

Then point your scanner at this directory and compare.

**Do not run `npm audit fix`.** It will upgrade the pinned packages and destroy the fixture.
If you do it by accident, `git checkout package.json package-lock.json && rm -rf node_modules && npm install`.

---

## 8. Running it

```bash
npm install
npm run server    # API on http://localhost:4000
npm run dev       # UI on http://localhost:5173 (proxies /api to the server)
```

The UI has a button per vulnerable endpoint so you can see the code paths execute. Bind to
localhost only. Do not expose this to a network.

---

## 9. Status on the `uat` branch (medium)

`npm audit`: **0 critical, 0 high, 5 moderate, 0 low** (was 5 critical, 11 high, 1 moderate, 3 low).

### Fixed

| Item | Fix |
|---|---|
| `node-serialize` `unserialize()` RCE (`GET /api/session`) | Package removed; session is `JSON.parse` of the payload and must be a plain object |
| `ejs.render()` of a request-supplied template (`POST /api/render`) | Fixed server-side template; the request only supplies an escaped `name` |
| `lodash.merge()` prototype pollution (`POST /api/preferences`) | Only the known preference keys are merged |
| `jwt.verify()` without `algorithms` | `algorithms: ["HS256"]`, jsonwebtoken 9 |
| SQL built from user input (`GET /api/search`) | Parameterized query |
| SSRF via `axios.get(req.query.url)` (`GET /api/fetch`) | Host allow-list (`FETCH_ALLOWLIST`), http(s) only, redirects not followed |
| `dangerouslySetInnerHTML` XSS (`src/preview.js`) | Handlebars, lodash template and marked output sanitized with DOMPurify |
| Critical/high advisories in axios, handlebars, jsonwebtoken, lodash, marked, minimist, moment, express (and its transitive packages), vite/esbuild, serialize-javascript | Upgraded, see below |

### Upgraded

| Package | From | To |
|---|---|---|
| axios | 0.21.0 | 0.34.0 |
| ejs | 3.1.6 | 3.1.7 |
| express | 4.17.1 | 4.22.3 |
| handlebars | 4.7.6 | 4.7.10 |
| jsonwebtoken | 8.5.1 | 9.0.0 |
| lodash | 4.17.15 | 4.18.0 |
| marked | 0.3.6 | 4.0.10 |
| minimist | 1.2.5 | 1.2.6 |
| moment | 2.29.1 | 2.29.4 |
| nodemailer | 6.4.16 | 10.0.6 |
| qs | 6.5.2 | 6.5.3 |
| serialize-javascript | 3.1.0 | 7.0.3 |
| vite | 5.4.11 | 6.4.6 |
| dompurify (new) | - | 3.5.0 |
| node-serialize | 0.0.4 | removed |

### Still open (medium/low)

- Hard-coded `JWT_SECRET` in `server/index.js`
- MD5 used as a signature in `legacyToken()`
- Moderate advisories remaining in `ejs`, `moment`, `nodemailer`, `qs` and `serialize-javascript` (unused)
- Browser-side axios config still built from `?opts=` and `?feed=` in `src/api-client.js`
- `nodemailer` imported but `sendMail()` never called; `express` redirect helpers never called
