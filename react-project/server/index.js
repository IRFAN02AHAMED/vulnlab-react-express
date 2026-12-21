/**
 * NovaShop API - DELIBERATELY VULNERABLE sample server.
 *
 * Every weakness below is intentional and documented in ../VULNERABILITIES.md.
 * This file exists so a dependency scanner can be tested against code that
 * genuinely CALLS the vulnerable functions, not just lists them in package.json.
 *
 * NEVER deploy this. NEVER copy these patterns into real code.
 */

import express from "express";
import _ from "lodash";
import jwt from "jsonwebtoken";
import axios from "axios";
import ejs from "ejs";
import qs from "qs";
import serialize from "node-serialize";
import minimist from "minimist";
import moment from "moment";
import Handlebars from "handlebars";
import nodemailer from "nodemailer";
import pg from "pg";
import crypto from "node:crypto";

// ---------------------------------------------------------------------------
// Module start-up. minimist() is called here, at module scope, so its call
// chain begins at "service start-up" rather than at an HTTP route.
// ---------------------------------------------------------------------------
const argv = minimist(process.argv.slice(2));
const PORT = argv.port || 4000;

// Hard-coded credential - secret scanning should flag this line.
const JWT_SECRET = "s3cr3t_dev_signing_key_do_not_ship_2024";

/**
 * nodemailer is imported and a transport is built, but sendMail() - the
 * vulnerable symbol - is never called. Expected verdict: "imported, not called".
 */
const mailer = nodemailer.createTransport({ host: "smtp.internal", port: 25 });

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL || "postgres://nova:nova@db:5432/nova" });

const app = express();
app.use(express.json());

const DEFAULT_PREFS = { theme: "light", locale: "en-GB", notifications: { email: true, sms: false } };

// ---------------------------------------------------------------------------
// Auth middleware. jwt.verify() is the vulnerable symbol for jsonwebtoken,
// and it is called with no `algorithms` allow-list.
// ---------------------------------------------------------------------------
function requireAuth(req, res, next) {
  const token = String(req.headers.authorization || "").replace("Bearer ", "");
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (err) {
    res.status(401).json({ error: "invalid token" });
  }
}

// ---------------------------------------------------------------------------
// Handlers. Each is a NAMED function referenced by a route registration below,
// so a reachability engine can draw route -> handler -> vulnerable call.
// ---------------------------------------------------------------------------

/** lodash prototype pollution: req.body is merged straight into an object. */
function savePreferences(req, res) {
  const prefs = _.merge({}, DEFAULT_PREFS, req.body);
  res.json({ saved: true, prefs, at: moment().format("YYYY-MM-DD HH:mm") });
}

/** Reached only behind requireAuth - used to show an authenticated path. */
function getProfile(req, res) {
  res.json({ user: req.user, label: escapeLabel(req.user && req.user.name) });
}

/** axios SSRF: the caller chooses the URL the server will fetch. */
function fetchRemote(req, res) {
  const upstream = axios.get(req.query.url);
  upstream
    .then((r) => res.json({ status: r.status, bytes: String(r.data).length }))
    .catch(() => res.status(502).json({ error: "upstream failed" }));
}

/** ejs template injection: the template body itself comes from the request. */
function renderTemplate(req, res) {
  const html = ejs.render(req.body.template, { user: req.user || {} });
  res.type("html").send(html);
}

/** node-serialize RCE: unserialize() executes functions embedded in the payload. */
function restoreSession(req, res) {
  const raw = Buffer.from(String(req.query.s || ""), "base64").toString("utf8");
  const session = serialize.unserialize(raw);
  res.json({ session });
}

/** qs prototype pollution + SQL built by string concatenation. */
function searchCatalog(req, res) {
  const params = qs.parse(req.url.split("?")[1] || "");
  pool
    .query("SELECT id, name, price FROM products WHERE name LIKE '%" + params.q + "%'")
    .then((r) => res.json(r.rows))
    .catch(() => res.json([]));
}

/** Weak hash used as a signature. */
function legacyToken(req, res) {
  const sig = crypto.createHash("md5").update(String(req.query.userId)).digest("hex");
  res.json({ userId: req.query.userId, sig });
}

/**
 * handlebars is imported and used, but only for escapeExpression().
 * The vulnerable symbols (compile / precompile / template) are never called,
 * so this package should be triaged as "imported, not called" - NOT actionable.
 */
function escapeLabel(label) {
  return Handlebars.escapeExpression(String(label || "guest"));
}

// ---------------------------------------------------------------------------
// Route table. One registration per line, named handlers, so the entry points
// are unambiguous.
// ---------------------------------------------------------------------------
app.post("/api/preferences", savePreferences);
app.get("/api/profile", requireAuth, getProfile);
app.get("/api/fetch", requireAuth, fetchRemote);
app.post("/api/render", renderTemplate);
app.get("/api/session", restoreSession);
app.get("/api/search", searchCatalog);
app.get("/api/legacy-token", legacyToken);

app.listen(PORT, () => {
  console.log("NovaShop API (VULNERABLE SAMPLE) listening on http://localhost:" + PORT);
  console.log("mail transport ready:", Boolean(mailer));
});
