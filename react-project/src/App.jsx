import { useEffect, useState } from "react";
import { BANNER_HTML, LABEL_HTML, NOTES_HTML } from "./preview.js";
import { FEED } from "./api-client.js";

/**
 * Minimal UI that exercises the vulnerable API endpoints in ../server/index.js.
 * The React layer itself is intentionally plain - the point of this sample is
 * the server's third-party package usage, not front-end code quality.
 */

const ENDPOINTS = [
  {
    key: "preferences",
    title: "Save preferences",
    blurb: "POST /api/preferences - merges your JSON into defaults with lodash.merge()",
    method: "POST",
    url: "/api/preferences",
    placeholder: '{"theme":"dark"}',
    body: (v) => v || "{}",
  },
  {
    key: "search",
    title: "Search catalog",
    blurb: "GET /api/search - parses the query string with qs.parse(), then builds SQL",
    method: "GET",
    url: (v) => `/api/search?q=${encodeURIComponent(v)}`,
    placeholder: "laptop",
  },
  {
    key: "session",
    title: "Restore session",
    blurb: "GET /api/session - base64 payload passed to node-serialize unserialize()",
    method: "GET",
    url: (v) => `/api/session?s=${encodeURIComponent(v)}`,
    placeholder: "eyJ1c2VyIjoiYWRhIn0=",
  },
  {
    key: "render",
    title: "Render template",
    blurb: "POST /api/render - request body is used as the ejs template source",
    method: "POST",
    url: "/api/render",
    placeholder: "<p>Hello <%= user.name %></p>",
    body: (v) => JSON.stringify({ template: v }),
  },
];

function FeedStatus() {
  const [state, setState] = useState("loading...");
  useEffect(() => {
    FEED.then((r) => setState(r ? `HTTP ${r.status}, ${JSON.stringify(r.data).length} bytes` : "request failed (is the API running?)"));
  }, []);
  return <pre>{state}</pre>;
}

function Panel({ spec }) {
  const [value, setValue] = useState("");
  const [out, setOut] = useState(null);
  const [busy, setBusy] = useState(false);

  async function send() {
    setBusy(true);
    setOut(null);
    try {
      const url = typeof spec.url === "function" ? spec.url(value) : spec.url;
      const init =
        spec.method === "POST"
          ? { method: "POST", headers: { "content-type": "application/json" }, body: spec.body(value) }
          : undefined;
      const res = await fetch(url, init);
      const text = await res.text();
      setOut(`${res.status} ${res.statusText}\n\n${text.slice(0, 2000)}`);
    } catch (err) {
      setOut(`request failed: ${err.message}\n\nIs the API running?  npm run server`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card">
      <h2>{spec.title}</h2>
      <p>{spec.blurb}</p>
      <div className="row">
        <input value={value} onChange={(e) => setValue(e.target.value)} placeholder={spec.placeholder} />
        <button onClick={send} disabled={busy}>
          {busy ? "..." : "Send"}
        </button>
      </div>
      {out && <pre>{out}</pre>}
    </div>
  );
}

export default function App() {
  return (
    <div className="wrap">
      <h1>NovaShop</h1>
      <p className="sub">Sample storefront used to test dependency vulnerability scanning.</p>
      <div className="warn">
        <strong>Deliberately vulnerable.</strong> Every dependency here is pinned to an old, known-vulnerable version.
        Run it locally only. Never deploy it, never expose it to a network.
      </div>

      <div className="card">
        <h2>Feed (browser-side axios)</h2>
        <p>
          Loaded on page start by <code>src/api-client.js</code> with <code>axios@0.21.0</code>. Request target and
          config both come from the URL — try <code>?feed=</code> and <code>?opts=</code>.
        </p>
        <FeedStatus />
      </div>

      {/* Browser-side sinks. All three render attacker-controllable HTML. */}
      <div className="card">
        <h2>Client-side rendering</h2>
        <p>
          Rendered on page load from the query string — try <code>?banner=</code>, <code>?label=</code> or{" "}
          <code>?notes=</code>. See <code>src/preview.js</code>.
        </p>
        <div className="preview" dangerouslySetInnerHTML={{ __html: BANNER_HTML }} />
        <div className="preview" dangerouslySetInnerHTML={{ __html: LABEL_HTML }} />
        <div className="preview" dangerouslySetInnerHTML={{ __html: NOTES_HTML }} />
      </div>
      {ENDPOINTS.map((spec) => (
        <Panel key={spec.key} spec={spec} />
      ))}
    </div>
  );
}
