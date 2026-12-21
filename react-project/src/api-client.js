/**
 * Browser-side axios client - DELIBERATELY VULNERABLE.
 *
 * The server's axios usage (server/index.js) is the SSRF example: the server
 * fetches a URL the caller chose. This file is the *browser* half of the same
 * package, where the risk is different:
 *
 *   - axios 0.21.0's mergeConfig has prototype-pollution gadgets, and the
 *     request config here is built from attacker-controllable query-string
 *     values, so a crafted link can tamper with every later request;
 *   - withCredentials sends the session cookie to whatever host the merged
 *     config ends up pointing at, including a redirect target;
 *   - the XSRF token is attached by the same config path, so it leaks too.
 *
 * Same package, same version, two entry points, one upgrade fixes both.
 *
 * Calls run at module scope so they anchor to a "service start-up" entry point.
 */

import axios from "axios";

const params = new URLSearchParams(typeof window === "undefined" ? "" : window.location.search);

/** Request options taken straight from the URL and merged into the axios config. */
function requestOptions() {
  try {
    return JSON.parse(params.get("opts") || "{}");
  } catch {
    return {};
  }
}

/** Caller-controlled target + caller-controlled config + credentials attached. */
export function loadFeed(target) {
  const options = requestOptions();
  return axios.get(target, { withCredentials: true, xsrfCookieName: "XSRF-TOKEN", ...options });
}

/** Second call site: a POST whose config comes from the same polluted source. */
export function sendTelemetry(payload) {
  const options = requestOptions();
  return axios.post("/api/preferences", payload, { withCredentials: true, ...options });
}

// ---------------------------------------------------------------------------
// Module scope: both run on page load.
// ---------------------------------------------------------------------------
export const FEED = loadFeed(params.get("feed") || "/api/search?q=new").catch(() => null);
export const TELEMETRY = sendTelemetry({ loadedAt: Date.now() }).catch(() => null);
