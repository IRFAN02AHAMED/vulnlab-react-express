/**
 * Browser-side axios client.
 *
 * The feed target must be a same-origin path and only an allow-listed set of
 * request options can come from the URL.
 */

import axios from "axios";

const params = new URLSearchParams(typeof window === "undefined" ? "" : window.location.search);
const DEFAULT_FEED = "/api/search?q=new";

function isSameOrigin(target) {
  try {
    return new URL(target, window.location.origin).origin === window.location.origin;
  } catch {
    return false;
  }
}

/** Only `timeout` (milliseconds, capped) is accepted from the `opts` query value. */
function requestOptions() {
  try {
    const { timeout } = JSON.parse(params.get("opts") || "{}");
    return Number.isFinite(timeout) ? { timeout: Math.min(Math.max(timeout, 0), 30000) } : {};
  } catch {
    return {};
  }
}

export function loadFeed(target) {
  const url = isSameOrigin(target) ? target : DEFAULT_FEED;
  return axios.get(url, { withCredentials: true, xsrfCookieName: "XSRF-TOKEN", ...requestOptions() });
}

export function sendTelemetry(payload) {
  return axios.post("/api/preferences", payload, { withCredentials: true, ...requestOptions() });
}

export const FEED = loadFeed(params.get("feed") || DEFAULT_FEED).catch(() => null);
export const TELEMETRY = sendTelemetry({ loadedAt: Date.now() }).catch(() => null);
