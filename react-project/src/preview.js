/**
 * Client-side rendering helpers - DELIBERATELY VULNERABLE.
 *
 * These are browser-side sinks: the attack vector is a crafted URL sent to a
 * victim, not a request to the API. Everything here is rendered into the page
 * with dangerouslySetInnerHTML by App.jsx.
 *
 * The calls are invoked once at module scope so a reachability engine can
 * anchor them to a "service start-up" entry point. A React component body is
 * never called by traceable code, so a sink hidden inside one would not chain.
 */

import Handlebars from "handlebars";
import _ from "lodash";
import { marked } from "marked";
import DOMPurify from "dompurify";

const sanitize = (html) => DOMPurify.sanitize(html);

// Attacker-controlled input: everything below comes from the query string.
const params = new URLSearchParams(typeof window === "undefined" ? "" : window.location.search);

/**
 * handlebars template injection.
 * The template SOURCE is attacker-controlled, not just the data passed to it.
 * On handlebars 4.7.6 this reaches prototype-pollution and AST-confusion bugs.
 */
export function compileBanner(source) {
  const template = Handlebars.compile(source);
  return sanitize(template({ user: params.get("user") || "guest" }));
}

/**
 * lodash template injection.
 * The lodash template compiler turns its input into executable JavaScript at
 * runtime, so an attacker-supplied template is code execution in the page.
 */
export function compileLabel(source) {
  const render = _.template(source);
  return sanitize(render({ user: params.get("user") || "guest" }));
}

/**
 * marked XSS.
 * marked 0.3.6 does not sanitise data: URIs, and the output goes straight
 * into innerHTML without DOMPurify.
 */
export function renderMarkdown(source) {
  return sanitize(marked(source));
}

// ---------------------------------------------------------------------------
// Module scope: these run on page load, so the entry point is "start-up".
// ---------------------------------------------------------------------------
export const BANNER_HTML = compileBanner(params.get("banner") || "<p>Welcome back, {{user}}</p>");
export const LABEL_HTML = compileLabel(params.get("label") || "<span>Signed in as <%= user %></span>");
export const NOTES_HTML = renderMarkdown(params.get("notes") || "_No release notes._");
