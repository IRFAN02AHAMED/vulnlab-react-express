/**
 * Client-side rendering helpers.
 *
 * Templates are fixed; query-string values are only ever passed as data, and
 * every result is sanitized with DOMPurify before App.jsx injects it.
 */

import Handlebars from "handlebars";
import _ from "lodash";
import { marked } from "marked";
import DOMPurify from "dompurify";

const params = new URLSearchParams(typeof window === "undefined" ? "" : window.location.search);
const user = params.get("user") || "guest";

const sanitize = (html) => DOMPurify.sanitize(html);

const bannerTemplate = Handlebars.compile("<p>{{message}}, {{user}}</p>");
const labelTemplate = _.template("<span><%- message %> <%- user %></span>");

export const compileBanner = (message) => sanitize(bannerTemplate({ message, user }));
export const compileLabel = (message) => sanitize(labelTemplate({ message, user }));
export const renderMarkdown = (source) => sanitize(marked.parse(source));

export const BANNER_HTML = compileBanner(params.get("banner") || "Welcome back");
export const LABEL_HTML = compileLabel(params.get("label") || "Signed in as");
export const NOTES_HTML = renderMarkdown(params.get("notes") || "_No release notes._");
