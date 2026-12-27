// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package mcp

import (
	neturl "net/url"
	"regexp"
	"strings"
)

// Discovered server commands routinely embed live credentials — an MCP config
// carries "--figma-api-key=figd_…" or "--token sk-…" as a matter of course,
// because the config exists to authenticate the server, not to be displayed.
//
// Scan()'s output goes to three places: a terminal, `--json` (which a script
// might pipe into a file or a CI log), and RegisterServer (which uploads it to
// the SaaS). None of those are places a live secret should land (SG-01, SG-02,
// SG-11). Redaction happens HERE, once, at construction — not at each call
// site — so nothing that consumes a Server can forget to do it, including
// callers that do not exist yet.
//
// What survives redaction is deliberately the flag NAME, not the value: "this
// server holds an API key" is exactly the governance-relevant fact discovery
// exists to surface (an unregistered credential is one of the findings E0 is
// testing for) — only the value is dangerous, not the shape.

const redacted = "[REDACTED]"

// secretFlagName matches a flag whose NAME says it carries a credential,
// regardless of vendor: --figma-api-key, --token, --auth-secret, -p (password
// is spelled out, not abbreviated, to avoid matching ordinary short flags).
var secretFlagName = regexp.MustCompile(`(?i)(api[_-]?key|token|secret|password|passwd|credential)`)

// secretValueShape is a fallback for a value that is clearly a live credential
// even when the flag beside it is not obviously named (a bare positional
// argument, or a vendor prefix we recognise on sight).
var secretValueShape = regexp.MustCompile(`^(sk-|pk_live_|gh[pousr]_|github_pat_|figd_|xox[baprs]-|(AKIA|ASIA)[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})`)

// HTTP authorization headers are credential-bearing even when the opaque
// value has no vendor-specific prefix. MCP configs commonly express these as
// `--header "Authorization: Bearer ..."`.
var secretHeaderValue = regexp.MustCompile(`(?i)^\s*(authorization|proxy-authorization|x-api-key|api-key)\s*[:=]|^\s*bearer\s+\S+`)

func secretValue(s string) bool {
	return secretValueShape.MatchString(s) || secretHeaderValue.MatchString(s)
}

// redactArgs returns a copy of args with credential-shaped values replaced.
// It never mutates the input, so the caller can still hold the real slice
// where that is legitimate (the proxy adapter execs the real, un-redacted
// command it was given directly on the CLI — it never goes through Scan()).
func redactArgs(args []string) []string {
	out := make([]string, len(args))
	copy(out, args)

	for i, a := range out {
		// A connection string holds its password in the URL, before any '='.
		if scheme := strings.Index(a, "://"); scheme >= 0 {
			key, val, ok := splitFlagValue(a)
			if !ok || scheme < len(key) {
				out[i] = redactURLArg(a)
				continue
			}
			if !secretFlagName.MatchString(key) && !secretValue(val) {
				out[i] = key + "=" + redactURLArg(val)
				continue
			}
		}
		if key, val, ok := splitFlagValue(a); ok {
			if secretFlagName.MatchString(key) || secretValue(val) {
				out[i] = key + "=" + redacted
			}
			continue
		}
		// Two-token form: `--api-key figd_xxx` as adjacent args. Only treat
		// this arg as the flag if it looks like one — otherwise an ordinary
		// positional value that happens to contain "token" would blank out
		// whatever follows it.
		if looksLikeFlag(a) && secretFlagName.MatchString(a) && i+1 < len(out) {
			out[i+1] = redacted
			continue
		}
		if secretValue(a) {
			out[i] = redacted
		}
	}
	return out
}

// RedactArgs and RedactURL are for other packages that display a server's
// command or endpoint, such as the repository scanner's MCP findings.
func RedactArgs(args []string) []string { return redactArgs(args) }

// RedactURL strips credentials from a server URL; see redactURL.
func RedactURL(raw string) string { return redactURL(raw) }

func looksLikeFlag(s string) bool {
	return strings.HasPrefix(s, "-")
}

// splitFlagValue splits "--flag=value" or "flag=value" (bare env-style
// assignment, e.g. an arg like "FIGMA_API_KEY=figd_xxx"). A value is only
// split out when there IS an '=' — "--verbose" has no value to redact.
func splitFlagValue(s string) (key, val string, ok bool) {
	idx := strings.Index(s, "=")
	if idx < 0 {
		return "", "", false
	}
	return s[:idx], s[idx+1:], true
}

// redactURLArg leaves a URL without credentials exactly as written.
func redactURLArg(raw string) string {
	if clean := redactURL(raw); strings.Contains(clean, "REDACTED") {
		return clean
	}
	return raw
}

// redactURL strips credential-shaped material from a server URL. args are
// not the only place a streamable-HTTP MCP endpoint can carry a live
// credential — userinfo (https://user:key@host/mcp) and query parameters
// (?api_key=...) both legally can too, and redactArgs does not look at URLs.
func redactURL(raw string) string {
	u, err := neturl.Parse(raw)
	if err != nil {
		// The parser cannot say where the credentials are, so none of it is shown.
		return redacted
	}
	if u.User != nil {
		u.User = neturl.User(redacted)
	}
	if q := u.Query(); len(q) > 0 {
		for k, vs := range q {
			if secretFlagName.MatchString(k) {
				for i := range vs {
					vs[i] = redacted
				}
				q[k] = vs
				continue
			}
			for i, v := range vs {
				if secretValue(v) {
					vs[i] = redacted
				}
			}
			q[k] = vs
		}
		u.RawQuery = q.Encode()
	}
	if secretFlagName.MatchString(u.Fragment) {
		u.Fragment, u.RawFragment = redacted, ""
	}
	return u.String()
}
