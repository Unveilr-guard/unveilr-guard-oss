// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package repo

import (
	"strconv"
	"strings"
)

// tomlDoc maps a table path to its keys. The root table is "". A table path is
// its parts joined with tomlSep, so a dotted server name stays one part.
//
// This reads the subset of TOML that the harness rules need: tables, dotted
// keys, basic and literal strings, booleans, integers, and arrays of strings,
// including arrays that span lines. Anything else (inline tables, multi-line
// strings, dates) is recorded as tomlUnread. A rule never guesses from an
// unread value, so an unsupported construct can hide a finding but never
// invent one.
type tomlDoc map[string]map[string]any

type tomlUnread struct{}

const tomlSep = "\x1f"

func parseTOML(text string) tomlDoc {
	doc := tomlDoc{"": {}}
	table := ""
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(stripComment(lines[i]))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inner := strings.TrimSuffix(strings.TrimPrefix(line, "["), "]")
			inner = strings.TrimSuffix(strings.TrimPrefix(inner, "["), "]")
			table = strings.Join(splitKey(inner), tomlSep)
			if doc[table] == nil {
				doc[table] = map[string]any{}
			}
			continue
		}
		eq := indexOutsideQuotes(line, '=')
		if eq < 0 {
			continue
		}
		keyParts := splitKey(line[:eq])
		raw := strings.TrimSpace(line[eq+1:])
		if strings.HasPrefix(raw, `"""`) || strings.HasPrefix(raw, `'''`) {
			delim := raw[:3]
			if strings.Count(raw, delim) < 2 {
				for i+1 < len(lines) && !strings.Contains(lines[i+1], delim) {
					i++
				}
				i++
			}
			raw = ""
		}
		if strings.HasPrefix(raw, "[") && !balanced(raw) {
			for i+1 < len(lines) {
				i++
				raw += " " + strings.TrimSpace(stripComment(lines[i]))
				if balanced(raw) {
					break
				}
			}
		}
		if len(keyParts) == 0 {
			continue
		}
		path := table
		if len(keyParts) > 1 {
			path = strings.Join(append(splitPath(table), keyParts[:len(keyParts)-1]...), tomlSep)
		}
		if doc[path] == nil {
			doc[path] = map[string]any{}
		}
		doc[path][keyParts[len(keyParts)-1]] = tomlValue(raw)
	}
	return doc
}

func splitPath(table string) []string {
	if table == "" {
		return nil
	}
	return strings.Split(table, tomlSep)
}

// tables returns the names of the direct children of prefix, such as each
// server under [mcp_servers.<name>].
func (d tomlDoc) children(prefix string) []string {
	seen := map[string]bool{}
	var out []string
	for path := range d {
		parts := splitPath(path)
		if len(parts) >= 2 && parts[0] == prefix && !seen[parts[1]] {
			seen[parts[1]] = true
			out = append(out, parts[1])
		}
	}
	return out
}

func (d tomlDoc) get(table, key string) any {
	if t := d[table]; t != nil {
		return t[key]
	}
	return nil
}

func (d tomlDoc) str(table, key string) (string, bool) {
	s, ok := d.get(table, key).(string)
	return s, ok
}

func (d tomlDoc) boolean(table, key string) (bool, bool) {
	b, ok := d.get(table, key).(bool)
	return b, ok
}

func stripComment(line string) string {
	if i := indexOutsideQuotes(line, '#'); i >= 0 {
		return line[:i]
	}
	return line
}

func indexOutsideQuotes(s string, target byte) int {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == target:
			return i
		}
	}
	return -1
}

func balanced(s string) bool {
	depth := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '[':
			depth++
		case c == ']':
			depth--
		}
	}
	return depth <= 0
}

// splitKey splits a dotted key, keeping quoted parts whole.
func splitKey(s string) []string {
	var parts []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '.':
			parts = append(parts, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	if last := strings.TrimSpace(cur.String()); last != "" || len(parts) > 0 {
		parts = append(parts, last)
	}
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func tomlValue(raw string) any {
	raw = strings.TrimSpace(raw)
	switch {
	case raw == "true":
		return true
	case raw == "false":
		return false
	case strings.HasPrefix(raw, `"`):
		if s, ok := basicString(raw); ok {
			return s
		}
	case strings.HasPrefix(raw, "'"):
		if end := strings.IndexByte(raw[1:], '\''); end >= 0 {
			return raw[1 : end+1]
		}
	case strings.HasPrefix(raw, "["):
		return stringArray(raw)
	default:
		if n, err := strconv.ParseInt(strings.ReplaceAll(raw, "_", ""), 10, 64); err == nil {
			return n
		}
	}
	return tomlUnread{}
}

func basicString(raw string) (string, bool) {
	var b strings.Builder
	for i := 1; i < len(raw); i++ {
		c := raw[i]
		if c == '"' {
			return b.String(), true
		}
		if c == '\\' && i+1 < len(raw) {
			i++
			switch raw[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			default:
				b.WriteByte(raw[i])
			}
			continue
		}
		b.WriteByte(c)
	}
	return "", false
}

// stringArray reads an array of strings. Any element that is not a string makes
// the whole value unread, so a mixed array is never half-understood.
func stringArray(raw string) any {
	inner := strings.TrimSpace(raw)
	inner = strings.TrimSuffix(strings.TrimPrefix(inner, "["), "]")
	var out []string
	for _, item := range splitTopLevel(inner) {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		switch v := tomlValue(item).(type) {
		case string:
			out = append(out, v)
		default:
			return tomlUnread{}
		}
	}
	return out
}

func splitTopLevel(s string) []string {
	var parts []string
	var cur strings.Builder
	var quote byte
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			cur.WriteByte(c)
			if c == '\\' && quote == '"' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
			cur.WriteByte(c)
		case c == '[' || c == '{':
			depth++
			cur.WriteByte(c)
		case c == ']' || c == '}':
			depth--
			cur.WriteByte(c)
		case c == ',' && depth == 0:
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	parts = append(parts, cur.String())
	return parts
}
