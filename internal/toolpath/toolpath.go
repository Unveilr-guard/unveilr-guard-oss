// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Package toolpath finds the file paths a tool call names.
package toolpath

import (
	"sort"
	"strings"
)

// pathKeys are the argument names, in lower case, that hold a file path wherever they
// appear. topPathKeys are read only at the top level, where a move names its two ends.
var (
	pathKeys    = map[string]bool{"path": true, "paths": true, "file_path": true, "filepath": true, "notebook_path": true, "directory": true}
	topPathKeys = map[string]bool{"source": true, "destination": true}
)

// Arguments returns every file path a call names, in a stable order. A tool that
// takes a path under another name is not covered.
func Arguments(args map[string]any) []string {
	var out []string
	var add func(v any)
	add = func(v any) {
		switch v := v.(type) {
		case string:
			out = append(out, v)
		case []string:
			out = append(out, v...)
		case []any:
			for _, item := range v {
				if s, ok := item.(string); ok {
					out = append(out, s)
				}
			}
		}
	}
	var walk func(v any, top bool)
	walk = func(v any, top bool) {
		switch v := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(v))
			for key := range v {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				if name := strings.ToLower(key); pathKeys[name] || (top && topPathKeys[name]) {
					add(v[key])
				}
				walk(v[key], false)
			}
		case []any:
			for _, item := range v {
				walk(item, false)
			}
		}
	}
	walk(args, true)
	return out
}
