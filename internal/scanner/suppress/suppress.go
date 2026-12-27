// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Package suppress applies documented, scoped, optional-expiry finding suppressions.
package suppress

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// File is .unveilr-suppress.yaml.
type File struct {
	APIVersion   string  `yaml:"apiVersion"`
	Suppressions []Entry `yaml:"suppressions"`
}

// Entry hides one rule. Reason is required. Expires is optional RFC3339 date (YYYY-MM-DD).
type Entry struct {
	Rule    string `yaml:"rule"`
	Path    string `yaml:"path"`
	Reason  string `yaml:"reason"`
	Expires string `yaml:"expires,omitempty"`
}

// Load reads a suppression file. A missing file is an empty set.
func Load(path string) (File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return File{}, nil
		}
		return File{}, err
	}
	var f File
	// A misspelled "expires" must not turn a temporary suppression into a permanent one.
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return File{}, fmt.Errorf("parse suppressions: %w", err)
	}
	for _, e := range f.Suppressions {
		if strings.TrimSpace(e.Rule) == "" || strings.TrimSpace(e.Reason) == "" || strings.TrimSpace(e.Path) == "" {
			return File{}, fmt.Errorf("each suppression needs rule, path, and reason")
		}
	}
	return f, nil
}

// Match reports whether rule+path is suppressed at now.
func (f File) Match(rule, rel string, now time.Time) (bool, string) {
	rel = filepath.ToSlash(rel)
	for _, e := range f.Suppressions {
		if e.Rule != rule && e.Rule != "*" {
			continue
		}
		if !pathMatch(e.Path, rel) {
			continue
		}
		if e.Expires != "" {
			exp, err := time.Parse("2006-01-02", e.Expires)
			if err != nil || !exp.After(now) {
				continue
			}
		}
		return true, e.Reason
	}
	return false, ""
}

func pathMatch(pattern, rel string) bool {
	pattern = filepath.ToSlash(pattern)
	if pattern == rel || pattern == "*" {
		return true
	}
	if strings.HasSuffix(pattern, "/**") {
		prefix := strings.TrimSuffix(pattern, "/**")
		return rel == prefix || strings.HasPrefix(rel, prefix+"/")
	}
	ok, err := filepath.Match(pattern, rel)
	return err == nil && ok
}
