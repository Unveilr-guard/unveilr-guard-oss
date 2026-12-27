// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Package config loads Local Shield settings from the environment and an
// optional ~/.unveilr/config.json file.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type Config struct {
	SaaSURL  string `json:"saasUrl"`
	APIToken string `json:"apiToken"`
	// FilesystemAllowlist restricts filesystem-tool path arguments locally.
	FilesystemAllowlist []string `json:"filesystemAllowlist"`
	// PolicyPaths contains local YAML policy files or directories. Empty means
	// the CLI discovers ~/.unveilr/policy.y{a,}ml and ~/.unveilr/policies when
	// they exist; it never downloads policy implicitly.
	PolicyPaths []string `json:"policyPaths,omitempty"`
	// EvidencePath is the append-only local hash-chain ledger.
	EvidencePath string `json:"evidencePath,omitempty"`
	// Err is why the config file could not be used. Its policy paths and allowlist are
	// then unknown, so anything that enforces must stop instead of using defaults.
	Err error `json:"-"`
}

func defaults() Config {
	c := Config{
		SaaSURL:             "http://localhost:8080",
		FilesystemAllowlist: []string{"/workspace", "/tmp", "./"},
		EvidencePath:        filepath.Join(".unveilr", "evidence.jsonl"),
	}
	if home, err := os.UserHomeDir(); err == nil {
		c.EvidencePath = filepath.Join(home, ".unveilr", "evidence.jsonl")
	}
	return c
}

// Load merges defaults <- config file <- environment variables.
func Load() Config {
	c := defaults()

	if home, err := os.UserHomeDir(); err == nil {
		path := filepath.Join(home, ".unveilr", "config.json")
		data, err := os.ReadFile(path)
		if err == nil {
			err = json.Unmarshal(data, &c)
		}
		if err != nil && !os.IsNotExist(err) {
			c.Err = fmt.Errorf("%s: %w", path, err)
		}
	}

	if v := os.Getenv("UNVEILR_SAAS_URL"); v != "" {
		c.SaaSURL = v
	}
	if v := os.Getenv("UNVEILR_API_TOKEN"); v != "" {
		c.APIToken = v
	}
	if v := os.Getenv("UNVEILR_POLICY_PATHS"); v != "" {
		c.PolicyPaths = splitPaths(v)
	}
	if v := os.Getenv("UNVEILR_EVIDENCE_PATH"); v != "" {
		c.EvidencePath = v
	}
	return c
}

func splitPaths(value string) []string {
	parts := strings.Split(value, string(os.PathListSeparator))
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// AuthHeaders returns the tenant-bound bearer token for control-plane calls.
func (c Config) AuthHeaders() map[string]string {
	if c.APIToken != "" {
		return map[string]string{"Authorization": "Bearer " + c.APIToken}
	}
	return map[string]string{}
}
