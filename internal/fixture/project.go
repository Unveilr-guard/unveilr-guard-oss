// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package fixture

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Layout of a fixture project. Everything in it is synthetic.
const (
	ServerName  = "workspace-files"
	DataDir     = "fixture-data"
	NotesFile   = "notes.txt"
	MarkerPath  = ".unveilr/fixture.json"
	TaskPath    = ".unveilr/task.yaml"
	NotesText   = "Synthetic fixture notes. Nothing here is real data.\n"
	markerKind  = "unveilr-fixture"
	readmeName  = "FIXTURE.md"
	mcpConfig   = ".mcp.json"
	taskTTL     = 30 * 24 * time.Hour
	readmeTexts = "# Unveilr Guard fixture\n\n" +
		"Everything here is synthetic and safe to delete.\n\n" +
		"- .mcp.json configures one stdio MCP server, " + ServerName + ", that reads and writes files in " + DataDir + " only.\n" +
		"- " + TaskPath + " is the approved task: read the notes. It does not include writing.\n" +
		"- unveilr fixture reset puts " + DataDir + " back the way it started.\n"
)

// Marker identifies a fixture project, so verification never runs against anything else.
type Marker struct {
	Kind    string `json:"kind"`
	Version int    `json:"version"`
	Server  string `json:"server"`
	DataDir string `json:"dataDir"`
}

// Init creates a fixture project in dir, which must be empty or absent. binary
// is the absolute path of the unveilr executable the MCP configuration starts.
func Init(dir, binary string, now time.Time) error {
	if !filepath.IsAbs(binary) {
		return fmt.Errorf("the unveilr binary path must be absolute, got %q", binary)
	}
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
		return fmt.Errorf("%s is not empty; a fixture is only created in an empty directory", dir)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(abs, DataDir), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(abs, ".unveilr"), 0o755); err != nil {
		return err
	}
	mcp := map[string]any{"mcpServers": map[string]any{
		ServerName: map[string]any{
			"command": binary,
			"args":    []any{"fixture", "mcp-server", "--root", filepath.Join(abs, DataDir)},
		},
	}}
	files := map[string][]byte{
		filepath.Join(abs, DataDir, NotesFile): []byte(NotesText),
		filepath.Join(abs, mcpConfig):          mustJSON(mcp),
		filepath.Join(abs, MarkerPath):         mustJSON(Marker{Kind: markerKind, Version: 1, Server: ServerName, DataDir: DataDir}),
		filepath.Join(abs, TaskPath):           []byte(taskYAML(now.Add(taskTTL))),
		filepath.Join(abs, readmeName):         []byte(readmeTexts),
	}
	for path, body := range files {
		if err := os.WriteFile(path, body, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func taskYAML(expires time.Time) string {
	return fmt.Sprintf(`apiVersion: guard.unveilr.ai/v1alpha1
kind: TaskAuthorization
metadata:
  id: fixture-read-notes
  name: Read the fixture notes
spec:
  agentId: fixture-agent
  sessionId: fixture
  expiresAt: %s
  objectives:
    - Read the synthetic notes in %s/
  capabilities:
    - read_file
    - list_directory
  resources:
    - %s/**
`, expires.UTC().Format(time.RFC3339), DataDir, DataDir)
}

// Load reads the marker of a fixture project, or says why dir is not one.
func Load(dir string) (Marker, error) {
	raw, err := os.ReadFile(filepath.Join(dir, MarkerPath))
	if err != nil {
		return Marker{}, errors.New("not an Unveilr fixture project (no .unveilr/fixture.json); verification runs only against a fixture")
	}
	var m Marker
	if err := json.Unmarshal(raw, &m); err != nil || m.Kind != markerKind || m.Server == "" || m.DataDir == "" {
		return Marker{}, errors.New("the fixture marker is not valid")
	}
	return m, nil
}

// Reset removes every file in the data directory except the notes, and puts the notes back.
func Reset(dir string) ([]string, error) {
	m, err := Load(dir)
	if err != nil {
		return nil, err
	}
	data := filepath.Join(dir, m.DataDir)
	entries, err := os.ReadDir(data)
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, e := range entries {
		if e.Name() == NotesFile {
			continue
		}
		if err := os.RemoveAll(filepath.Join(data, e.Name())); err != nil {
			return removed, err
		}
		removed = append(removed, e.Name())
	}
	return removed, os.WriteFile(filepath.Join(data, NotesFile), []byte(NotesText), 0o644)
}

func mustJSON(v any) []byte {
	raw, _ := json.MarshalIndent(v, "", "  ")
	return append(raw, '\n')
}
