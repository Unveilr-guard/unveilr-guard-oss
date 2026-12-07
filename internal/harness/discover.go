// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package harness

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Env is everything discovery reads from the machine, so tests can supply their own.
type Env struct {
	Home     string
	GOOS     string
	Getenv   func(string) string
	LookPath func(string) (string, error)
	// Version returns the first line a binary prints for --version, or "".
	Version  func(path string) string
	ReadFile func(string) ([]byte, error)
	Exists   func(string) bool
}

// DefaultEnv reads the real machine. Version runs `<binary> --version` with a
// five-second limit, the same thing a person would type; pass noExec to skip it.
func DefaultEnv(noExec bool) Env {
	home, _ := os.UserHomeDir()
	env := Env{
		Home:     home,
		GOOS:     runtime.GOOS,
		Getenv:   os.Getenv,
		LookPath: exec.LookPath,
		ReadFile: os.ReadFile,
		Exists: func(p string) bool {
			_, err := os.Stat(p)
			return err == nil
		},
		Version: func(string) string { return "" },
	}
	if !noExec {
		env.Version = runVersion
	}
	return env
}

func runVersion(path string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "--version").Output()
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	if len(line) > 120 {
		line = line[:120]
	}
	return line
}

// Found is a configuration file that exists.
type Found struct {
	Path    string `json:"path"`
	Display string `json:"display"`
	Kind    string `json:"kind"`
	Scope   string `json:"scope"`
}

// Installation is what discovery saw of one harness on this machine.
type Installation struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Present     bool     `json:"present"`
	Binary      string   `json:"binary,omitempty"`
	Version     string   `json:"version,omitempty"`
	HomeDirs    []string `json:"homeDirs,omitempty"`
	ConfigFiles []Found  `json:"configFiles"`
}

// Discover reports every registered harness, present or not. project, when not
// empty, is the repository whose project-scope files are also listed.
func Discover(env Env, project string) []Installation {
	var out []Installation
	for _, a := range Registry() {
		inst := Installation{ID: a.ID, Name: a.Name, ConfigFiles: []Found{}}
		for _, bin := range a.Binaries {
			if path, err := env.LookPath(bin); err == nil && path != "" {
				inst.Binary = path
				inst.Version = env.Version(path)
				break
			}
		}
		for _, dir := range a.HomeDirs {
			if full := filepath.Join(env.Home, dir); env.Exists(full) {
				inst.HomeDirs = append(inst.HomeDirs, displayPath(env, full, project))
			}
		}
		for _, cf := range a.ConfigFiles {
			path := resolve(env, cf, project)
			if path == "" || !env.Exists(path) {
				continue
			}
			inst.ConfigFiles = append(inst.ConfigFiles, Found{Path: path, Display: displayPath(env, path, project), Kind: cf.Kind, Scope: cf.Scope})
		}
		inst.Present = inst.Binary != "" || len(inst.HomeDirs) > 0 || len(inst.ConfigFiles) > 0
		out = append(out, inst)
	}
	return out
}

func resolve(env Env, cf ConfigFile, project string) string {
	switch cf.Base {
	case "home":
		return filepath.Join(env.Home, cf.Path)
	case "claude_config":
		dir := env.Getenv("CLAUDE_CONFIG_DIR")
		if dir == "" {
			dir = filepath.Join(env.Home, ".claude")
		}
		return filepath.Join(dir, cf.Path)
	case "codex_home":
		dir := env.Getenv("CODEX_HOME")
		if dir == "" {
			dir = filepath.Join(env.Home, ".codex")
		}
		return filepath.Join(dir, cf.Path)
	case "project":
		if project == "" {
			return ""
		}
		return filepath.Join(project, filepath.FromSlash(cf.Path))
	case "system":
		if cf.OS != "" && cf.OS != env.GOOS {
			return ""
		}
		return cf.Path
	}
	return ""
}

// displayPath keeps the home directory and the project root out of reports.
func displayPath(env Env, path, project string) string {
	if project != "" {
		if rel, err := filepath.Rel(project, path); err == nil && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(rel)
		}
	}
	if env.Home != "" && strings.HasPrefix(path, env.Home+string(filepath.Separator)) {
		return "~/" + filepath.ToSlash(strings.TrimPrefix(path, env.Home+string(filepath.Separator)))
	}
	return path
}

var semverPrefix = regexp.MustCompile(`(\d+)\.(\d+)\.(\d+)`)

// versionAtLeast compares the first x.y.z in have with want. ok is false when
// have has no version in it, which callers must treat as unknown.
func versionAtLeast(have, want string) (atLeast, ok bool) {
	h, w := semverPrefix.FindStringSubmatch(have), semverPrefix.FindStringSubmatch(want)
	if h == nil || w == nil {
		return false, false
	}
	for i := 1; i <= 3; i++ {
		a, _ := strconv.Atoi(h[i])
		b, _ := strconv.Atoi(w[i])
		if a != b {
			return a > b, true
		}
	}
	return true, true
}
