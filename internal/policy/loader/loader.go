// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Package loader reads local policy-as-code files without any network access.
package loader

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"go.unveilr.ai/guard/pkg/policy"
)

// Result contains validated policies and any non-fatal validation warnings.
type Result struct {
	Policies []policy.Policy
	Warnings []policy.Problem
	Files    []string
}

// Load reads YAML files from explicit files and directories. Directory entries
// are sorted so policy hashes and diagnostics are stable across filesystems.
func Load(paths []string) (Result, error) {
	files, err := policyFiles(paths)
	if err != nil {
		return Result{}, err
	}

	result := Result{Files: files}
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			return Result{}, fmt.Errorf("read policy %s: %w", path, err)
		}
		parsed, err := policy.Parse(data)
		if err != nil {
			return Result{}, fmt.Errorf("%s: %w", path, err)
		}
		problems := policy.Validate(parsed)
		if policy.Fatal(problems) {
			return Result{}, fmt.Errorf("%s: %s", path, joinProblems(problems, true))
		}
		for _, problem := range problems {
			if !problem.Fatal {
				result.Warnings = append(result.Warnings, problem)
			}
		}
		result.Policies = append(result.Policies, parsed)
	}
	return result, nil
}

// DiscoverDefaults returns only default local policy paths that already exist.
// Absence is normal on a first run; an explicit path passed to Load is not.
func DiscoverDefaults() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	candidates := []string{
		filepath.Join(home, ".unveilr", "policy.yaml"),
		filepath.Join(home, ".unveilr", "policy.yml"),
		filepath.Join(home, ".unveilr", "policies"),
	}
	var out []string
	for _, candidate := range candidates {
		info, err := os.Stat(candidate)
		if err != nil {
			continue
		}
		if info.IsDir() {
			// An empty default directory is normal; Load rejects an empty named one.
			if entries, err := os.ReadDir(candidate); err == nil && !hasYAML(entries) {
				continue
			}
		}
		out = append(out, candidate)
	}
	return out
}

func policyFiles(paths []string) ([]string, error) {
	var files []string
	seen := map[string]bool{}
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("policy path %s: %w", path, err)
		}
		if !info.IsDir() {
			if !isYAML(path) {
				return nil, fmt.Errorf("policy file %s must end in .yaml or .yml", path)
			}
			if !seen[path] {
				files = append(files, path)
				seen[path] = true
			}
			continue
		}

		entries, err := os.ReadDir(path)
		if err != nil {
			return nil, fmt.Errorf("read policy directory %s: %w", path, err)
		}
		if !hasYAML(entries) {
			return nil, fmt.Errorf("policy directory %s has no .yaml or .yml file", path)
		}
		for _, entry := range entries {
			if entry.IsDir() || !isYAML(entry.Name()) {
				continue
			}
			file := filepath.Join(path, entry.Name())
			if !seen[file] {
				files = append(files, file)
				seen[file] = true
			}
		}
	}
	sort.Strings(files)
	return files, nil
}

func hasYAML(entries []os.DirEntry) bool {
	for _, entry := range entries {
		if !entry.IsDir() && isYAML(entry.Name()) {
			return true
		}
	}
	return false
}

func isYAML(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".yaml" || ext == ".yml"
}

func joinProblems(problems []policy.Problem, fatalOnly bool) string {
	var messages []string
	for _, problem := range problems {
		if fatalOnly && !problem.Fatal {
			continue
		}
		messages = append(messages, problem.String())
	}
	return strings.Join(messages, "; ")
}
