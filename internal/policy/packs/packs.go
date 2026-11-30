// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Package packs holds reusable local policy documents.
// A pack is advice plus, where the effect is allow or deny, a rule the local
// proxy can enforce. require_approval is fail-closed locally and is not an
// approval workflow.
package packs

import (
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"
)

//go:embed *.yaml
var files embed.FS

// Names lists pack ids without the .yaml suffix.
func Names() []string {
	entries, err := fs.ReadDir(files, ".")
	if err != nil {
		return nil
	}
	var names []string
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".yaml") {
			names = append(names, strings.TrimSuffix(entry.Name(), ".yaml"))
		}
	}
	sort.Strings(names)
	return names
}

// Read returns one pack body.
func Read(name string) ([]byte, error) {
	name = strings.TrimSuffix(name, ".yaml")
	body, err := files.ReadFile(name + ".yaml")
	if err != nil {
		return nil, fmt.Errorf("unknown pack %q", name)
	}
	return body, nil
}
