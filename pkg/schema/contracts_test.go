// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package schema_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.unveilr.ai/guard/pkg/schema"
)

type contractManifest struct {
	ContractVersion int    `json:"contractVersion"`
	APIVersion      string `json:"apiVersion"`
	PrimaryBinary   string `json:"primaryBinary"`
	CommandSurface  struct {
		Repository []string `json:"repository"`
		MCP        []string `json:"mcp"`
	} `json:"commandSurface"`
	Schemas []string `json:"schemas"`
}

func TestContractManifestIsCompleteAndVersioned(t *testing.T) {
	root := filepath.Join("..", "..")
	raw, err := os.ReadFile(filepath.Join(root, "contracts", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest contractManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.ContractVersion != 1 || manifest.APIVersion != schema.APIVersion {
		t.Fatalf("contract/API version = %d/%q", manifest.ContractVersion, manifest.APIVersion)
	}
	if manifest.PrimaryBinary != "unveilr" {
		t.Fatalf("primary binary = %q, want unveilr", manifest.PrimaryBinary)
	}
	if !containsString(manifest.CommandSurface.Repository, "repo scan") ||
		!containsString(manifest.CommandSurface.MCP, "mcp discover") {
		t.Fatalf("namespaced CLI surface missing: %+v", manifest.CommandSurface)
	}
	if len(manifest.Schemas) != 7 {
		t.Fatalf("schema count = %d, want 7", len(manifest.Schemas))
	}
	for _, name := range manifest.Schemas {
		schemaRaw, err := os.ReadFile(filepath.Join(root, "schemas", name))
		if err != nil {
			t.Errorf("manifest schema %q: %v", name, err)
			continue
		}
		var document map[string]any
		if err := json.Unmarshal(schemaRaw, &document); err != nil {
			t.Errorf("parse %q: %v", name, err)
			continue
		}
		id, _ := document["$id"].(string)
		if !strings.Contains(id, "/v1alpha1/") {
			t.Errorf("schema %q has unversioned id %q", name, id)
		}
	}
}

func TestNewWireKindsCarryTheSharedAPIVersion(t *testing.T) {
	values := []any{
		schema.AgentIdentity{APIVersion: schema.APIVersion, Kind: schema.KindAgentIdentity},
		schema.DiscoveryResult{APIVersion: schema.APIVersion, Kind: schema.KindDiscovery},
		schema.RuntimeAttestation{APIVersion: schema.APIVersion, Kind: schema.KindAttestation},
	}
	for _, value := range values {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got["apiVersion"] != schema.APIVersion || got["kind"] == "" {
			t.Errorf("unversioned wire value: %s", raw)
		}
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
