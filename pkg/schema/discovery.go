// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package schema

// AgentIdentity is the portable identity/ownership record. Authentication
// remains with the customer's IdP; this contract binds that identity to the
// agent Unveilr evaluates.
type AgentIdentity struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	ID         string `json:"id"`
	Name       string `json:"name"`
	Owner      string `json:"owner"`
	Sponsor    string `json:"sponsor,omitempty"`
	State      string `json:"state"`
	Version    string `json:"version,omitempty"`
	Issuer     string `json:"issuer,omitempty"`
	Subject    string `json:"subject,omitempty"`
}

// DiscoveryResult is the stable wire shape returned by local static discovery.
// It records presence evidence; it never claims that an agent is running.
type DiscoveryResult struct {
	APIVersion string                `json:"apiVersion"`
	Kind       string                `json:"kind"`
	ObservedAt string                `json:"observedAt"`
	Agents     []DiscoveredAgent     `json:"agents"`
	MCPServers []DiscoveredMCPServer `json:"mcpServers"`
}

type DiscoveredAgent struct {
	Name     string `json:"name"`
	Evidence string `json:"evidence"`
}

type DiscoveredMCPServer struct {
	Name      string              `json:"name"`
	Source    string              `json:"source"`
	Command   string              `json:"command,omitempty"`
	Args      []string            `json:"args,omitempty"`
	URL       string              `json:"url,omitempty"`
	Transport string              `json:"transport"`
	Tools     []DiscoveredMCPTool `json:"tools,omitempty"`
}

type DiscoveredMCPTool struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// RuntimeAttestation is self-reported authority from the running process.
// Sources contain names and locations only; secret values are forbidden.
type RuntimeAttestation struct {
	APIVersion string   `json:"apiVersion"`
	Kind       string   `json:"kind"`
	ObservedAt string   `json:"observedAt"`
	Standing   bool     `json:"standing"`
	Sources    []string `json:"sources"`
	Providers  []string `json:"providers"`
}
