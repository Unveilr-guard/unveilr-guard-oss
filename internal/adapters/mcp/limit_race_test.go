// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

//go:build race

package mcp

import "time"

// The race detector makes these checks about ten times slower, and CI runs every package
// at once. `make trust` runs the same test without it, against the strict limit.
const checkLimit = 60 * time.Second
