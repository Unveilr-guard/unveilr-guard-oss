// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !race

package mcp

import "time"

const checkLimit = 5 * time.Second
