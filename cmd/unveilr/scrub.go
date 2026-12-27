// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"reflect"
	"strings"
	"unicode"
)

// scrub replaces control and text-direction characters in every string v points to.
// Names and paths from a scanned repository are printed to a terminal, where such
// characters can erase or rewrite what a person is about to approve.
func scrub(v any, keepNewlines bool) { scrubValue(reflect.ValueOf(v), keepNewlines) }

func scrubValue(v reflect.Value, keepNewlines bool) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			scrubValue(v.Elem(), keepNewlines)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				scrubValue(v.Field(i), keepNewlines)
			}
		}
	case reflect.Slice:
		for i := 0; i < v.Len(); i++ {
			scrubValue(v.Index(i), keepNewlines)
		}
	case reflect.String:
		if clean := printable(v.String(), keepNewlines); clean != v.String() && v.CanSet() {
			v.SetString(clean)
		}
	}
}

func printable(s string, keepNewlines bool) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' || (r == '\n' && keepNewlines) || (!unicode.IsControl(r) && !unicode.Is(unicode.Bidi_Control, r)) {
			return r
		}
		return '\uFFFD'
	}, s)
}
