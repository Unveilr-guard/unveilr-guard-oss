// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

package risk

import (
	"strings"
)

// unknown stands in a word for text only the shell can work out, such as $1 or $(date).
const unknown = '\x00'

// command is one simple command of a script, or a "(" or ")" marking a subshell.
type command struct {
	words   []string
	reads   []string // files after <
	writes  []string // files after > and >>
	stdin   string   // here-document or here-string
	scripts []string // $(...), `...`, <(...) and >(...)
	piped   bool     // reads the previous command's output
	marker  byte
}

type heredoc struct {
	end   string
	strip bool
	cmd   *command
}

// parse splits a shell script into its simple commands. It follows quoting, comments,
// here-documents and nesting. It is not a shell: aliases, functions and arrays are not
// expanded. Unbalanced input is read to its end, never dropped.
func parse(src string, expand func(name string) (string, bool)) []*command {
	var (
		out     []*command
		cur     = &command{}
		word    strings.Builder
		inWord  bool
		target  string // the redirection the next word belongs to
		pending []heredoc
	)
	endWord := func() {
		if !inWord {
			return
		}
		w := word.String()
		word.Reset()
		inWord = false
		switch target {
		case "<":
			cur.reads = append(cur.reads, w)
		case ">":
			cur.writes = append(cur.writes, w)
		case "<<<":
			cur.stdin = w
		case "<<", "<<-":
			pending = append(pending, heredoc{end: w, strip: target == "<<-", cmd: cur})
		default:
			cur.words = append(cur.words, w)
		}
		target = ""
	}
	endCommand := func(piped bool) {
		endWord()
		target = ""
		if len(cur.words)+len(cur.reads)+len(cur.writes)+len(cur.scripts) > 0 {
			out = append(out, cur)
		}
		cur = &command{piped: piped}
	}
	// dollar reads the expansion at src[i] == '$' and returns the index after it.
	dollar := func(i int) int {
		inWord = true
		rest := src[i+1:]
		switch {
		case strings.HasPrefix(rest, "("):
			end := closing(src, i+1)
			cur.scripts = append(cur.scripts, inside(src, i+2, end))
			word.WriteRune(unknown)
			return end + 1
		case strings.HasPrefix(rest, "{"):
			end := strings.IndexByte(rest, '}')
			if end < 0 {
				word.WriteRune(unknown)
				return len(src)
			}
			writeVar(&word, rest[1:end], expand)
			return i + 2 + end
		}
		n := 0
		for n < len(rest) && isName(rest[n], n > 0) {
			n++
		}
		if n == 0 {
			if rest != "" && strings.IndexByte("0123456789@*#?!-$", rest[0]) >= 0 {
				word.WriteRune(unknown)
				return i + 2
			}
			word.WriteByte('$')
			return i + 1
		}
		writeVar(&word, rest[:n], expand)
		return i + 1 + n
	}
	backtick := func(i int) int {
		inWord = true
		var b strings.Builder
		j := i + 1
		for ; j < len(src) && src[j] != '`'; j++ {
			if src[j] == '\\' && j+1 < len(src) {
				j++
			}
			b.WriteByte(src[j])
		}
		cur.scripts = append(cur.scripts, b.String())
		word.WriteRune(unknown)
		return j + 1
	}

	for i := 0; i < len(src); {
		c := src[i]
		switch c {
		case ' ', '\t', '\r':
			endWord()
			i++
		case '\n':
			endWord()
			i++
			for _, h := range pending {
				h.cmd.stdin, i = readHeredoc(src, i, h)
			}
			pending = nil
			endCommand(false)
		case ';':
			endCommand(false)
			i++
		case '&':
			if i+1 < len(src) && src[i+1] == '>' { // &> file
				endWord()
				i++
				continue
			}
			endCommand(false)
			i++
			if i < len(src) && src[i] == '&' {
				i++
			}
		case '|':
			or := i+1 < len(src) && src[i+1] == '|'
			endCommand(!or)
			i++
			if i < len(src) && (src[i] == '|' || src[i] == '&') {
				i++
			}
		case '(', ')':
			endCommand(false)
			out = append(out, &command{marker: c})
			i++
		case '#':
			if inWord {
				word.WriteByte(c)
				i++
				continue
			}
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case '\'':
			inWord = true
			end := strings.IndexByte(src[i+1:], '\'')
			if end < 0 {
				word.WriteString(src[i+1:])
				i = len(src)
				continue
			}
			word.WriteString(src[i+1 : i+1+end])
			i += end + 2
		case '"':
			inWord = true
			i++
			for i < len(src) && src[i] != '"' {
				switch {
				case src[i] == '\\' && i+1 < len(src):
					if strings.IndexByte("$`\"\\\n", src[i+1]) < 0 {
						word.WriteByte('\\')
					}
					if src[i+1] != '\n' {
						word.WriteByte(src[i+1])
					}
					i += 2
				case src[i] == '$':
					i = dollar(i)
				case src[i] == '`':
					i = backtick(i)
				default:
					word.WriteByte(src[i])
					i++
				}
			}
			i++
		case '\\':
			if i+1 < len(src) && src[i+1] != '\n' {
				inWord = true
				word.WriteByte(src[i+1])
			}
			i += 2
		case '$':
			if i+1 < len(src) && (src[i+1] == '\'' || src[i+1] == '"') { // $'...'
				i++
				continue
			}
			i = dollar(i)
		case '`':
			i = backtick(i)
		case '<', '>':
			if i+1 < len(src) && src[i+1] == '(' { // process substitution
				end := closing(src, i+1)
				cur.scripts = append(cur.scripts, inside(src, i+2, end))
				inWord = true
				word.WriteRune(unknown)
				i = end + 1
				continue
			}
			if inWord && strings.Trim(word.String(), "0123456789") == "" { // 2>file
				word.Reset()
				inWord = false
			}
			endWord()
			op := src[i : i+1]
			for _, long := range []string{"<<<", "<<-", "<<", "<>", ">>", ">|", ">&", "<&"} {
				if strings.HasPrefix(src[i:], long) {
					op = long
					break
				}
			}
			i += len(op)
			switch op {
			case "<<<", "<<-", "<<", "<":
				target = op
			case "<&":
				target = "<"
			default:
				target = ">"
			}
		default:
			inWord = true
			word.WriteByte(c)
			i++
		}
	}
	endWord()
	endCommand(false)
	return out
}

func isName(c byte, digits bool) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (digits && c >= '0' && c <= '9')
}

func writeVar(word *strings.Builder, expr string, expand func(string) (string, bool)) {
	n := 0
	for n < len(expr) && isName(expr[n], n > 0) {
		n++
	}
	value, ok := expand(expr[:n])
	// ${x:-y} is x when x is set. Other forms, such as ${x%/*}, change the value.
	if ok && (n == len(expr) || strings.HasPrefix(expr[n:], ":-") || strings.HasPrefix(expr[n:], ":?")) {
		word.WriteString(value)
		return
	}
	word.WriteRune(unknown)
}

// closing returns the index of the ")" that matches the "(" at src[open], or len(src).
func closing(src string, open int) int {
	depth := 0
	for i := open; i < len(src); i++ {
		switch src[i] {
		case '\\':
			i++
		case '\'':
			if end := strings.IndexByte(src[i+1:], '\''); end >= 0 {
				i += end + 1
			}
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return len(src)
}

func inside(src string, from, to int) string {
	if from > to || from > len(src) {
		return ""
	}
	return src[from:to]
}

func readHeredoc(src string, i int, h heredoc) (string, int) {
	var body strings.Builder
	for i < len(src) {
		end := strings.IndexByte(src[i:], '\n')
		line, next := src[i:], len(src)
		if end >= 0 {
			line, next = src[i:i+end], i+end+1
		}
		i = next
		if h.strip {
			line = strings.TrimLeft(line, "\t")
		}
		if line == h.end {
			break
		}
		body.WriteString(line + "\n")
	}
	return body.String(), i
}
