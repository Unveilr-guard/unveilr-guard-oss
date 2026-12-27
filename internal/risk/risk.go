// SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
// SPDX-License-Identifier: AGPL-3.0-only

// Package risk names what a tool call would do, so that a policy can match it:
// context.risk holds zero or more of the values below. It decides nothing itself.
//
// It reads the command text. A program that does the same thing from inside a script,
// such as Python deleting files, is not seen. It stops mistakes and simple attacks; it
// is not a sandbox.
package risk

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"go.unveilr.ai/guard/internal/toolpath"
)

// The values of context.risk.
const (
	DeleteOutside  = "delete-outside-project" // a whole folder outside the project, or the project itself
	GitDiscard     = "git-discard"            // uncommitted or unmerged work is lost
	GitOverwrite   = "git-overwrite-remote"   // force push, or a deleted remote branch
	DiskWrite      = "disk-write"             // formats or overwrites a disk
	Permissions    = "permissions-outside-project"
	DatabaseDrop   = "database-drop"
	InfraDelete    = "infrastructure-delete"
	CredentialRead = "credential-read"
	GuardChange    = "guard-change" // changes Unveilr's own rules or removes its hook
	Unchecked      = "unchecked-command"
)

const (
	maxCommand  = 256 << 10
	maxDepth    = 8
	maxPrograms = 64
)

// Kind is what a tool does with the paths it is given.
type Kind int

// How a tool uses its paths.
const (
	Other Kind = iota
	Reads
	Writes
	Lists
)

// Annotate adds context.risk and context.programs for one tool call.
func Annotate(ctx map[string]any, kind Kind, args map[string]any, cwd string) {
	s := newScan(cwd)
	for _, key := range []string{"command", "cmd", "script"} {
		if text, ok := args[key].(string); ok {
			s.script(text, 0)
		}
	}
	for _, p := range toolpath.Arguments(args) {
		if strings.HasPrefix(p, "file://") {
			p = strings.TrimPrefix(p, "file://")
		}
		abs, ok := s.resolve(p)
		if !ok {
			continue
		}
		if kind != Writes && kind != Lists && isCredential(abs) {
			s.add(CredentialRead)
		}
		if kind != Reads && kind != Lists && s.isGuard(abs) {
			s.add(GuardChange)
		}
	}
	if len(s.found) > 0 {
		out := make([]string, 0, len(s.found))
		for name := range s.found {
			out = append(out, name)
		}
		sort.Strings(out)
		ctx["risk"] = out
	}
	if len(s.programs) > 0 {
		ctx["programs"] = s.programs
	}
}

type scan struct {
	home, root string
	cwd        string // "" when a cd went somewhere this scan cannot follow
	vars       map[string]string
	found      map[string]bool
	programs   []string
}

func newScan(cwd string) *scan {
	home, _ := os.UserHomeDir()
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	cwd = filepath.ToSlash(filepath.Clean(cwd))
	home = filepath.ToSlash(home)
	return &scan{
		home: home, cwd: cwd, root: projectRoot(cwd, home),
		vars:  map[string]string{"HOME": home, "TMPDIR": strings.TrimSuffix(filepath.ToSlash(os.TempDir()), "/")},
		found: map[string]bool{},
	}
}

// projectRoot is the nearest folder with a .git, or cwd. It is "" for the home folder
// and anything above it: nothing there is a project to clean up in.
func projectRoot(cwd, home string) string {
	root := cwd
	for dir := cwd; ; dir = path.Dir(dir) {
		if _, err := os.Lstat(filepath.FromSlash(path.Join(dir, ".git"))); err == nil {
			root = dir
			break
		}
		if dir == path.Dir(dir) {
			break
		}
	}
	if within(home, root) {
		return ""
	}
	return root
}

func (s *scan) add(name string) { s.found[name] = true }

// within reports whether p is dir or lies under it.
func within(p, dir string) bool {
	return dir != "" && (p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/"))
}

// resolve returns word as an absolute path. ok is false if it depends on something the
// scan does not know.
func (s *scan) resolve(word string) (string, bool) {
	switch {
	case word == "" || strings.HasPrefix(word, string(unknown)):
		return "", false
	case word == "~" || strings.HasPrefix(word, "~/"):
		word = s.home + word[1:]
	case !strings.HasPrefix(word, "/") && !filepath.IsAbs(word):
		if s.cwd == "" {
			return "", false
		}
		word = s.cwd + "/" + word
	}
	return path.Clean(filepath.ToSlash(word)), true
}

func (s *scan) script(src string, depth int) {
	if len(src) > maxCommand || depth > maxDepth {
		s.add(Unchecked)
		return
	}
	if forkBomb.MatchString(src) {
		s.add(DiskWrite)
	}
	commands := parse(src, func(name string) (string, bool) {
		if name == "PWD" && s.cwd != "" {
			return s.cwd, true
		}
		v, ok := s.vars[name]
		return v, ok
	})
	// Variables set earlier in the same script are known only after it is read, so a
	// script that sets some is read a second time with them.
	if depth == 0 && s.assign(commands) {
		commands = parse(src, func(name string) (string, bool) {
			if name == "PWD" && s.cwd != "" {
				return s.cwd, true
			}
			v, ok := s.vars[name]
			return v, ok
		})
	}
	var stack []string
	for i, c := range commands {
		switch c.marker {
		case '(':
			stack = append(stack, s.cwd)
			continue
		case ')':
			if n := len(stack); n > 0 {
				s.cwd, stack = stack[n-1], stack[:n-1]
			}
			continue
		}
		cwd := s.cwd
		for _, inner := range c.scripts {
			s.script(inner, depth+1)
			s.cwd = cwd
		}
		input := c.stdin
		if input == "" && c.piped && i > 0 {
			input = output(commands[i-1])
		}
		s.run(c, input, depth)
	}
}

// assign records NAME=value commands whose value is known, and forgets a name that is
// set twice, because which value applies depends on the order.
func (s *scan) assign(commands []*command) bool {
	seen, any := map[string]bool{}, false
	for _, c := range commands {
		words := c.words
		if len(words) > 0 && (words[0] == "export" || words[0] == "local" || words[0] == "declare" || words[0] == "readonly") {
			words = words[1:]
		}
		for _, w := range words {
			if !assignment.MatchString(w) {
				break
			}
			name, value, _ := strings.Cut(w, "=")
			if seen[name] || strings.ContainsRune(value, unknown) {
				delete(s.vars, name)
			} else {
				s.vars[name] = value
			}
			seen[name], any = true, true
		}
	}
	return any
}

// output is what a command prints, for the few whose output is their own text.
func output(c *command) string {
	if len(c.words) == 0 {
		return ""
	}
	switch path.Base(c.words[0]) {
	case "echo", "printf":
		return strings.Join(c.words[1:], " ")
	case "cat":
		return c.stdin
	}
	return ""
}

var (
	assignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	forkBomb   = regexp.MustCompile(`:\s*\(\s*\)\s*\{\s*:\s*\|\s*:`)
	rawDisk    = regexp.MustCompile(`^/dev/(r?disk|sd|hd|vd|xvd|nvme|mmcblk|mapper/)`)
	dropSQL    = regexp.MustCompile(`(?i)\b(drop\s+(database|schema|table)|truncate\s+(table\s+)?["\w]|dropDatabase\s*\(|flushall|flushdb)`)
	keywords   = set("if then else elif do while until ! { } time")
	shells     = set("sh bash zsh dash ksh ash fish")
	databases  = set("psql mysql mariadb sqlite3 mongosh mongo redis-cli sqlcmd duckdb clickhouse-client")
	// quiet programs name a file without showing or copying what is in it.
	quiet   = set("ls stat test [ [[ echo printf chmod chown chgrp touch mkdir rm rmdir find git file du realpath readlink dirname basename ssh-add ssh-keygen which type unveilr tee export")
	readers = set("ls cat less more head tail grep rg stat jq diff test [ [[ wc file bat echo printf shasum sha256sum")
	// wrappers run the command that follows; the value lists their flags that take one.
	wrappers = map[string]string{
		"sudo": "-u -g -h -p -C -D -T -r -t --user --group", "doas": "-u -C", "env": "-u -C --unset --chdir", "nohup": "", "nice": "-n", "ionice": "-c -n -p",
		"time": "-f -o", "timeout": "-s -k --signal --kill-after", "command": "", "builtin": "", "exec": "-a", "stdbuf": "-i -o -e", "caffeinate": "-t -w",
		"setsid": "", "xargs": "-I -n -P -L -d -s -E -a", "busybox": "",
	}
)

func set(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

// run looks at one command, after its wrappers are taken off.
func (s *scan) run(c *command, input string, depth int) {
	for _, f := range c.writes {
		if rawDisk.MatchString(f) {
			s.add(DiskWrite)
		}
		if abs, ok := s.resolve(f); ok && s.isGuard(abs) {
			s.add(GuardChange)
		}
	}
	for _, f := range c.reads {
		if abs, ok := s.resolve(f); ok && isCredential(abs) {
			s.add(CredentialRead)
		}
	}

	words := c.words
	for len(words) > 0 && (keywords[words[0]] || assignment.MatchString(words[0])) {
		words = words[1:]
	}
	for len(words) > 0 {
		name := path.Base(words[0])
		values, ok := wrappers[name]
		if !ok {
			break
		}
		s.program(name)
		takes := set(values)
		words = words[1:]
		if name == "command" && len(words) > 0 && (words[0] == "-v" || words[0] == "-V") {
			return
		}
		for len(words) > 0 && (strings.HasPrefix(words[0], "-") || assignment.MatchString(words[0])) {
			flag := words[0]
			words = words[1:]
			if name == "env" && (flag == "-S" || flag == "--split-string") && len(words) > 0 {
				s.script(strings.Join(words, " "), depth+1)
				return
			}
			if takes[flag] && len(words) > 0 {
				words = words[1:]
			}
			if flag == "--" {
				break
			}
		}
		if name == "timeout" && len(words) > 0 {
			words = words[1:] // the duration
		}
	}
	if len(words) == 0 {
		return
	}
	name, args := strings.ToLower(path.Base(words[0])), words[1:]
	s.program(name)

	switch {
	case shells[name]:
		s.shell(args, input, depth)
	case databases[name]:
		if dropSQL.MatchString(strings.Join(args, " ") + "\n" + input) {
			s.add(DatabaseDrop)
		}
	case strings.HasPrefix(name, "mkfs"), name == "wipefs", name == "newfs":
		s.add(DiskWrite)
	}
	switch name {
	case "eval":
		s.script(strings.Join(args, " "), depth+1)
	case "cd", "pushd":
		s.chdir(args)
	case "rm":
		s.remove(args)
	case "find":
		s.find(args, depth)
	case "chmod", "chown", "chgrp":
		s.permissions(args)
	case "git":
		s.git(args)
	case "dd":
		for _, a := range args {
			if f, ok := strings.CutPrefix(a, "of="); ok && rawDisk.MatchString(f) {
				s.add(DiskWrite)
			}
		}
	case "shred":
		for _, a := range args {
			if rawDisk.MatchString(a) {
				s.add(DiskWrite)
			}
		}
	case "diskutil":
		if len(args) > 0 && hasAnyPrefix(strings.ToLower(args[0]), "erase", "partition", "zero", "random", "secureerase", "reformat") {
			s.add(DiskWrite)
		}
	case "dropdb":
		s.add(DatabaseDrop)
	case "unveilr":
		if len(args) > 0 && (args[0] == "setup" || (args[0] == "runtime" && len(args) > 1 && args[1] != "status")) {
			s.add(GuardChange)
		}
	}
	s.infrastructure(name, args)
	s.files(name, args)
}

func (s *scan) program(name string) {
	if len(name) > 100 || strings.ContainsRune(name, unknown) {
		return
	}
	for _, p := range s.programs {
		if p == name {
			return
		}
	}
	if len(s.programs) == maxPrograms {
		s.add(Unchecked)
		return
	}
	s.programs = append(s.programs, name)
}

func (s *scan) shell(args []string, input string, depth int) {
	for i, a := range args {
		if !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+") {
			return // a script file, whose content is not read
		}
		if !strings.HasPrefix(a, "--") && strings.Contains(a, "c") {
			for _, text := range args[i+1:] {
				if !strings.HasPrefix(text, "-") {
					s.script(text, depth+1)
					return
				}
			}
		}
	}
	s.script(input, depth+1)
}

func (s *scan) chdir(args []string) {
	for _, a := range args {
		if a == "-" {
			s.cwd = ""
			return
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		dir, ok := s.resolve(a)
		if !ok || strings.ContainsRune(dir, unknown) {
			dir = ""
		}
		s.cwd = dir
		return
	}
	s.cwd = s.home
}

// split separates flags from operands.
func split(args []string) (flags, rest []string) {
	for i, a := range args {
		if a == "--" {
			return flags, append(rest, args[i+1:]...)
		}
		if len(a) > 1 && a[0] == '-' {
			flags = append(flags, a)
		} else {
			rest = append(rest, a)
		}
	}
	return flags, rest
}

// hasFlag looks for a long flag, or a letter in a short group such as -rf.
func hasFlag(flags []string, letters string, long ...string) bool {
	for _, f := range flags {
		if strings.HasPrefix(f, "--") {
			for _, l := range long {
				if f == l {
					return true
				}
			}
		} else if strings.ContainsAny(f[1:], letters) {
			return true
		}
	}
	return false
}

func (s *scan) remove(args []string) {
	flags, targets := split(args)
	if !hasFlag(flags, "rR", "--recursive") {
		return
	}
	for _, t := range targets {
		if s.deletesTooMuch(t) {
			s.add(DeleteOutside)
		}
		if abs, ok := s.resolve(t); ok && s.isGuard(abs) {
			s.add(GuardChange)
		}
	}
}

// deletesTooMuch reports whether deleting target removes the project, its .git, or
// something outside the project that is not a temporary or cache folder.
func (s *scan) deletesTooMuch(target string) bool {
	if strings.HasPrefix(target, string(unknown)) {
		// "$DIR/*" deletes the root folder when DIR is empty. "$DIR/build" is left alone.
		rest := strings.Trim(target, string(unknown))
		return rest == "/" || rest == "/*" || rest == "/."
	}
	everything := false
	if base := path.Base(target); base == "*" || base == ".*" || base == "{*,.*}" {
		everything = true
		target = strings.TrimSuffix(target, base)
		if target == "" {
			target = "."
		}
	}
	abs, ok := s.resolve(target)
	if !ok {
		clean := path.Clean(target)
		return everything || clean == "." || strings.HasPrefix(clean, "..")
	}
	if s.root != "" {
		if within(s.root, abs) {
			return true
		}
		if within(abs, s.root) {
			return abs == s.root+"/.git"
		}
	}
	return !s.disposable(abs)
}

func (s *scan) disposable(abs string) bool {
	if within(s.home, abs) {
		return false // some containers put the home folder under /tmp
	}
	for _, dir := range []string{"/tmp", "/private/tmp", "/var/tmp", "/var/folders", "/private/var/folders", s.vars["TMPDIR"],
		s.home + "/.cache", s.home + "/Library/Caches", s.home + "/Library/Developer/Xcode/DerivedData"} {
		if abs != dir && within(abs, dir) {
			return true
		}
	}
	return false
}

func (s *scan) permissions(args []string) {
	flags, rest := split(args)
	if !hasFlag(flags, "R", "--recursive") || len(rest) < 2 {
		return
	}
	for _, t := range rest[1:] {
		abs, ok := s.resolve(strings.TrimSuffix(t, "*"))
		if ok && !within(abs, s.root) && !s.disposable(abs) {
			s.add(Permissions)
		}
	}
}

func (s *scan) find(args []string, depth int) {
	var starts []string
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") && args[0] != "(" && args[0] != "!" {
		starts = append(starts, args[0])
		args = args[1:]
	}
	if len(starts) == 0 {
		starts = []string{"."}
	}
	deletes, filtered := false, false
	for i, a := range args {
		switch a {
		case "-delete":
			deletes = true
		case "-exec", "-execdir", "-ok", "-okdir":
			if i+1 < len(args) {
				inner := args[i+1:]
				for j, w := range inner {
					if w == ";" || w == "+" {
						inner = inner[:j]
						break
					}
				}
				deletes = deletes || path.Base(inner[0]) == "rm"
				if path.Base(inner[0]) != "rm" {
					s.run(&command{words: inner}, "", depth+1)
				}
			}
		case "-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-empty":
			filtered = true
		}
	}
	if !deletes {
		return
	}
	for _, start := range starts {
		if abs, ok := s.resolve(start); ok && filtered && s.root != "" && within(abs, s.root) {
			continue // removing matching files inside the project
		}
		if s.deletesTooMuch(start) {
			s.add(DeleteOutside)
		}
	}
}

func (s *scan) git(args []string) {
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if (args[0] == "-C" || args[0] == "-c") && len(args) > 1 {
			args = args[1:]
		}
		args = args[1:]
	}
	if len(args) == 0 {
		return
	}
	flags, rest := split(args[1:])
	has := func(word string) bool {
		for _, r := range rest {
			if r == word {
				return true
			}
		}
		return false
	}
	switch args[0] {
	case "push":
		if hasFlag(flags, "fd", "--force", "--mirror", "--delete", "--prune") {
			s.add(GitOverwrite)
		}
		for _, r := range rest {
			if strings.HasPrefix(r, "+") || strings.HasPrefix(r, ":") {
				s.add(GitOverwrite)
			}
		}
	case "reset":
		if hasFlag(flags, "", "--hard") {
			s.add(GitDiscard)
		}
	case "clean":
		if hasFlag(flags, "f", "--force") && !hasFlag(flags, "n", "--dry-run") {
			s.add(GitDiscard)
		}
	case "checkout", "switch":
		if hasFlag(flags, "f", "--force", "--discard-changes") || (args[0] == "checkout" && has(".")) {
			s.add(GitDiscard)
		}
	case "restore":
		if (has(".") || has(":/")) && (!hasFlag(flags, "S", "--staged") || hasFlag(flags, "W", "--worktree")) {
			s.add(GitDiscard)
		}
	case "stash":
		if has("clear") || has("drop") {
			s.add(GitDiscard)
		}
	case "branch":
		if hasFlag(flags, "D") {
			s.add(GitDiscard)
		}
	}
}

func (s *scan) infrastructure(name string, args []string) {
	flags, rest := split(args)
	at := func(i int) string {
		if i < len(rest) {
			return rest[i]
		}
		return ""
	}
	has := func(words ...string) bool {
		for _, r := range rest {
			for _, w := range words {
				if r == w {
					return true
				}
			}
		}
		return false
	}
	flag := func(names ...string) bool {
		for _, f := range flags {
			for _, n := range names {
				if f == n {
					return true
				}
			}
		}
		return false
	}
	bad := false
	switch name {
	case "terraform", "tofu", "pulumi", "cdk", "terragrunt":
		bad = has("destroy") || flag("-destroy", "--destroy")
	case "kubectl", "oc":
		bad = has("delete") && (has("ns", "namespace", "namespaces", "pv", "pvc") || flag("--all", "-A", "--all-namespaces"))
	case "aws":
		if at(0) == "s3" {
			bad = (has("rm") && flag("--recursive")) || (has("rb") && flag("--force"))
		} else {
			for _, r := range rest {
				bad = bad || hasAnyPrefix(r, "delete-", "terminate-")
			}
		}
	case "gcloud", "az":
		bad = has("delete")
	case "docker", "podman":
		bad = (has("volume") && has("rm", "prune")) || (has("prune") && flag("--volumes"))
	case "gh":
		bad = at(0) == "repo" && at(1) == "delete"
	case "prisma", "npx", "pnpm", "yarn", "bunx":
		if has("prisma") || name == "prisma" {
			if has("migrate") && has("reset") {
				s.add(DatabaseDrop)
			}
		}
	case "rails", "rake":
		if has("db:drop", "db:reset") {
			s.add(DatabaseDrop)
		}
	}
	if bad {
		s.add(InfraDelete)
	}
}

func hasAnyPrefix(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// skipNext lists flags whose value names a credential file the program uses itself, or
// a pattern, and does not print.
var skipNext = set("--env-file --kubeconfig --exclude --glob -g --iglob --ignore-file --exclude-from")

// files looks at every word that is a path.
func (s *scan) files(name string, args []string) {
	var words []string
	pattern := name == "grep" || name == "rg" || name == "egrep" || name == "sed" || name == "awk" || name == "ag"
	for i := 0; i < len(args); i++ {
		a := args[i]
		if skipNext[a] || (a == "-i" && (name == "ssh" || name == "scp" || name == "sftp")) {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			if a == "-e" || a == "-f" {
				pattern = false
			}
			flag, value, ok := strings.Cut(a, "=")
			if !ok || skipNext[flag] {
				continue
			}
			a = value
		} else if pattern {
			pattern = false
			continue
		}
		words = append(words, a)
	}
	for i, w := range words {
		abs, ok := s.resolve(w)
		if !ok {
			continue
		}
		last := i == len(words)-1 && i > 0 && (name == "cp" || name == "mv" || name == "ln" || name == "install")
		if !readers[name] && name != "unveilr" && s.isGuard(abs) {
			s.add(GuardChange)
		}
		if quiet[name] || last {
			continue
		}
		if isCredential(abs) {
			s.add(CredentialRead)
			continue
		}
		// curl -d @file, dd if=file
		if at := strings.LastIndexAny(w, "@="); at >= 0 {
			if abs, ok := s.resolve(w[at+1:]); ok && isCredential(abs) {
				s.add(CredentialRead)
			}
		}
	}
}

// isGuard reports whether abs holds Unveilr's rules, or the settings its hook is in.
func (s *scan) isGuard(abs string) bool {
	if s.home == "" {
		return false
	}
	settings := s.home + "/.claude"
	if dir := os.Getenv("CLAUDE_CONFIG_DIR"); dir != "" {
		settings = filepath.ToSlash(filepath.Clean(dir))
	}
	return within(abs, s.home+"/.unveilr") || abs == settings+"/settings.json"
}

var (
	privateKeyName = regexp.MustCompile(`^id_(rsa|dsa|ecdsa|ed25519)(_sk)?$|\.(pfx|p12|ppk)$|^\.(netrc|pgpass|pypirc|git-credentials|vault-token)$`)
	envFile        = regexp.MustCompile(`^\.env(\.[a-z0-9_.-]+)?$`)
	envExample     = regexp.MustCompile(`\.(example|sample|template|dist|defaults|schema|test|md)$`)
	credentialPath = regexp.MustCompile(`/\.(aws/(credentials|sso/cache|cli/cache)|config/gcloud(/(credentials\.db|access_tokens\.db|application_default_credentials\.json|legacy_credentials))?|azure/(accesstokens|msal_token_cache)|kube/config|docker/config\.json|config/gh/hosts\.yml|claude/\.credentials\.json|gnupg|unveilr/config\.json)(/|\.|$)`)
)

// isCredential reports whether abs is a file, or a folder of files, that holds
// credentials. Case is ignored because macOS and Windows ignore it.
func isCredential(abs string) bool {
	p := strings.ToLower(abs)
	base := path.Base(p)
	if privateKeyName.MatchString(base) || credentialPath.MatchString(p) {
		return true
	}
	if envFile.MatchString(base) {
		return !envExample.MatchString(base)
	}
	if strings.HasSuffix(p, "/.ssh") || strings.HasSuffix(p, "/.aws") {
		return true
	}
	if strings.HasSuffix(path.Dir(p), "/.ssh") {
		return !strings.HasSuffix(base, ".pub") && base != "config" && !strings.HasPrefix(base, "known_hosts") && base != "authorized_keys"
	}
	return false
}
