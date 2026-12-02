package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const usage = `harnesscheck audits AI agent harness configs for risky permissions.

Usage:
  harnesscheck scan [flags] [dir-or-file ...]

Flags:
  -format text|json|html|sarif   output format (default text)
  -o FILE                        write the report to FILE instead of stdout
  -fail-on LEVEL                 exit 1 at or above this severity (default high; "none" never fails)
  -user                          also read ~/.claude/settings.json and ~/.claude.json
  -fix                           tighten Claude Code settings files (preview only; cordis.yml is never rewritten)
  -apply                         with -fix, write the changes (a .harnesscheck.bak backup is saved first)
  -no-color                      plain text

Exit codes: 0 clean at the chosen level, 1 findings at or above it, 2 usage or I/O error.
Reads files only. Makes no network calls. Never prints secret values.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stdout, usage)
		return 0
	}
	if args[0] == "version" || args[0] == "--version" {
		fmt.Fprintln(stdout, "harnesscheck", version)
		return 0
	}
	if args[0] != "scan" {
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "")
	out := fs.String("o", "", "")
	failOn := fs.String("fail-on", "high", "")
	user := fs.Bool("user", false, "")
	fix := fs.Bool("fix", false, "")
	apply := fs.Bool("apply", false, "")
	noColor := fs.Bool("no-color", false, "")
	// accept flags before and after the paths: scan DIR -format sarif
	var targets []string
	rest := args[1:]
	for {
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		targets = append(targets, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if *apply && !*fix {
		fmt.Fprintln(stderr, "-apply only works together with -fix")
		return 2
	}
	threshold := Severity(99)
	if !strings.EqualFold(*failOn, "none") {
		t, err := parseSeverity(*failOn)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		threshold = t
	}
	switch *format {
	case "text", "json", "html", "sarif":
	default:
		fmt.Fprintf(stderr, "unknown format %q\n", *format)
		return 2
	}
	if len(targets) == 0 {
		targets = []string{"."}
	}
	var srcs []*Source
	var fails []Finding
	seen := map[string]bool{}
	found := false
	for _, t := range targets {
		st, err := os.Stat(t)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		var paths []string
		if st.IsDir() {
			paths = discover(t, *user && !found)
		} else {
			paths = []string{t}
		}
		for _, p := range paths {
			abs, _ := filepath.Abs(p)
			if seen[abs] {
				continue
			}
			seen[abs] = true
			found = true
			disp := filepath.ToSlash(p)
			if st.IsDir() {
				if rel, err := filepath.Rel(t, p); err == nil && !strings.HasPrefix(rel, "..") {
					disp = filepath.ToSlash(rel)
				}
			}
			s, f := loadSource(disp, abs)
			if f != nil {
				fails = append(fails, *f)
				continue
			}
			if len(s.Kind) == 0 {
				if !st.IsDir() {
					fmt.Fprintf(stderr, "%s: no permissions, hooks, env or mcpServers keys. Nothing to audit.\n", disp)
				}
				continue
			}
			srcs = append(srcs, s)
		}
	}
	if len(srcs) == 0 && len(fails) == 0 {
		fmt.Fprintln(stderr, "no harness config files found (looked for .claude/settings*.json, .mcp.json, plugin manifests)")
		return 2
	}

	if *fix {
		for _, s := range srcs {
			if contains(s.Kind, "dsh") && !contains(s.Kind, "settings") {
				fmt.Fprintf(stdout, "skipped %s: YAML would lose its comments if rewritten, so dsh files are never auto-fixed.\n", s.Path)
				continue
			}
			if !contains(s.Kind, "settings") {
				continue
			}
			ch, err := applyFix(s, *apply)
			if err != nil {
				fmt.Fprintf(stderr, "%s: %v\n", s.Path, err)
				return 2
			}
			if len(ch) > 0 {
				fmt.Fprint(stdout, fixSummary(s, ch, *apply))
			}
		}
		if !*apply {
			fmt.Fprintln(stdout, "preview only. Add -apply to write these changes. JSON key order is not kept and comments do not exist in JSON, so review the diff.")
		}
		fmt.Fprintln(stdout, "not auto-fixed: plaintext secrets, unpinned packages, remote URLs, hook commands. These need a person.")
		if *apply {
			fmt.Fprintln(stdout, "\nre-scan:")
			// reload from disk and fall through to a fresh scan
			var re []*Source
			for _, s := range srcs {
				n, f := loadSource(s.Path, s.Abs)
				if f != nil {
					fmt.Fprintf(stderr, "%s is no longer valid after the fix: %s\n", s.Path, f.Detail)
					return 2
				}
				if len(n.Kind) > 0 {
					re = append(re, n)
				}
			}
			srcs = re
		} else {
			fmt.Fprintln(stdout)
		}
	}

	rep := scan(srcs, fails)
	var w io.Writer = stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		defer f.Close()
		w = f
	}
	var err error
	switch *format {
	case "json":
		err = writeJSON(w, rep)
	case "sarif":
		err = writeSARIF(w, rep)
	case "html":
		writeHTML(w, rep)
	default:
		color := *out == "" && !*noColor && os.Getenv("NO_COLOR") == "" && isTTY(os.Stdout)
		writeText(w, rep, color)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	for _, f := range rep.Findings {
		if f.Severity >= threshold {
			return 1
		}
	}
	return 0
}

func isTTY(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
