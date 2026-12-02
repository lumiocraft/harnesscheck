package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const version = "0.1.0"

// Severity ranks a finding. Higher is worse.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var sevNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string { return sevNames[s] }

func parseSeverity(v string) (Severity, error) {
	for i, n := range sevNames {
		if strings.EqualFold(v, n) {
			return Severity(i), nil
		}
	}
	return Info, fmt.Errorf("unknown severity %q (use info, low, medium, high, critical)", v)
}

func (s Severity) weight() int {
	return []int{0, 2, 8, 20, 40}[s]
}

// Finding is one problem in one file.
type Finding struct {
	ID       string   `json:"id"`
	Severity Severity `json:"-"`
	SevName  string   `json:"severity"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
	File     string   `json:"file"`
	Line     int      `json:"line,omitempty"`
	Evidence string   `json:"evidence,omitempty"`
	Fix      string   `json:"fix,omitempty"`
}

// Source is one parsed config file.
type Source struct {
	Path string // as shown to the user
	Abs  string
	Raw  string
	Data map[string]any
	Doc  any      // parsed YAML (cordis.yml)
	Kind []string // settings, mcp, plugin
}

// Caps is the effective permission summary across all scanned files.
type Caps struct {
	Mode          string   `json:"approval_mode"`
	Shell         string   `json:"shell"`
	ShellAuto     bool     `json:"shell_auto_approved"`
	Network       string   `json:"network"`
	FSWrite       string   `json:"fs_write"`
	SecretsInEnv  int      `json:"secrets_in_env"`
	DenyEnv       bool     `json:"denies_env_files"`
	DenyHomeCreds bool     `json:"denies_home_credentials"`
	Servers       int      `json:"mcp_servers"`
	Hooks         int      `json:"hooks"`
	Sandbox       string   `json:"dsh_sandbox,omitempty"`
	DshApproval   string   `json:"dsh_approval,omitempty"`
	DshPlugins    int      `json:"dsh_plugins,omitempty"`
	Notes         []string `json:"notes,omitempty"`
}

// Report is the full scan result.
type Report struct {
	Version  string    `json:"version"`
	Files    []string  `json:"files"`
	Caps     Caps      `json:"effective"`
	Findings []Finding `json:"findings"`
	Score    int       `json:"risk_score"`
	Grade    string    `json:"grade"`
}

func grade(score int) string {
	switch {
	case score == 0:
		return "A"
	case score < 15:
		return "B"
	case score < 35:
		return "C"
	case score < 60:
		return "D"
	default:
		return "F"
	}
}

func finish(r *Report) {
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	total := 0
	for i := range r.Findings {
		r.Findings[i].SevName = r.Findings[i].Severity.String()
		total += r.Findings[i].Severity.weight()
	}
	// saturating curve: never reaches 100, and every fix still moves the number
	r.Score = (100*total + (total+50)/2) / (total + 50)
	r.Grade = grade(total)
}

func loadSource(display, abs string) (*Source, *Finding) {
	b, err := os.ReadFile(abs)
	if err != nil {
		return nil, &Finding{ID: "HC000", Severity: High, Title: "Config file could not be read", Detail: err.Error(), File: display}
	}
	s := &Source{Path: display, Abs: abs, Raw: string(b)}
	if ext := strings.ToLower(filepath.Ext(abs)); ext == ".yml" || ext == ".yaml" {
		doc, err := parseYAML(s.Raw)
		if err != nil {
			f := &Finding{ID: "HC000", Severity: High, Title: "Config file could not be parsed, so it was NOT audited", Detail: err.Error(), File: display,
				Fix: "Fix the syntax, or tell the maintainers which YAML construct is missing. An unparsed file is an unaudited file."}
			if ye, ok := err.(*yamlErr); ok {
				f.Line = ye.Line
			}
			return nil, f
		}
		s.Doc = doc
		if isDsh(display, doc) {
			s.Kind = append(s.Kind, "dsh")
		}
		return s, nil
	}
	if err := json.Unmarshal(b, &s.Data); err != nil {
		f := &Finding{ID: "HC000", Severity: High, Title: "Config file is not valid JSON, so it was NOT audited", Detail: err.Error(), File: display,
			Fix: "Fix the syntax and scan again. An unparsed file is an unaudited file."}
		if se, ok := err.(*json.SyntaxError); ok {
			f.Line = 1 + strings.Count(s.Raw[:min(int(se.Offset), len(s.Raw))], "\n")
		}
		return nil, f
	}
	if s.Data == nil {
		s.Data = map[string]any{}
	}
	if _, ok := s.Data["mcpServers"]; ok {
		s.Kind = append(s.Kind, "mcp")
	}
	for _, k := range []string{"permissions", "hooks", "env", "defaultMode", "enableAllProjectMcpServers"} {
		if _, ok := s.Data[k]; ok {
			s.Kind = append(s.Kind, "settings")
			break
		}
	}
	if _, ok := s.Data["name"]; ok && strings.Contains(filepath.ToSlash(abs), "plugin") {
		s.Kind = append(s.Kind, "plugin")
	}
	return s, nil
}

// discover finds known config locations under root (and the user's home when asked).
func discover(root string, user bool) []string {
	var out []string
	add := func(p string) {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			out = append(out, p)
		}
	}
	for _, rel := range []string{".claude/settings.json", ".claude/settings.local.json", ".mcp.json", ".claude-plugin/plugin.json"} {
		add(filepath.Join(root, rel))
	}
	skip := map[string]bool{".git": true, "node_modules": true, "vendor": true, "dist": true}
	base := strings.Count(filepath.ToSlash(filepath.Clean(root)), "/")
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skip[d.Name()] || strings.Count(filepath.ToSlash(filepath.Clean(p)), "/")-base > 4 {
				return filepath.SkipDir
			}
			return nil
		}
		n := strings.ToLower(d.Name())
		if strings.HasPrefix(n, "cordis") && (strings.HasSuffix(n, ".yml") || strings.HasSuffix(n, ".yaml")) {
			add(p)
		}
		return nil
	})
	for _, g := range []string{"plugins/*/.claude-plugin/plugin.json", "plugins/*/.mcp.json", ".claude/plugins/*/.claude-plugin/plugin.json"} {
		m, _ := filepath.Glob(filepath.Join(root, g))
		sort.Strings(m)
		for _, p := range m {
			add(p)
		}
	}
	if user {
		if h, err := os.UserHomeDir(); err == nil {
			add(filepath.Join(h, ".claude", "settings.json"))
			add(filepath.Join(h, ".claude.json"))
		}
	}
	return out
}
