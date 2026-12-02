package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, dir, rel, body string) {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func runCLI(args ...string) (int, string, string) {
	var o, e bytes.Buffer
	c := run(args, &o, &e)
	return c, o.String(), e.String()
}

func ids(r *Report) map[string]int {
	m := map[string]int{}
	for _, f := range r.Findings {
		m[f.ID]++
	}
	return m
}

func scanDir(t *testing.T, dir string) *Report {
	t.Helper()
	var srcs []*Source
	var fails []Finding
	for _, p := range discover(dir, false) {
		s, f := loadSource(filepath.Base(p), p)
		if f != nil {
			fails = append(fails, *f)
		} else if len(s.Kind) > 0 {
			srcs = append(srcs, s)
		}
	}
	return scan(srcs, fails)
}

func TestExamples(t *testing.T) {
	if c, _, _ := runCLI("scan", "-no-color", "examples/risky"); c != 1 {
		t.Fatalf("risky example must fail, got %d", c)
	}
	if c, out, _ := runCLI("scan", "examples/safe"); c != 0 || !strings.Contains(out, "grade A") {
		t.Fatalf("safe example must pass with grade A, got %d\n%s", c, out)
	}
}

func TestRiskyFindsEverything(t *testing.T) {
	r := scanDir(t, "examples/risky")
	got := ids(r)
	for _, id := range []string{"HC001", "HC002", "HC003", "HC004", "HC005", "HC006", "HC007", "HC008", "HC009", "HC010", "HC011", "HC012", "HC013", "HD001", "HD002", "HD003", "HD004", "HD005", "HD007", "HD008"} {
		if got[id] == 0 {
			t.Errorf("expected %s", id)
		}
	}
	if got["HC007"] != 2 {
		t.Errorf("want 2 unpinned servers, got %d", got["HC007"])
	}
}

func TestBypassMode(t *testing.T) {
	d := t.TempDir()
	write(t, d, ".claude/settings.json", `{"defaultMode":"bypassPermissions"}`)
	r := scanDir(t, d)
	got := ids(r)
	if got["HC003"] != 1 || got["HC012"] != 1 {
		t.Fatalf("bypass must raise HC003 and HC012: %v", got)
	}
	if r.Caps.Shell != "unrestricted" {
		t.Errorf("shell = %q", r.Caps.Shell)
	}
}

func TestScopedShellIsFine(t *testing.T) {
	d := t.TempDir()
	write(t, d, ".claude/settings.json", `{"permissions":{"allow":["Bash(npm test)","Bash(go build:*)","Read(./src/**)"],"deny":["Read(./.env*)","Read(~/.ssh/**)"]}}`)
	r := scanDir(t, d)
	if len(r.Findings) != 0 {
		t.Fatalf("expected clean, got %+v", r.Findings)
	}
}

func TestDangerousPrefixBoundaries(t *testing.T) {
	cases := map[string]bool{
		"Bash(python:*)": true, "Bash(python3 -m pytest:*)": true, "Bash(/usr/bin/curl:*)": true, "Bash(CURL.exe:*)": true,
		"Bash(npm test)": false, "Bash(go test:*)": false, "Bash(ls:*)": false, "Bash(rm -rf ./build)": true,
	}
	for rule, bad := range cases {
		d := t.TempDir()
		b, _ := json.Marshal(map[string]any{"permissions": map[string]any{"allow": []string{rule}}})
		write(t, d, ".claude/settings.json", string(b))
		if got := ids(scanDir(t, d))["HC002"] > 0; got != bad {
			t.Errorf("%s: flagged=%v want %v", rule, got, bad)
		}
	}
}

func TestWildcardShellForms(t *testing.T) {
	for _, rule := range []string{"Bash", "Bash(*)", "Bash(:*)", "Bash()", "Bash(**)", " Bash "} {
		d := t.TempDir()
		b, _ := json.Marshal(map[string]any{"permissions": map[string]any{"allow": []string{rule}}})
		write(t, d, ".claude/settings.json", string(b))
		if ids(scanDir(t, d))["HC001"] != 1 {
			t.Errorf("%q must be unrestricted shell", rule)
		}
	}
}

func TestUnpinned(t *testing.T) {
	cases := []struct {
		cmd  string
		args []string
		bad  bool
	}{
		{"npx", []string{"-y", "pkg"}, true},
		{"npx", []string{"-y", "pkg@latest"}, true},
		{"npx", []string{"-y", "pkg@^1.2.0"}, true},
		{"npx", []string{"-y", "pkg@1.2.3"}, false},
		{"npx", []string{"-y", "@scope/pkg"}, true},
		{"npx", []string{"-y", "@scope/pkg@2.0.1"}, false},
		{"uvx", []string{"tool"}, true},
		{"uvx", []string{"tool==1.0.0"}, false},
		{"docker", []string{"run", "-i", "--rm", "img"}, true},
		{"docker", []string{"run", "-i", "--rm", "img:latest"}, true},
		{"docker", []string{"run", "-i", "-e", "A=1", "img:1.2"}, false},
		{"docker", []string{"run", "img@sha256:abc"}, false},
		{"node", []string{"./server.js"}, false},
		{"/opt/bin/server", nil, false},
	}
	for _, c := range cases {
		if _, bad, _ := unpinnedPackage(c.cmd, c.args); bad != c.bad {
			t.Errorf("%s %v: got %v want %v", c.cmd, c.args, bad, c.bad)
		}
	}
}

func TestSecretsNeverPrinted(t *testing.T) {
	d := t.TempDir()
	secret := "sk-live-SUPERSECRETVALUE123456"
	write(t, d, ".claude/settings.json", `{"env":{"API_KEY":"`+secret+`","PLAIN":"hello","REF":"${API_KEY}"}}`)
	write(t, d, ".mcp.json", `{"mcpServers":{"x":{"command":"./x","env":{"TOKEN":"tok-ABCDEFGH-12345"}}}}`)
	for _, f := range []string{"text", "json", "html", "sarif"} {
		c, out, _ := runCLI("scan", "-format", f, "-fail-on", "none", d)
		if c != 0 {
			t.Fatalf("%s: exit %d", f, c)
		}
		if strings.Contains(out, "SUPERSECRET") || strings.Contains(out, "ABCDEFGH") {
			t.Errorf("%s output leaks a secret", f)
		}
		if !strings.Contains(out, "HC006") {
			t.Errorf("%s output lacks HC006", f)
		}
	}
	r := scanDir(t, d)
	if ids(r)["HC006"] != 2 {
		t.Errorf("want 2 secret findings (REF and PLAIN are fine), got %d", ids(r)["HC006"])
	}
}

func TestInvalidJSONFailsLoudly(t *testing.T) {
	d := t.TempDir()
	write(t, d, ".claude/settings.json", "{\n  \"permissions\": {\n    \"allow\": [\"Bash\",]\n  }\n}")
	c, out, _ := runCLI("scan", d)
	if c != 1 || !strings.Contains(out, "HC000") || !strings.Contains(out, "NOT audited") {
		t.Fatalf("invalid JSON must fail with HC000, code %d\n%s", c, out)
	}
	r := scanDir(t, d)
	if r.Findings[0].Line != 3 {
		t.Errorf("syntax error line = %d, want 3", r.Findings[0].Line)
	}
}

func TestOddShapesDoNotPanic(t *testing.T) {
	bodies := []string{
		`{"permissions":"yes"}`, `{"permissions":{"allow":"Bash"}}`, `{"permissions":{"allow":[1,null,{"a":1}]}}`,
		`{"env":["a"]}`, `{"env":{"K":5}}`, `{"hooks":"x"}`, `{"hooks":{"A":[{"hooks":[{"command":5}]}]}}`,
		`{"mcpServers":[]}`, `{"mcpServers":{"a":"b"}}`, `{"mcpServers":{"a":{"args":"x","command":1}}}`,
		`[]`, `null`, `{"enableAllProjectMcpServers":"true"}`, `{"permissions":{"allow":["((("]}}`,
	}
	for _, b := range bodies {
		d := t.TempDir()
		write(t, d, ".claude/settings.json", b)
		write(t, d, ".mcp.json", b)
		var o, e bytes.Buffer
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panic on %s: %v", b, r)
				}
			}()
			run([]string{"scan", "-format", "json", "-fail-on", "none", d}, &o, &e)
		}()
	}
}

func TestFixAppliesAndIsIdempotent(t *testing.T) {
	d := t.TempDir()
	src, _ := os.ReadFile("examples/risky/.claude/settings.json")
	write(t, d, ".claude/settings.json", string(src))
	before := ids(scanDir(t, d))
	// preview does not touch the file
	if c, out, _ := runCLI("scan", "-fix", "-fail-on", "none", "-format", "json", d); c != 0 || !strings.Contains(out, "preview only") {
		t.Fatalf("preview failed %d", c)
	}
	now, _ := os.ReadFile(filepath.Join(d, ".claude/settings.json"))
	if string(now) != string(src) {
		t.Fatal("preview modified the file")
	}
	runCLI("scan", "-fix", "-apply", "-fail-on", "none", "-format", "json", d)
	after := ids(scanDir(t, d))
	for _, id := range []string{"HC001", "HC002", "HC004", "HC009", "HC012"} {
		if before[id] == 0 || after[id] != 0 {
			t.Errorf("%s before=%d after=%d", id, before[id], after[id])
		}
	}
	if after["HC006"] == 0 {
		t.Error("secrets must remain flagged: fix never hides them")
	}
	bak, err := os.ReadFile(filepath.Join(d, ".claude/settings.json.harnesscheck.bak"))
	if err != nil || string(bak) != string(src) {
		t.Fatal("backup missing or different from the original")
	}
	// second apply: nothing to change, backup untouched, no error
	if c, _, e := runCLI("scan", "-fix", "-apply", "-fail-on", "none", "-format", "json", d); c != 0 {
		t.Fatalf("second apply failed: %d %s", c, e)
	}
}

func TestFixRefusesToOverwriteBackup(t *testing.T) {
	d := t.TempDir()
	write(t, d, ".claude/settings.json", `{"permissions":{"allow":["Bash"]}}`)
	write(t, d, ".claude/settings.json.harnesscheck.bak", "old")
	c, _, e := runCLI("scan", "-fix", "-apply", d)
	if c != 2 || !strings.Contains(e, "already exists") {
		t.Fatalf("want exit 2 and a refusal, got %d %q", c, e)
	}
	b, _ := os.ReadFile(filepath.Join(d, ".claude/settings.json"))
	if !strings.Contains(string(b), `"Bash"`) || strings.Contains(string(b), "ask") {
		t.Error("settings changed despite refusal")
	}
}

func TestSARIF(t *testing.T) {
	var buf bytes.Buffer
	r := scanDir(t, "examples/risky")
	if err := writeSARIF(&buf, r); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct{ ID string }
				}
			}
			Results []struct {
				RuleID    string `json:"ruleId"`
				Level     string
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }
						Region           struct{ StartLine int }
					}
				}
			}
		}
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || doc.Runs[0].Tool.Driver.Name != "harnesscheck" {
		t.Fatal("bad SARIF envelope")
	}
	if len(doc.Runs[0].Results) != len(r.Findings) {
		t.Fatalf("results %d findings %d", len(doc.Runs[0].Results), len(r.Findings))
	}
	for _, res := range doc.Runs[0].Results {
		l := res.Locations[0].PhysicalLocation
		if l.Region.StartLine < 1 || l.ArtifactLocation.URI == "" || strings.Contains(l.ArtifactLocation.URI, "\\") {
			t.Errorf("bad location for %s: %+v", res.RuleID, l)
		}
		if res.Level != "error" && res.Level != "warning" && res.Level != "note" {
			t.Errorf("bad level %q", res.Level)
		}
	}
}

func TestExitCodesAndFlags(t *testing.T) {
	if c, _, _ := runCLI("scan", t.TempDir()); c != 2 {
		t.Error("empty dir must exit 2, not pass silently")
	}
	if c, _, _ := runCLI("scan", "-format", "xml", "examples/safe"); c != 2 {
		t.Error("bad format must exit 2")
	}
	if c, _, _ := runCLI("scan", "-fail-on", "banana", "examples/safe"); c != 2 {
		t.Error("bad level must exit 2")
	}
	if c, _, _ := runCLI("scan", "-apply", "examples/safe"); c != 2 {
		t.Error("-apply alone must exit 2")
	}
	if c, _, _ := runCLI("scan", "does-not-exist"); c != 2 {
		t.Error("missing path must exit 2")
	}
	if c, _, _ := runCLI("scan", "-fail-on", "none", "examples/risky"); c != 0 {
		t.Error("fail-on none must exit 0")
	}
	if c, _, _ := runCLI("scan", "-fail-on", "critical", "examples/risky"); c != 1 {
		t.Error("critical present must fail at critical")
	}
	if c, _, _ := runCLI("bogus"); c != 2 {
		t.Error("unknown command must exit 2")
	}
}

func TestOutputFile(t *testing.T) {
	out := filepath.Join(t.TempDir(), "r.html")
	runCLI("scan", "-format", "html", "-o", out, "-fail-on", "none", "examples/risky")
	b, err := os.ReadFile(out)
	if err != nil || !strings.Contains(string(b), "harnesscheck report") || !strings.Contains(string(b), "HC012") {
		t.Fatal("html file missing content")
	}
	if strings.Contains(strings.ToLower(string(b)), "gradient") || strings.Contains(string(b), "<script") {
		t.Error("html must have no script or gradient")
	}
}

func TestExplicitFileArgument(t *testing.T) {
	d := t.TempDir()
	write(t, d, "my-config.json", `{"permissions":{"allow":["Bash"]}}`)
	if c, _, _ := runCLI("scan", filepath.Join(d, "my-config.json")); c != 1 {
		t.Fatal("explicit file must be audited")
	}
	write(t, d, "other.json", `{"hello":1}`)
	if c, _, e := runCLI("scan", filepath.Join(d, "other.json")); c != 2 || !strings.Contains(e, "Nothing to audit") {
		t.Fatalf("unrelated json must be refused loudly, got %d %q", c, e)
	}
}

func TestScoreMonotonic(t *testing.T) {
	prev := -1
	for _, total := range []int{0, 2, 8, 20, 40, 100, 400} {
		r := &Report{}
		for i := 0; i < total/2; i++ {
			r.Findings = append(r.Findings, Finding{Severity: Low})
		}
		finish(r)
		if r.Score < prev || r.Score > 100 {
			t.Errorf("score %d after %d", r.Score, prev)
		}
		prev = r.Score
	}
}
