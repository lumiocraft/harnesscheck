package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestYAMLBasics(t *testing.T) {
	src := "- id: a  # c\n  name: 'x y'\n  config:\n    list: [1, \"two\", three]\n    map: {k: v, n: 2}\n    flag: true\n    nothing:\n    dyn: !!js process.cwd()\n- id: b\n  items:\n  - p\n  - q\n- - nested\n  - list\n"
	v, err := parseYAML(src)
	if err != nil {
		t.Fatal(err)
	}
	l := v.([]any)
	if len(l) != 3 {
		t.Fatalf("len %d", len(l))
	}
	a := l[0].(map[string]any)
	if a["id"] != "a" || a["name"] != "x y" {
		t.Errorf("a = %v", a)
	}
	cfg := a["config"].(map[string]any)
	if !reflect.DeepEqual(cfg["list"], []any{1.0, "two", "three"}) {
		t.Errorf("list = %#v", cfg["list"])
	}
	if cfg["flag"] != true || cfg["nothing"] != nil {
		t.Errorf("scalars wrong: %v", cfg)
	}
	if d, ok := cfg["dyn"].(Dyn); !ok || d.Expr != "process.cwd()" {
		t.Errorf("dyn = %#v", cfg["dyn"])
	}
	if !reflect.DeepEqual(l[1].(map[string]any)["items"], []any{"p", "q"}) {
		t.Errorf("same-indent list wrong: %v", l[1])
	}
	if !reflect.DeepEqual(l[2], []any{"nested", "list"}) {
		t.Errorf("nested list: %v", l[2])
	}
}

func TestYAMLHashInsideQuotesAndUrls(t *testing.T) {
	v, err := parseYAML("a: 'x # y'\nb: \"p#q\"\nc: http://h/#frag\nd: a #real comment\n")
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	if m["a"] != "x # y" || m["b"] != "p#q" || m["c"] != "http://h/#frag" || m["d"] != "a" {
		t.Errorf("%v", m)
	}
}

func TestYAMLRefusesWhatItCannotRead(t *testing.T) {
	bad := map[string]string{
		"anchor":    "- id: a\n  x: &anc 1\n",
		"alias":     "- id: a\n  x: *anc\n",
		"merge":     "a:\n  <<: foo\n",
		"tag":       "a: !!binary abc\n",
		"dup":       "a: 1\na: 2\n",
		"tab":       "a:\n\tb: 1\n",
		"multidoc":  "a: 1\n---\nb: 2\n",
		"unclosed":  "a: [1, 2\n",
		"quote":     "a: 'oops\n",
		"badindent": "a:\n    b: 1\n  c: 2\n",
	}
	for name, src := range bad {
		if _, err := parseYAML(src); err == nil {
			t.Errorf("%s: must be refused, parsed fine", name)
		}
	}
}

func TestRealHeadlessSample(t *testing.T) {
	b, err := os.ReadFile("testdata/headless-agent.cordis.yml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := parseYAML(string(b))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(doc.([]any)); n != 8 {
		t.Errorf("plugin entries = %d, want 8", n)
	}
	d := t.TempDir()
	write(t, d, "cordis.yml", string(b))
	r := scanDir(t, d)
	for _, f := range r.Findings {
		if f.Severity >= Medium {
			t.Errorf("a shipped first-party example must not raise %s %s", f.ID, f.Title)
		}
	}
	got := ids(r)
	if got["HD007"] != 1 || got["HD009"] != 0 && got["HD009"] != 1 {
		t.Errorf("findings = %v", got)
	}
	if r.Caps.DshPlugins != 8 {
		t.Errorf("plugins = %d", r.Caps.DshPlugins)
	}
	if strings.Contains(r.Caps.Mode, "prompts") {
		t.Errorf("dsh-only scan must not claim Claude Code prompt mode: %q", r.Caps.Mode)
	}
}

func scanOne(t *testing.T, yml string) *Report {
	t.Helper()
	d := t.TempDir()
	write(t, d, "cordis.yml", yml)
	return scanDir(t, d)
}

func TestDshRules(t *testing.T) {
	cases := []struct {
		name, yml string
		want      map[string]int
	}{
		{"danger selected", "- id: s\n  name: '@deepseek-ai/dsh-sandbox-policy'\n  config:\n    mode: danger-full-access\n", map[string]int{"HD001": 1}},
		{"preset definition is not a selection", "- id: s\n  name: '@deepseek-ai/dsh-sandbox-policy'\n  config:\n    presets:\n      danger-full-access:\n        sandbox: danger-full-access\n        approval: never\n      read-only:\n        sandbox: read-only\n        approval: ask\n", map[string]int{}},
		{"preset selected", "- id: s\n  name: '@deepseek-ai/dsh-sandbox-policy'\n  config:\n    permissionPreset: danger-full-access\n", map[string]int{"HD001": 1}},
		{"js default danger", "- id: s\n  name: x\n  config:\n    mode: !!js DSH_PERMISSION_MODE ?? 'danger-full-access'\n", map[string]int{"HD001": 1, "HD007": 1, "HD005": 1}},
		{"js default safe", "- id: s\n  name: '@deepseek-ai/dsh-sandbox-policy'\n  config:\n    mode: !!js DSH_PERMISSION_MODE ?? 'workspace-write'\n", map[string]int{"HD007": 1}},
		{"never + workspace-write", "- id: s\n  name: '@deepseek-ai/dsh-sandbox-policy'\n  config:\n    sandbox: workspace-write\n    approval: never\n", map[string]int{"HD002": 1}},
		{"never + read-only is the safe review setup", "- id: s\n  name: '@deepseek-ai/dsh-sandbox-policy'\n  config:\n    sandbox: read-only\n    approval: never\n", map[string]int{}},
		{"roots root", "- id: s\n  name: '@deepseek-ai/dsh-x'\n  config:\n    additionalWritableRoots: ['/', ./ok, '~', C:\\, '${HOME}']\n", map[string]int{"HD003": 4}},
		{"roots fine", "- id: s\n  name: '@deepseek-ai/dsh-x'\n  config:\n    additionalWritableRoots:\n      - ./.sessions\n      - /srv/project/out\n", map[string]int{}},
		{"host 0.0.0.0", "- id: s\n  name: '@deepseek-ai/dsh-x'\n  config:\n    host: 0.0.0.0\n    port: 80\n", map[string]int{"HD004": 1}},
		{"host loopback", "- id: s\n  name: '@deepseek-ai/dsh-x'\n  config:\n    host: 127.0.0.1\n    port: 80\n", map[string]int{}},
		{"host ipv6 loopback", "- id: s\n  name: '@deepseek-ai/dsh-x'\n  config:\n    host: '[::1]'\n    port: 80\n", map[string]int{}},
		{"host without port is a URL host, ignored", "- id: s\n  name: '@deepseek-ai/dsh-x'\n  config:\n    host: api.example.test\n", map[string]int{}},
		{"webhook no secret", "- id: w\n  name: '@deepseek-ai/dsh-webhook-github'\n  config:\n    host: 127.0.0.1\n    port: 1\n", map[string]int{"HD004": 1}},
		{"webhook with secretEnv", "- id: w\n  name: '@deepseek-ai/dsh-webhook-github'\n  config:\n    host: 127.0.0.1\n    port: 1\n    secretEnv: S\n", map[string]int{}},
		{"third party unpinned", "- id: a\n  name: some-plugin\n", map[string]int{"HD005": 1}},
		{"third party scoped unpinned", "- id: a\n  name: '@acme/some-plugin'\n", map[string]int{"HD005": 1}},
		{"third party pinned", "- id: a\n  name: some-plugin@1.2.3\n", map[string]int{}},
		{"third party scoped pinned", "- id: a\n  name: '@acme/p@0.4.1'\n", map[string]int{}},
		{"third party latest", "- id: a\n  name: p@latest\n", map[string]int{"HD005": 1}},
		{"local plugin", "- id: a\n  name: ./plugins/mine\n", map[string]int{}},
		{"inline key", "- id: a\n  name: '@deepseek-ai/dsh-llm-deepseek'\n  config:\n    apiKey: sk-abcdefghijklmnop\n", map[string]int{"HD008": 1}},
		{"inline token by prefix under bland key", "- id: a\n  name: '@deepseek-ai/dsh-x'\n  config:\n    value: ghp_abcdefghijklmnopqrstuvwxyz0123\n", map[string]int{"HD008": 1}},
		{"env reference is fine", "- id: a\n  name: '@deepseek-ai/dsh-llm-deepseek'\n  config:\n    apiKeyEnv: DEEPSEEK_API_KEY\n    secretEnv: S\n", map[string]int{}},
		{"credentials path is not a secret", "- id: a\n  name: '@deepseek-ai/dsh-x'\n  config:\n    credentials: ./local/creds.yaml\n", map[string]int{}},
		{"bash without sandbox policy", "- id: b\n  name: '@deepseek-ai/dsh-bash-local'\n", map[string]int{"HD009": 1}},
	}
	for _, c := range cases {
		got := ids(scanOne(t, c.yml))
		for k, v := range c.want {
			if got[k] != v {
				t.Errorf("%s: %s = %d, want %d (all: %v)", c.name, k, got[k], v, got)
			}
		}
		for k := range got {
			if _, ok := c.want[k]; !ok && k != "HD009" {
				t.Errorf("%s: unexpected %s (all: %v)", c.name, k, got)
			}
		}
	}
}

func TestDshOverlayInsert(t *testing.T) {
	yml := "- insert:\n    - id: s\n      name: '@deepseek-ai/dsh-sandbox-policy'\n      config:\n        mode: danger-full-access\n"
	if ids(scanOne(t, yml))["HD001"] != 1 {
		t.Error("entries nested under insert must still be audited")
	}
}

func TestDshCredentialFileMode(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("mode bits are not meaningful on Windows")
	}
	d := t.TempDir()
	write(t, d, "cordis.yml", "- id: c\n  name: '@deepseek-ai/dsh-credentials-local'\n  config:\n    credentials: ./.cred.yaml\n")
	write(t, d, ".cred.yaml", "k: v\n")
	cred := filepath.Join(d, ".cred.yaml")
	os.Chmod(cred, 0o644)
	if ids(scanDir(t, d))["HD006"] != 1 {
		t.Error("0644 credentials file must be flagged")
	}
	os.Chmod(cred, 0o600)
	if ids(scanDir(t, d))["HD006"] != 0 {
		t.Error("0600 credentials file must pass")
	}
	os.Remove(cred)
	if ids(scanDir(t, d))["HD006"] != 0 {
		t.Error("a missing file is not a permissions finding")
	}
}

func TestInvalidYAMLFailsLoudly(t *testing.T) {
	d := t.TempDir()
	write(t, d, "cordis.yml", "- id: a\n  x: &anchor 1\n")
	c, out, _ := runCLI("scan", d)
	if c != 1 || !strings.Contains(out, "HC000") || !strings.Contains(out, "NOT audited") {
		t.Fatalf("code %d\n%s", c, out)
	}
}

func TestDshSecretNeverPrinted(t *testing.T) {
	d := t.TempDir()
	write(t, d, "cordis.yml", "- id: a\n  name: '@deepseek-ai/dsh-llm-deepseek'\n  config:\n    apiKey: sk-SUPERSECRETVALUE123456\n")
	for _, f := range []string{"text", "json", "html", "sarif"} {
		_, out, _ := runCLI("scan", "-format", f, "-fail-on", "none", d)
		if strings.Contains(out, "SUPERSECRET") || !strings.Contains(out, "HD008") {
			t.Errorf("%s: leak or missing finding", f)
		}
	}
}

func TestFlagsAfterPath(t *testing.T) {
	c, out, e := runCLI("scan", "examples/risky", "-format", "sarif", "-fail-on", "none")
	if c != 0 || !strings.Contains(out, `"version": "2.1.0"`) {
		t.Fatalf("flags after the path must work: %d %q", c, e)
	}
	c, _, _ = runCLI("scan", "examples/safe", "examples/risky", "-fail-on", "critical")
	if c != 1 {
		t.Errorf("two paths with a trailing flag: code %d", c)
	}
}

func TestDshFixIsSkippedNotRewritten(t *testing.T) {
	d := t.TempDir()
	yml := "# keep me\n- id: s\n  name: '@deepseek-ai/dsh-sandbox-policy'\n  config:\n    mode: danger-full-access\n"
	write(t, d, "cordis.yml", yml)
	_, out, _ := runCLI("scan", "-fix", "-apply", "-fail-on", "none", d)
	b, _ := os.ReadFile(filepath.Join(d, "cordis.yml"))
	if string(b) != yml || !strings.Contains(out, "never auto-fixed") {
		t.Fatalf("dsh file must be untouched.\n%s", out)
	}
}
