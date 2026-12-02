package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// Support for DeepSeek Harness (dsh) composition files: cordis.yml and
// cordis.patch.yml. Both are YAML lists of plugin entries (id, name, config,
// disabled, inject, ...). Overlays nest entries under keys such as insert.
// The rules below look at keys wherever they appear, because overlays and
// bundles nest them differently.

func isDsh(display string, doc any) bool {
	if strings.HasPrefix(strings.ToLower(filepath.Base(display)), "cordis") {
		return true
	}
	found := false
	walk(doc, nil, func(m map[string]any, _ []string) {
		if _, ok := m["name"]; ok {
			if _, ok := m["config"]; ok {
				found = true
			}
		}
	})
	return found
}

// walk visits every map in the tree with the keys leading to it.
func walk(v any, path []string, fn func(m map[string]any, path []string)) {
	switch x := v.(type) {
	case map[string]any:
		fn(x, path)
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			walk(x[k], append(append([]string{}, path...), k), fn)
		}
	case []any:
		for _, e := range x {
			walk(e, path, fn)
		}
	}
}

func strOf(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func inPath(path []string, name string) bool {
	for _, p := range path {
		if p == name {
			return true
		}
	}
	return false
}

var modeKeys = map[string]bool{"mode": true, "permissionPreset": true, "preset": true, "sandbox": true, "sandboxMode": true, "permissionMode": true, "defaultPreset": true}
var approvalKeys = map[string]bool{"approval": true, "approvalPolicy": true, "approvalMode": true}
var hostKeys = map[string]bool{"host": true, "hostname": true, "bind": true, "listen": true, "listenHost": true}
var credPathKeys = map[string]bool{"credentials": true, "credentialsPath": true, "credentialsFile": true, "keyFile": true, "tokenFile": true, "secretFile": true}
var broadRoot = regexp.MustCompile(`^(/|~|~/|\$HOME|\$\{HOME\}|%USERPROFILE%|/root|/home|/Users|/etc|[A-Za-z]:[\\/]?)$`)

func looksLikePath(v string) bool {
	return strings.ContainsAny(v, `/\`) || strings.HasPrefix(v, ".") || strings.HasPrefix(v, "~")
}

func (c *scanCtx) dsh(s *Source) {
	caps := &c.r.Caps
	dyn := 0
	firstDyn := ""
	var plugins []map[string]any
	hasSandboxPolicy, hasBash := false, false
	worstSandbox := ""
	rank := map[string]int{"read-only": 1, "workspace-write": 2, "danger-full-access": 3}
	neverSeen, askSeen := false, false

	walk(s.Doc, nil, func(m map[string]any, path []string) {
		defSkip := inPath(path, "danger-full-access") // a preset definition, not a selection

		if name, ok := strOf(m["name"]); ok {
			if _, has := m["id"]; has || m["config"] != nil {
				plugins = append(plugins, m)
				if strings.Contains(name, "sandbox-policy") {
					hasSandboxPolicy = true
				}
				if strings.Contains(name, "bash") {
					hasBash = true
				}
				c.dshPlugin(s, m, name)
			}
		}
		if id, ok := strOf(m["id"]); ok && strings.Contains(id, "sandbox-policy") {
			hasSandboxPolicy = true
		}

		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			val := m[k]
			if d, ok := val.(Dyn); ok {
				dyn++
				if firstDyn == "" {
					firstDyn = d.Expr
				}
				if modeKeys[k] && strings.Contains(d.Expr, "danger-full-access") && !defSkip {
					c.add(s, "HD001", High, "Full-access sandbox is the default of a computed value",
						"The expression for "+k+" falls back to danger-full-access. When the environment does not set it, the agent runs with no sandbox.", d.Expr, "Default to workspace-write or read-only.")
				}
				continue
			}
			if str, ok := strOf(val); ok && modeKeys[k] && !defSkip {
				switch str {
				case "danger-full-access":
					c.add(s, "HD001", High, "Sandbox is set to danger-full-access",
						k+" selects danger-full-access: commands run with the full rights of your user. Paired with approval never it means unattended full access.", str, "Use workspace-write, or read-only for review jobs.")
				}
				if r := rank[str]; r > rank[worstSandbox] {
					worstSandbox = str
				}
			}
			if str, ok := strOf(val); ok && approvalKeys[k] && !defSkip {
				if str == "never" {
					neverSeen = true
					sb, _ := strOf(firstOf(m, "sandbox", "sandboxMode", "mode", "permissionMode"))
					switch {
					case sb == "read-only":
					case sb == "":
						c.add(s, "HD002", Medium, "Approval is never, sandbox not visible here",
							"approval never auto-rejects every action that needs approval. Check that the sandbox it pairs with is read-only, otherwise this runs unattended.", str, "Pair approval never with read-only, or use ask.")
					default:
						c.add(s, "HD002", High, "Approval never with a writable sandbox ("+sb+")",
							"Nothing asks a human before the agent writes or runs commands. Use ask, or switch the sandbox to read-only.", str, "Use approval ask, or sandbox read-only.")
					}
				} else if str == "ask" {
					askSeen = true
				}
			}
			if k == "additionalWritableRoots" || k == "writableRoots" {
				for _, r := range anyList(val) {
					switch rv := r.(type) {
					case string:
						if broadRoot.MatchString(strings.TrimSpace(rv)) {
							c.add(s, "HD003", High, "Writable root is far too broad",
								fmt.Sprintf("%s contains %q, which makes the whole disk or home directory writable to the agent.", k, rv), rv, "List only the project folders the agent needs.")
						}
					case Dyn:
						dyn++
					}
				}
			}
			if hostKeys[k] {
				if h, ok := strOf(val); ok && m["port"] != nil {
					hh := strings.Trim(h, "[]")
					if hh != "127.0.0.1" && hh != "localhost" && hh != "::1" {
						ip := net.ParseIP(hh)
						why := "reachable from other machines"
						if hh == "0.0.0.0" || hh == "::" || (ip != nil && ip.IsUnspecified()) {
							why = "listening on every network interface"
						}
						c.add(s, "HD004", High, "Server listens on "+h+", not on loopback",
							"This listener is "+why+". Anyone who can reach the port can talk to the harness, so it needs real authentication in front of it.", h, "Bind to 127.0.0.1 and put an authenticated proxy in front if you need remote access.")
					}
				}
			}
			if credPathKeys[k] {
				if pth, ok := strOf(val); ok && looksLikePath(pth) {
					c.checkCredFile(s, pth)
				}
			}
			// inline secrets: any key that is not an *Env reference
			if str, ok := strOf(val); ok && !strings.HasSuffix(k, "Env") && !strings.HasSuffix(k, "EnvVar") && !strings.HasSuffix(k, "Path") && !strings.HasSuffix(k, "File") && !credPathKeys[k] {
				if (looksLikePath(str) && !secretValRe.MatchString(str)) || str == "" {
					continue
				}
				if isLiteralSecret(k, str) {
					c.secrets = append(c.secrets, secretRef{s, k})
					c.add(s, "HD008", High, "Secret written into the composition file",
						fmt.Sprintf("%s holds a literal value (%s). dsh keys that end in Env name an environment variable, so use apiKeyEnv-style keys and keep the value in the environment or the owner-only credentials file.", k, redact(str)),
						quote(k)[1:len(quote(k))-1]+":", "Replace it with the matching ...Env key, e.g. apiKeyEnv: DEEPSEEK_API_KEY.")
				}
			}
		}
	})

	caps.DshPlugins += len(plugins)
	if worstSandbox != "" {
		caps.Sandbox = worstSandbox
	} else if caps.Sandbox == "" {
		caps.Sandbox = "not set in the scanned files (harness default applies)"
	}
	switch {
	case neverSeen:
		caps.DshApproval = "never (auto-reject) set in at least one place"
	case askSeen:
		caps.DshApproval = "ask"
	case caps.DshApproval == "":
		caps.DshApproval = "not set in the scanned files (harness default applies)"
	}
	if hasBash && !hasSandboxPolicy {
		c.add(s, "HD009", Low, "Bash executor loaded, no sandbox-policy entry in this file",
			"A bash plugin is present but no sandbox-policy plugin appears in this file. It may come from another bundle or overlay that was not scanned, so check where command isolation is configured.", "bash", "Scan the bundle's other cordis*.yml files too, or add a sandbox-policy entry.")
	}
	if dyn > 0 {
		c.add(s, "HD007", Info, fmt.Sprintf("%d value(s) are computed with !!js and cannot be checked", dyn),
			"harnesscheck never runs code. A computed value can change a permission at start up, so read each !!js expression yourself.", "!!js", "")
	}
}

func firstOf(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			return v
		}
	}
	return nil
}

func anyList(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	return nil
}

func (c *scanCtx) checkCredFile(s *Source, pth string) {
	if runtime.GOOS == "windows" {
		return
	}
	p := pth
	if !filepath.IsAbs(p) {
		p = filepath.Join(filepath.Dir(s.Abs), p)
	}
	st, err := os.Stat(p)
	if err != nil || st.IsDir() {
		return
	}
	if st.Mode().Perm()&0o077 != 0 {
		c.add(s, "HD006", Medium, "Credentials file is readable by other users",
			fmt.Sprintf("%s has mode %04o. Other accounts on this machine can read the keys in it.", pth, st.Mode().Perm()), pth, "chmod 600 "+pth)
	}
}

func (c *scanCtx) dshPlugin(s *Source, m map[string]any, name string) {
	if strings.HasPrefix(name, "@deepseek-ai/") || strings.HasPrefix(name, "./") || strings.HasPrefix(name, "../") || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "file:") {
		// first party or a local path: nothing to pin
	} else if !pinnedNpm.MatchString(name) {
		why := "it has no version"
		bare := name
		if i := strings.LastIndex(strings.TrimPrefix(name, "@"), "@"); i >= 0 {
			why = "its version is a range or tag"
			bare = name[:i+len(name)-len(strings.TrimPrefix(name, "@"))]
		}
		c.add(s, "HD005", Medium, "Third-party plugin "+name+" is not pinned",
			fmt.Sprintf("It is not from @deepseek-ai/ and not a local path, and %s. The next install can pull different code that runs inside the harness.", why),
			name, "Pin an exact version, e.g. "+bare+"@1.2.3.")
	}
	if strings.Contains(name, "webhook") {
		cfg, _ := m["config"].(map[string]any)
		if cfg == nil || (firstOf(cfg, "secretEnv", "secret", "secretFile") == nil) {
			c.add(s, "HD004", High, "Webhook plugin "+name+" has no secret",
				"Without secretEnv anyone who can reach the listener can send events that the agent will act on.", name, "Set secretEnv to an environment variable that holds the webhook secret.")
		}
	}
}
