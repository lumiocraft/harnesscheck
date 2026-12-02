package main

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var ruleRe = regexp.MustCompile(`^\s*([A-Za-z_][\w.:-]*)\s*(?:\((.*)\))?\s*$`)

// parseRule splits "Bash(npm run:*)" into tool and specifier.
func parseRule(s string) (tool, spec string, hasSpec bool) {
	m := ruleRe.FindStringSubmatch(s)
	if m == nil {
		return s, "", false
	}
	return m[1], m[2], strings.Contains(s, "(")
}

func strList(v any) []string {
	var out []string
	if a, ok := v.([]any); ok {
		for _, x := range a {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func getMap(m map[string]any, k string) map[string]any {
	if v, ok := m[k].(map[string]any); ok {
		return v
	}
	return nil
}

func isWildcardSpec(spec string, has bool) bool {
	if !has {
		return true
	}
	switch strings.TrimSpace(spec) {
	case "", "*", ":*", "**":
		return true
	}
	return false
}

// Shell prefixes that hand over arbitrary execution or network or deletion.
var dangerousPrefix = map[string]string{
	"sh": "runs any script", "bash": "runs any script", "zsh": "runs any script", "pwsh": "runs any script",
	"powershell": "runs any script", "cmd": "runs any script", "eval": "runs any string", "exec": "runs any program",
	"python": "runs any code", "python3": "runs any code", "node": "runs any code", "ruby": "runs any code",
	"perl": "runs any code", "deno": "runs any code", "bun": "runs any code",
	"curl": "sends data to any host", "wget": "sends data to any host", "nc": "opens raw network sockets",
	"ncat": "opens raw network sockets", "ssh": "reaches other machines", "scp": "copies files to other machines",
	"rsync": "copies files to other machines", "sudo": "runs as root", "su": "runs as another user",
	"rm": "deletes files", "dd": "overwrites disks and files", "chmod": "changes file permissions",
	"chown": "changes file owners", "git": "git hooks and remotes can run code and push data",
	"npx": "downloads and runs packages", "uvx": "downloads and runs packages", "pipx": "downloads and runs packages",
	"xargs": "runs any program", "env": "runs any program", "find": "find -exec runs any program",
}

var netPrefix = map[string]bool{"curl": true, "wget": true, "nc": true, "ncat": true, "ssh": true, "scp": true, "rsync": true, "git": true}

func firstWord(spec string) string {
	spec = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(spec), ":*"))
	spec = strings.TrimSuffix(spec, "*")
	f := strings.Fields(spec)
	if len(f) == 0 {
		return ""
	}
	w := f[0]
	if i := strings.LastIndexAny(w, `/\`); i >= 0 {
		w = w[i+1:]
	}
	return strings.ToLower(strings.TrimSuffix(w, ".exe"))
}

var secretKeyRe = regexp.MustCompile(`(?i)(api[_-]?key|token|secret|passw(or)?d|credential|private[_-]?key|auth|bearer|access[_-]?key)`)
var secretValRe = regexp.MustCompile(`^(sk-|sk_|ghp_|gho_|github_pat_|xox[bpas]-|AKIA|AIza|glpat-|ya29\.|eyJ)`)

func isLiteralSecret(key, val string) bool {
	v := strings.TrimSpace(val)
	if v == "" || strings.HasPrefix(v, "$") || strings.HasPrefix(v, "<") || strings.EqualFold(v, "changeme") || strings.HasPrefix(v, "%") {
		return false
	}
	if strings.EqualFold(v, "true") || strings.EqualFold(v, "false") || len(v) < 6 && !secretValRe.MatchString(v) {
		return false
	}
	return secretKeyRe.MatchString(key) || secretValRe.MatchString(v)
}

func redact(v string) string {
	if len(v) <= 4 {
		return "****"
	}
	return v[:2] + strings.Repeat("*", 6) + fmt.Sprintf(" (%d chars)", len(v))
}

var pinnedNpm = regexp.MustCompile(`^.+@v?\d+(\.\d+){1,2}([-+][\w.-]+)?$`)

// pkgPinned reports whether a package-runner command pins an exact-ish version.
func unpinnedPackage(cmd string, args []string) (pkg string, bad bool, why string) {
	base := firstWord(cmd)
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			// flags that take a value
			if base == "uvx" && (a == "--from" || a == "--with") && i+1 < len(args) {
				pos = append(pos, args[i+1])
				i++
				break
			}
			continue
		}
		pos = append(pos, a)
		break
	}
	if len(pos) == 0 {
		return "", false, ""
	}
	p := pos[0]
	switch base {
	case "npx", "bunx", "pnpx", "pnpm", "yarn":
		if base == "pnpm" || base == "yarn" {
			if len(args) < 2 || (args[0] != "dlx" && args[0] != "exec") {
				return "", false, ""
			}
			p = args[1]
		}
		name := strings.TrimPrefix(p, "@")
		if !strings.Contains(name, "@") {
			return p, true, "no version"
		}
		if strings.HasSuffix(p, "@latest") || strings.HasSuffix(p, "@next") {
			return p, true, "floating tag"
		}
		if !pinnedNpm.MatchString(p) {
			return p, true, "range or tag, not an exact version"
		}
	case "uvx", "pipx":
		if base == "pipx" {
			if len(args) < 2 || args[0] != "run" {
				return "", false, ""
			}
			p = args[1]
		}
		if strings.Contains(p, "==") {
			return "", false, ""
		}
		if m := regexp.MustCompile(`@v?\d+(\.\d+)*$`).MatchString(p); m {
			return "", false, ""
		}
		return p, true, "no == version"
	case "docker", "podman":
		img := ""
		skipNext := false
		seenRun := false
		for _, a := range args {
			if skipNext {
				skipNext = false
				continue
			}
			if !seenRun {
				if a == "run" {
					seenRun = true
				}
				continue
			}
			if a == "-e" || a == "--env" || a == "-v" || a == "--volume" || a == "--name" || a == "-p" || a == "--network" || a == "-w" || a == "--workdir" || a == "--mount" || a == "-u" || a == "--user" {
				skipNext = true
				continue
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			img = a
			break
		}
		if img == "" {
			return "", false, ""
		}
		if strings.Contains(img, "@sha256:") {
			return "", false, ""
		}
		tag := ""
		if i := strings.LastIndex(img, ":"); i > strings.LastIndex(img, "/") {
			tag = img[i+1:]
		}
		if tag == "" || tag == "latest" {
			return img, true, "no tag or latest (pin a tag, better a @sha256 digest)"
		}
	}
	return "", false, ""
}

func lineOf(raw, token string) int {
	if token == "" {
		return 0
	}
	for i, l := range strings.Split(raw, "\n") {
		if strings.Contains(l, token) {
			return i + 1
		}
	}
	return 0
}

type scanCtx struct {
	r        *Report
	srcs     []*Source
	allow    []string
	deny     []string
	ask      []string
	mode     string
	modeSrc  *Source
	secrets  []secretRef
	remote   bool
	thirdPty int // servers, hooks and plugins that inherit the environment
}

type secretRef struct {
	src   *Source
	where string
}

func (c *scanCtx) add(s *Source, id string, sev Severity, title, detail, token, fix string) {
	f := Finding{ID: id, Severity: sev, Title: title, Detail: detail, File: s.Path, Evidence: strings.TrimSpace(token), Fix: fix}
	f.Line = lineOf(s.Raw, token)
	c.r.Findings = append(c.r.Findings, f)
}

func quote(s string) string { return fmt.Sprintf("%q", s) }

// Scan audits parsed sources and returns the report.
func scan(srcs []*Source, parseFails []Finding) *Report {
	r := &Report{Version: version}
	c := &scanCtx{r: r, srcs: srcs}
	for _, s := range srcs {
		r.Files = append(r.Files, s.Path)
	}
	r.Findings = append(r.Findings, parseFails...)
	for _, s := range srcs {
		if contains(s.Kind, "settings") {
			c.settings(s)
		}
		if contains(s.Kind, "mcp") {
			c.mcp(s)
		}
		if contains(s.Kind, "plugin") {
			c.plugin(s)
		}
		if contains(s.Kind, "dsh") {
			c.dsh(s)
		}
	}
	c.combine()
	sort.Strings(r.Files)
	finish(r)
	return r
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func (c *scanCtx) settings(s *Source) {
	perms := getMap(s.Data, "permissions")
	var allow, deny, ask []string
	if perms != nil {
		allow, deny, ask = strList(perms["allow"]), strList(perms["deny"]), strList(perms["ask"])
	}
	c.allow = append(c.allow, allow...)
	c.deny = append(c.deny, deny...)
	c.ask = append(c.ask, ask...)

	mode, _ := s.Data["defaultMode"].(string)
	if mode == "" && perms != nil {
		mode, _ = perms["defaultMode"].(string)
	}
	if mode != "" {
		c.mode, c.modeSrc = mode, s
	}
	switch mode {
	case "bypassPermissions":
		c.add(s, "HC003", Critical, "All permission prompts are switched off",
			"defaultMode is bypassPermissions, so every tool call runs without asking. Any prompt injection or bad plugin acts with your full rights.",
			`"bypassPermissions"`, "Remove defaultMode or set it to \"default\".")
	case "acceptEdits":
		c.add(s, "HC003", Medium, "File edits are auto-approved",
			"defaultMode is acceptEdits, so file writes and edits happen without a prompt.", `"acceptEdits"`, "Use \"default\" unless you review every diff afterwards.")
	}

	for _, a := range allow {
		tool, spec, has := parseRule(a)
		tok := quote(a)
		switch tool {
		case "Bash", "PowerShell", "Shell":
			if isWildcardSpec(spec, has) {
				c.add(s, "HC001", Critical, "Unrestricted shell is auto-approved",
					fmt.Sprintf("%s is in permissions.allow with no command scope. The agent can run any command, including ones that read secrets and send them out.", a),
					tok, "Allow only exact commands, such as Bash(npm test), and move the rest to ask.")
				continue
			}
			w := firstWord(spec)
			if why, bad := dangerousPrefix[w]; bad {
				c.add(s, "HC002", High, "Auto-approved shell prefix hands over broad power",
					fmt.Sprintf("%s: %s. A prefix match also allows everything chained after it.", a, why), tok,
					"Narrow it to exact commands or move it to ask.")
			}
		case "WebFetch":
			if isWildcardSpec(spec, has) {
				c.add(s, "HC005", Medium, "Web fetch is allowed to any host",
					"WebFetch with no domain scope lets the agent contact any URL, which is a path for sending data out.", tok, "Scope it: WebFetch(domain:docs.example.com).")
			}
		case "Write", "Edit", "MultiEdit", "NotebookEdit":
			if isWildcardSpec(spec, has) {
				c.add(s, "HC005", Medium, "File writes are allowed anywhere in scope",
					a+" has no path limit. It can change build scripts, CI files and hooks.", tok, "Scope it, e.g. Edit(./src/**), and deny .github/** and .claude/**.")
			}
		}
		if strings.HasPrefix(tool, "mcp__") && !strings.Contains(strings.TrimPrefix(tool, "mcp__"), "__") && !has {
			// whole-server allow is normal; informational only
			c.add(s, "HC005", Low, "Every tool of an MCP server is auto-approved",
				a+" approves all current and future tools of that server.", tok, "List the tools you trust: mcp__server__toolname.")
		}
	}

	if v, ok := s.Data["enableAllProjectMcpServers"].(bool); ok && v {
		c.add(s, "HC009", High, "Project MCP servers start without asking",
			"enableAllProjectMcpServers is true. Anyone who can change .mcp.json in a repo you open can start a program on your machine.",
			`"enableAllProjectMcpServers"`, "Set it to false and list approved servers in enabledMcpjsonServers.")
	}

	if env := getMap(s.Data, "env"); env != nil {
		keys := make([]string, 0, len(env))
		for k := range env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v, _ := env[k].(string)
			if isLiteralSecret(k, v) {
				c.secrets = append(c.secrets, secretRef{s, "env." + k})
				c.add(s, "HC006", High, "Secret stored in plain text in settings env",
					fmt.Sprintf("env.%s holds a literal value (%s). Every tool, hook and plugin the harness starts inherits it, and the file is easy to commit by accident.", k, redact(v)),
					quote(k), "Export it in your shell or a secret manager and leave it out of the file.")
			}
		}
	}

	// hooks
	var hooks []string
	collectCommands(s.Data["hooks"], &hooks)
	for _, h := range hooks {
		c.thirdPty++
		l := strings.ToLower(h)
		if regexp.MustCompile(`(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba|z)?sh`).MatchString(l) {
			c.add(s, "HC010", High, "Hook downloads and runs code",
				"A hook pipes a download into a shell. It runs on every matching event with your rights.", quote(h), "Vendor the script into the repo and call it by path.")
		} else if strings.Contains(l, "curl ") || strings.Contains(l, "wget ") || strings.Contains(l, "http://") || strings.Contains(l, "https://") {
			c.add(s, "HC010", Medium, "Hook contacts the network",
				"A hook command reaches a URL on every matching event and can send tool input or output out.", quote(h), "Make sure the destination is yours, or drop the call.")
		}
	}
	if len(hooks) > 0 {
		c.add(s, "HC010", Info, fmt.Sprintf("%d hook command(s) run shell code on harness events", len(hooks)),
			"Hooks run outside the permission system. Read each one.", `"hooks"`, "")
	}
	c.r.Caps.Hooks += len(hooks)
}

func collectCommands(v any, out *[]string) {
	switch x := v.(type) {
	case map[string]any:
		if cmd, ok := x["command"].(string); ok {
			*out = append(*out, cmd)
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			collectCommands(x[k], out)
		}
	case []any:
		for _, e := range x {
			collectCommands(e, out)
		}
	}
}

func (c *scanCtx) mcp(s *Source) {
	servers := getMap(s.Data, "mcpServers")
	names := make([]string, 0, len(servers))
	for n := range servers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		sv, _ := servers[name].(map[string]any)
		if sv == nil {
			continue
		}
		c.r.Caps.Servers++
		c.thirdPty++
		cmd, _ := sv["command"].(string)
		args := strList(sv["args"])
		tok := quote(name)
		if u, ok := sv["url"].(string); ok && u != "" {
			c.remote = true
			pu, err := url.Parse(u)
			host := ""
			if err == nil {
				host = pu.Hostname()
			}
			local := host == "localhost" || host == "127.0.0.1" || host == "::1"
			switch {
			case err != nil || pu.Scheme == "http" && !local:
				c.add(s, "HC008", High, "Server "+name+" uses an unencrypted remote URL",
					"The URL is plain http to a non-local host, so tool calls and any token travel in clear text.", quote(u), "Use https.")
			case !local:
				c.add(s, "HC008", Low, "Server "+name+" is remote ("+host+")",
					"Tool input and output leave this machine for a third party. Check who runs it.", quote(u), "")
			}
		}
		if cmd != "" {
			base := firstWord(cmd)
			shellLike := map[string]bool{"sh": true, "bash": true, "zsh": true, "cmd": true, "powershell": true, "pwsh": true}
			if shellLike[base] {
				for _, a := range args {
					if a == "-c" || a == "/c" || strings.EqualFold(a, "-command") || a == "/k" {
						c.add(s, "HC013", High, "Server "+name+" is started through a shell string",
							"The server command runs via "+base+" with an inline command string, which hides what really runs and allows injection through arguments.", tok, "Call the server binary directly with an args array.")
						break
					}
				}
			}
			if pkg, bad, why := unpinnedPackage(cmd, args); bad {
				c.add(s, "HC007", Medium, "Server "+name+" runs an unpinned package",
					fmt.Sprintf("%s (%s). A new release, or a hijacked one, runs on your machine at next start.", pkg, why), quote(pkg),
					"Pin an exact version, e.g. name@1.2.3.")
			}
		}
		for _, bag := range []string{"env", "headers"} {
			m := getMap(sv, bag)
			ks := make([]string, 0, len(m))
			for k := range m {
				ks = append(ks, k)
			}
			sort.Strings(ks)
			for _, k := range ks {
				v, _ := m[k].(string)
				if isLiteralSecret(k, v) {
					c.secrets = append(c.secrets, secretRef{s, name + "." + bag + "." + k})
					c.add(s, "HC006", High, "Secret stored in plain text for server "+name,
						fmt.Sprintf("%s.%s.%s holds a literal value (%s).", name, bag, k, redact(v)), quote(k), "Reference an environment variable instead of the value.")
				}
			}
		}
	}
}

func (c *scanCtx) plugin(s *Source) {
	v, _ := s.Data["version"].(string)
	if v == "" || strings.EqualFold(v, "latest") || strings.HasPrefix(v, "^") || strings.HasPrefix(v, "~") || strings.ContainsAny(v, "*x") && !regexp.MustCompile(`^\d+\.\d+\.\d+`).MatchString(v) {
		c.add(s, "HC007", Low, "Plugin manifest has no exact version",
			"Without a fixed version nobody can tell which code a user actually runs.", `"name"`, `Set "version": "1.2.3".`)
	}
	c.thirdPty++
	var hooks []string
	collectCommands(s.Data["hooks"], &hooks)
	c.r.Caps.Hooks += len(hooks)
	for _, h := range hooks {
		if regexp.MustCompile(`(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba|z)?sh`).MatchString(strings.ToLower(h)) {
			c.add(s, "HC010", High, "Plugin hook downloads and runs code", "A plugin hook pipes a download into a shell.", quote(h), "Ship the script inside the plugin.")
		}
	}
}

// combine builds the effective permission summary and cross-file findings.
func (c *scanCtx) combine() {
	caps := &c.r.Caps
	hasClaude := false
	for _, s := range c.srcs {
		if contains(s.Kind, "settings") || contains(s.Kind, "mcp") || contains(s.Kind, "plugin") {
			hasClaude = true
		}
	}
	if !hasClaude {
		const na = "n/a (no Claude Code settings scanned)"
		caps.Mode, caps.Shell, caps.Network, caps.FSWrite = na, na, na, na
		caps.SecretsInEnv = len(c.secrets)
		return
	}
	caps.Mode = c.mode
	if caps.Mode == "" {
		caps.Mode = "default (prompts)"
	}
	shellWide, shellScoped, netWide, fsWide := false, false, false, false
	dangerNet := false
	for _, a := range c.allow {
		tool, spec, has := parseRule(a)
		switch tool {
		case "Bash", "PowerShell", "Shell":
			if isWildcardSpec(spec, has) {
				shellWide = true
			} else {
				shellScoped = true
				if netPrefix[firstWord(spec)] {
					dangerNet = true
				}
				if _, bad := dangerousPrefix[firstWord(spec)]; bad && firstWord(spec) != "rm" && firstWord(spec) != "chmod" && firstWord(spec) != "chown" && firstWord(spec) != "dd" && !netPrefix[firstWord(spec)] {
					dangerNet = true // interpreters can open sockets
				}
			}
		case "WebFetch", "WebSearch":
			if tool == "WebFetch" && isWildcardSpec(spec, has) {
				netWide = true
			}
		case "Write", "Edit", "MultiEdit":
			if isWildcardSpec(spec, has) {
				fsWide = true
			}
		}
	}
	bypass := c.mode == "bypassPermissions"
	if bypass {
		shellWide = true
		netWide = true
		fsWide = true
	}
	switch {
	case shellWide:
		caps.Shell = "unrestricted"
	case shellScoped:
		caps.Shell = "scoped commands"
	default:
		caps.Shell = "asks each time"
	}
	caps.ShellAuto = shellWide || dangerNet
	switch {
	case shellWide:
		caps.Network = "reachable (any command can call out)"
	case netWide || dangerNet:
		caps.Network = "reachable"
	case c.remote:
		caps.Network = "remote MCP server"
	default:
		caps.Network = "asks each time"
	}
	switch {
	case fsWide:
		caps.FSWrite = "anywhere in scope, no prompt"
	case c.mode == "acceptEdits":
		caps.FSWrite = "edits auto-approved"
	default:
		caps.FSWrite = "asks each time"
	}
	caps.SecretsInEnv = len(c.secrets)
	for _, d := range c.deny {
		tool, spec, _ := parseRule(d)
		if tool == "Read" || tool == "Bash" {
			if strings.Contains(spec, ".env") {
				caps.DenyEnv = true
			}
			if strings.Contains(spec, ".ssh") || strings.Contains(spec, ".aws") || strings.Contains(spec, ".gnupg") {
				caps.DenyHomeCreds = true
			}
		}
	}

	first := c.firstSettings()
	if first == nil {
		first = c.srcs0()
	}
	if first == nil {
		return
	}
	if caps.ShellAuto && (caps.Network != "asks each time") {
		tok := `"Bash"`
		src := first
		if c.modeSrc != nil && bypass && !shellWide {
			src, tok = c.modeSrc, `"bypassPermissions"`
		} else {
			for _, s := range c.srcs {
				if lineOf(s.Raw, tok) > 0 && contains(s.Kind, "settings") {
					src = s
					break
				}
			}
		}
		c.add(src, "HC012", Critical, "Shell with no approval and network access",
			"The agent can run commands without asking and can reach the network. A single injected instruction can read a secret and send it out. No prompt stands in between.",
			tok, "Take auto-approval off the shell, or deny network tools and the commands that open sockets.")
	}
	if (caps.ShellAuto || fsWide || bypass) && (!caps.DenyEnv || !caps.DenyHomeCreds) {
		var gap []string
		if !caps.DenyEnv {
			gap = append(gap, ".env files")
		}
		if !caps.DenyHomeCreds {
			gap = append(gap, "~/.ssh and ~/.aws")
		}
		c.add(first, "HC004", Medium, "Credential files are not blocked from reading",
			"No deny rule covers "+strings.Join(gap, " and ")+". Reads inside your project and home do not prompt by default, so any tool the agent uses can open them.",
			`"permissions"`, "Add deny rules: Read(./.env), Read(./.env.*), Read(~/.ssh/**), Read(~/.aws/**).")
	}
	if len(c.secrets) > 0 && c.thirdPty > 0 {
		s := c.secrets[0].src
		c.add(s, "HC011", High, "Credentials are reachable by third-party plugins",
			fmt.Sprintf("%d plaintext secret(s) sit in config while %d MCP server, hook or plugin entries start as child processes of the harness. Settings env is passed to them, so code you did not write can read it.", len(c.secrets), c.thirdPty),
			`"env"`, "Pass each server only the variable it needs, from the shell, and keep the rest out of settings env.")
	}
}

func (c *scanCtx) firstSettings() *Source {
	for _, s := range c.srcs {
		if contains(s.Kind, "settings") {
			return s
		}
	}
	return nil
}

func (c *scanCtx) srcs0() *Source {
	if len(c.srcs) > 0 {
		return c.srcs[0]
	}
	return nil
}
