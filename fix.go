package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

var denyDefaults = []string{"Read(./.env)", "Read(./.env.*)", "Read(~/.ssh/**)", "Read(~/.aws/**)"}

// planFix edits a settings map in place and returns a list of human readable changes.
func planFix(data map[string]any) []string {
	var changes []string
	if m, _ := data["defaultMode"].(string); m == "bypassPermissions" {
		delete(data, "defaultMode")
		changes = append(changes, "remove defaultMode bypassPermissions (back to prompting)")
	}
	perms, _ := data["permissions"].(map[string]any)
	if perms == nil {
		perms = map[string]any{}
	}
	if m, _ := perms["defaultMode"].(string); m == "bypassPermissions" {
		delete(perms, "defaultMode")
		changes = append(changes, "remove permissions.defaultMode bypassPermissions")
	}
	allow := strList(perms["allow"])
	ask := strList(perms["ask"])
	var keep []string
	for _, a := range allow {
		tool, spec, has := parseRule(a)
		move := false
		if tool == "Bash" || tool == "PowerShell" || tool == "Shell" {
			if isWildcardSpec(spec, has) {
				move = true
			} else if _, bad := dangerousPrefix[firstWord(spec)]; bad {
				move = true
			}
		}
		if move {
			if !contains(ask, a) {
				ask = append(ask, a)
			}
			changes = append(changes, "move "+a+" from allow to ask")
		} else {
			keep = append(keep, a)
		}
	}
	if len(allow) > 0 && len(keep) != len(allow) {
		perms["allow"] = toAny(keep)
		perms["ask"] = toAny(ask)
	}
	deny := strList(perms["deny"])
	added := false
	for _, d := range denyDefaults {
		if !contains(deny, d) {
			deny = append(deny, d)
			changes = append(changes, "add deny rule "+d)
			added = true
		}
	}
	if added {
		perms["deny"] = toAny(deny)
	}
	if len(perms) > 0 {
		data["permissions"] = perms
	}
	if v, ok := data["enableAllProjectMcpServers"].(bool); ok && v {
		data["enableAllProjectMcpServers"] = false
		changes = append(changes, "set enableAllProjectMcpServers to false")
	}
	return changes
}

func toAny(s []string) []any {
	o := make([]any, len(s))
	for i, v := range s {
		o[i] = v
	}
	return o
}

// applyFix rewrites a settings file after saving a backup. Returns the changes made.
func applyFix(s *Source, apply bool) ([]string, error) {
	data := map[string]any{}
	if err := json.Unmarshal([]byte(s.Raw), &data); err != nil {
		return nil, err
	}
	changes := planFix(data)
	if len(changes) == 0 || !apply {
		return changes, nil
	}
	bak := s.Abs + ".harnesscheck.bak"
	if _, err := os.Stat(bak); err == nil {
		return nil, fmt.Errorf("%s already exists. Move it away first so an older backup is never overwritten", bak)
	}
	if err := os.WriteFile(bak, []byte(s.Raw), 0o600); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(data); err != nil {
		return nil, err
	}
	out := bytes.TrimRight(buf.Bytes(), "\n")
	// re-parse before writing: never leave a broken file behind
	var chk map[string]any
	if err := json.Unmarshal(out, &chk); err != nil {
		return nil, err
	}
	st, _ := os.Stat(s.Abs)
	mode := os.FileMode(0o644)
	if st != nil {
		mode = st.Mode().Perm()
	}
	if err := os.WriteFile(s.Abs, append(out, '\n'), mode); err != nil {
		return nil, err
	}
	return changes, nil
}

func fixSummary(s *Source, changes []string, apply bool) string {
	var b strings.Builder
	verb := "would change"
	if apply {
		verb = "changed"
	}
	fmt.Fprintf(&b, "%s %s:\n", verb, s.Path)
	for _, c := range changes {
		fmt.Fprintf(&b, "  - %s\n", c)
	}
	return b.String()
}
