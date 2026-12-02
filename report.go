package main

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"strings"
)

type palette struct{ reset, bold, dim, crit, high, med, low, info string }

func colors(on bool) palette {
	if !on {
		return palette{}
	}
	return palette{"\x1b[0m", "\x1b[1m", "\x1b[2m", "\x1b[1;31m", "\x1b[31m", "\x1b[33m", "\x1b[32m", "\x1b[90m"}
}

func (p palette) sev(s Severity) string {
	return []string{p.info, p.low, p.med, p.high, p.crit}[s]
}

func writeText(w io.Writer, r *Report, color bool) {
	p := colors(color)
	fmt.Fprintf(w, "%sharnesscheck %s%s  scanned %d file(s)\n", p.bold, version, p.reset, len(r.Files))
	for _, f := range r.Files {
		fmt.Fprintf(w, "  %s%s%s\n", p.dim, f, p.reset)
	}
	fmt.Fprintf(w, "\n%sRisk score %d/100   grade %s%s\n\n", p.bold, r.Score, r.Grade, p.reset)
	c := r.Caps
	fmt.Fprintf(w, "%sEffective permissions%s\n", p.bold, p.reset)
	row := func(k, v string) { fmt.Fprintf(w, "  %-16s %s\n", k, v) }
	claude := !strings.HasPrefix(c.Mode, "n/a")
	if claude {
		row("approval", c.Mode)
		row("shell", c.Shell)
		row("network", c.Network)
		row("file writes", c.FSWrite)
	}
	row("secrets in env", fmt.Sprintf("%d plaintext", c.SecretsInEnv))
	if claude {
		row("credential deny", fmt.Sprintf(".env: %s   ~/.ssh,~/.aws: %s", yn(c.DenyEnv), yn(c.DenyHomeCreds)))
		row("MCP servers", fmt.Sprint(c.Servers))
		row("hook commands", fmt.Sprint(c.Hooks))
	}
	if c.DshPlugins > 0 {
		row("dsh plugins", fmt.Sprint(c.DshPlugins))
		row("dsh sandbox", c.Sandbox)
		row("dsh approval", c.DshApproval)
	}
	fmt.Fprintf(w, "\n%sFindings (%d)%s\n", p.bold, len(r.Findings), p.reset)
	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "  none")
	}
	for _, f := range r.Findings {
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		fmt.Fprintf(w, "\n%s%-8s%s %s  %s\n", p.sev(f.Severity), strings.ToUpper(f.SevName), p.reset, f.ID, f.Title)
		fmt.Fprintf(w, "         %s%s%s\n", p.dim, loc, p.reset)
		fmt.Fprintf(w, "         %s\n", f.Detail)
		if f.Fix != "" {
			fmt.Fprintf(w, "         fix: %s\n", f.Fix)
		}
	}
	fmt.Fprintln(w)
}

func yn(b bool) string {
	if b {
		return "blocked"
	}
	return "NOT blocked"
}

func writeJSON(w io.Writer, r *Report) error {
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(r)
}

var sarifLevel = []string{"note", "note", "warning", "error", "error"}

func writeSARIF(w io.Writer, r *Report) error {
	type any = map[string]interface{}
	rules := []any{}
	seen := map[string]bool{}
	results := []any{}
	for _, f := range r.Findings {
		if !seen[f.ID] {
			seen[f.ID] = true
			rules = append(rules, any{"id": f.ID, "name": f.ID, "shortDescription": any{"text": f.Title}, "helpUri": "https://github.com/lumiocraft/harnesscheck#rules"})
		}
		region := any{"startLine": 1}
		if f.Line > 0 {
			region = any{"startLine": f.Line}
		}
		msg := f.Title + ". " + f.Detail
		if f.Fix != "" {
			msg += " Fix: " + f.Fix
		}
		results = append(results, any{
			"ruleId": f.ID, "level": sarifLevel[f.Severity], "message": any{"text": msg},
			"locations": []any{any{"physicalLocation": any{
				"artifactLocation": any{"uri": strings.ReplaceAll(f.File, "\\", "/")},
				"region":           region}}},
		})
	}
	doc := any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{any{
			"tool":    any{"driver": any{"name": "harnesscheck", "version": version, "informationUri": "https://github.com/lumiocraft/harnesscheck", "rules": rules}},
			"results": results,
		}},
	}
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(doc)
}

const htmlHead = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>harnesscheck report</title>
<style>
body{margin:0;background:#1f1a17;color:#efe6dc;font:15px/1.5 -apple-system,Segoe UI,Helvetica,Arial,sans-serif}
.wrap{max-width:900px;margin:0 auto;padding:28px 20px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:15px;color:#c9b8a6;text-transform:uppercase;letter-spacing:.06em;margin:28px 0 10px}
.sub{color:#9a8f85;font-size:13px}
.score{display:flex;gap:16px;align-items:center;background:#2a2320;border:1px solid #3d332d;border-radius:8px;padding:16px;margin-top:16px}
.big{font-size:44px;font-weight:700;line-height:1}.grade{font-size:44px;font-weight:700;padding:0 14px;border-radius:6px;color:#1f1a17}
table{width:100%;border-collapse:collapse;background:#2a2320;border:1px solid #3d332d;border-radius:8px}
td{padding:8px 12px;border-bottom:1px solid #3d332d;vertical-align:top}td:first-child{color:#9a8f85;width:170px}
.f{background:#2a2320;border:1px solid #3d332d;border-left:6px solid #9a8f85;border-radius:6px;padding:12px 14px;margin:10px 0}
.tag{display:inline-block;font-size:11px;font-weight:700;color:#1f1a17;border-radius:3px;padding:1px 7px;margin-right:8px;text-transform:uppercase}
.loc{font:12px ui-monospace,Consolas,monospace;color:#9a8f85}.fix{color:#c9b8a6;margin-top:6px;font-size:14px}
.critical{background:#d0543a;border-left-color:#d0543a}.high{background:#d98a3d;border-left-color:#d98a3d}.medium{background:#c9b458;border-left-color:#c9b458}.low{background:#8fa06a;border-left-color:#8fa06a}.info{background:#9a8f85;border-left-color:#9a8f85}
.f.critical,.f.high,.f.medium,.f.low,.f.info{background:#2a2320}
</style></head><body><div class="wrap">`

func writeHTML(w io.Writer, r *Report) {
	e := html.EscapeString
	fmt.Fprint(w, htmlHead)
	fmt.Fprintf(w, "<h1>harnesscheck report</h1><div class=\"sub\">version %s. %d file(s) scanned. Static check of config files only.</div>", version, len(r.Files))
	gc := map[string]string{"A": "#8fa06a", "B": "#8fa06a", "C": "#c9b458", "D": "#d98a3d", "F": "#d0543a"}[r.Grade]
	fmt.Fprintf(w, "<div class=\"score\"><div class=\"big\">%d<span class=\"sub\">/100</span></div><div class=\"grade\" style=\"background:%s\">%s</div><div class=\"sub\">Risk score. Lower is safer. Findings add critical 40, high 20, medium 8, low 2 to a total T, and the score is 100 x T / (T + 50).</div></div>", r.Score, gc, r.Grade)
	c := r.Caps
	fmt.Fprint(w, "<h2>Effective permissions</h2><table>")
	rowsHTML := [][2]string{}
	if !strings.HasPrefix(c.Mode, "n/a") {
		rowsHTML = append(rowsHTML, [2]string{"Approval", c.Mode}, [2]string{"Shell", c.Shell}, [2]string{"Network", c.Network}, [2]string{"File writes", c.FSWrite})
	}
	rowsHTML = append(rowsHTML, [2]string{"Secrets in env", fmt.Sprintf("%d plaintext", c.SecretsInEnv)})
	if !strings.HasPrefix(c.Mode, "n/a") {
		rowsHTML = append(rowsHTML, [2]string{"Credential deny rules", ".env: " + yn(c.DenyEnv) + ", ~/.ssh and ~/.aws: " + yn(c.DenyHomeCreds)},
			[2]string{"MCP servers", fmt.Sprint(c.Servers)}, [2]string{"Hook commands", fmt.Sprint(c.Hooks)})
	}
	for _, kv := range rowsHTML {
		fmt.Fprintf(w, "<tr><td>%s</td><td>%s</td></tr>", e(kv[0]), e(kv[1]))
	}
	if c.DshPlugins > 0 {
		for _, kv := range [][2]string{{"dsh plugins", fmt.Sprint(c.DshPlugins)}, {"dsh sandbox", c.Sandbox}, {"dsh approval", c.DshApproval}} {
			fmt.Fprintf(w, "<tr><td>%s</td><td>%s</td></tr>", e(kv[0]), e(kv[1]))
		}
	}
	fmt.Fprintf(w, "</table><h2>Findings (%d)</h2>", len(r.Findings))
	for _, f := range r.Findings {
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		fmt.Fprintf(w, "<div class=\"f %s\"><span class=\"tag %s\">%s</span><b>%s</b> <span class=\"loc\">%s &middot; %s</span><div>%s</div>", f.SevName, f.SevName, f.SevName, e(f.Title), e(f.ID), e(loc), e(f.Detail))
		if f.Fix != "" {
			fmt.Fprintf(w, "<div class=\"fix\">Fix: %s</div>", e(f.Fix))
		}
		fmt.Fprint(w, "</div>")
	}
	fmt.Fprint(w, "</div></body></html>\n")
}
