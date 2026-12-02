package main

import (
	"fmt"
	"strconv"
	"strings"
)

// A small YAML subset reader, enough for cordis.yml style files:
// block maps, block lists, flow lists and maps, quoted and plain scalars,
// block scalars (| and >), comments, and tags. A !!js value is kept as Dyn,
// never evaluated. Anchors, aliases, merge keys, multi-document files and
// complex keys are refused loudly so nothing is audited half-understood.

// Dyn is a value computed at load time by the harness (a !!js expression).
// harnesscheck never runs it, so it cannot be verified.
type Dyn struct{ Expr string }

type yline struct {
	n      int // 1-based line number in the file
	indent int
	text   string // content without indent and without trailing comment
}

type yamlErr struct {
	Line int
	Msg  string
}

func (e *yamlErr) Error() string { return fmt.Sprintf("line %d: %s", e.Line, e.Msg) }

func stripComment(s string) string {
	inS, inD := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\'' && !inD:
			inS = !inS
		case c == '"' && !inS:
			if i == 0 || s[i-1] != '\\' {
				inD = !inD
			}
		case c == '#' && !inS && !inD && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t'):
			return strings.TrimRight(s[:i], " \t")
		}
	}
	return strings.TrimRight(s, " \t\r")
}

type yparser struct {
	raw   []string // all raw lines
	lines []yline
	pos   int
}

func parseYAML(src string) (any, error) {
	src = strings.TrimPrefix(src, "\ufeff")
	p := &yparser{raw: strings.Split(src, "\n")}
	for i, l := range p.raw {
		if strings.ContainsRune(l, '\t') && strings.TrimLeft(l, " ") != strings.TrimLeft(l, " \t") {
			return nil, &yamlErr{i + 1, "tab used for indentation"}
		}
		t := strings.TrimRight(l, "\r")
		trim := strings.TrimLeft(t, " ")
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if trim == "---" || trim == "..." {
			if len(p.lines) > 0 || trim == "..." {
				return nil, &yamlErr{i + 1, "multi-document YAML is not supported"}
			}
			continue
		}
		p.lines = append(p.lines, yline{n: i + 1, indent: len(t) - len(trim), text: stripComment(trim)})
	}
	if len(p.lines) == 0 {
		return nil, nil
	}
	v, err := p.node(p.lines[0].indent)
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.lines) {
		return nil, &yamlErr{p.lines[p.pos].n, "unexpected content (bad indentation?)"}
	}
	return v, nil
}

func isListItem(t string) bool { return t == "-" || strings.HasPrefix(t, "- ") }

func (p *yparser) node(indent int) (any, error) {
	if p.pos >= len(p.lines) {
		return nil, nil
	}
	l := p.lines[p.pos]
	if l.indent != indent {
		return nil, &yamlErr{l.n, "bad indentation"}
	}
	if isListItem(l.text) {
		return p.list(indent)
	}
	if _, _, ok := splitKey(l.text); ok {
		return p.mapping(indent)
	}
	// lone scalar document
	p.pos++
	return p.scalar(l.text, l.n, indent)
}

func (p *yparser) list(indent int) (any, error) {
	out := []any{}
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		if l.indent != indent || !isListItem(l.text) {
			break
		}
		rest := strings.TrimLeft(strings.TrimPrefix(l.text, "-"), " ")
		if rest == "" {
			p.pos++
			if p.pos < len(p.lines) && p.lines[p.pos].indent > indent {
				v, err := p.node(p.lines[p.pos].indent)
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			} else {
				out = append(out, nil)
			}
			continue
		}
		off := len(l.text) - len(rest)
		if _, _, ok := splitKey(rest); ok && !strings.HasPrefix(rest, "[") && !strings.HasPrefix(rest, "{") && !strings.HasPrefix(rest, "\"") && !strings.HasPrefix(rest, "'") {
			// "- key: value": treat the rest as the first line of a map at indent+off
			p.lines[p.pos] = yline{n: l.n, indent: indent + off, text: rest}
			v, err := p.mapping(indent + off)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
			continue
		}
		if isListItem(rest) {
			p.lines[p.pos] = yline{n: l.n, indent: indent + off, text: rest}
			v, err := p.list(indent + off)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
			continue
		}
		p.pos++
		v, err := p.scalar(rest, l.n, indent)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// splitKey splits "key: value" and reports whether text is a mapping entry.
func splitKey(t string) (key, val string, ok bool) {
	if t == "" || t[0] == '[' || t[0] == '{' {
		return "", "", false
	}
	if t[0] == '"' || t[0] == '\'' {
		q := t[0]
		for i := 1; i < len(t); i++ {
			if t[i] == q && (q == '\'' || t[i-1] != '\\') {
				rest := strings.TrimLeft(t[i+1:], " ")
				if strings.HasPrefix(rest, ":") && (len(rest) == 1 || rest[1] == ' ') {
					k, _ := unquote(t[:i+1])
					return k, strings.TrimSpace(rest[1:]), true
				}
				return "", "", false
			}
		}
		return "", "", false
	}
	for i := 0; i < len(t); i++ {
		if t[i] == ':' && (i+1 == len(t) || t[i+1] == ' ') {
			return strings.TrimSpace(t[:i]), strings.TrimSpace(t[i+1:]), true
		}
	}
	return "", "", false
}

func (p *yparser) mapping(indent int) (any, error) {
	m := map[string]any{}
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		if l.indent != indent {
			if l.indent > indent {
				return nil, &yamlErr{l.n, "bad indentation"}
			}
			break
		}
		if isListItem(l.text) {
			break
		}
		k, v, ok := splitKey(l.text)
		if !ok {
			return nil, &yamlErr{l.n, "expected key: value"}
		}
		if k == "<<" || strings.HasPrefix(k, "?") || strings.HasPrefix(k, "&") || strings.HasPrefix(k, "*") {
			return nil, &yamlErr{l.n, "anchors, aliases, merge keys and complex keys are not supported"}
		}
		if _, dup := m[k]; dup {
			return nil, &yamlErr{l.n, fmt.Sprintf("duplicate key %q (a parser could pick either one)", k)}
		}
		p.pos++
		if v == "" {
			if p.pos < len(p.lines) {
				nx := p.lines[p.pos]
				if nx.indent > indent {
					val, err := p.node(nx.indent)
					if err != nil {
						return nil, err
					}
					m[k] = val
					continue
				}
				if nx.indent == indent && isListItem(nx.text) {
					val, err := p.list(indent)
					if err != nil {
						return nil, err
					}
					m[k] = val
					continue
				}
			}
			m[k] = nil
			continue
		}
		val, err := p.scalar(v, l.n, indent)
		if err != nil {
			return nil, err
		}
		m[k] = val
	}
	return m, nil
}

func (p *yparser) scalar(v string, n, parentIndent int) (any, error) {
	if strings.HasPrefix(v, "&") || strings.HasPrefix(v, "*") {
		return nil, &yamlErr{n, "anchors and aliases are not supported"}
	}
	if strings.HasPrefix(v, "!!js") {
		e := strings.TrimSpace(strings.TrimPrefix(v, "!!js"))
		if s, err := unquote(e); err == nil && len(e) > 0 && (e[0] == '"' || e[0] == '\'') {
			e = s
		}
		return Dyn{Expr: e}, nil
	}
	if strings.HasPrefix(v, "!") {
		return nil, &yamlErr{n, "unsupported YAML tag (only !!js is understood)"}
	}
	if v == "|" || v == ">" || v == "|-" || v == ">-" || v == "|+" || v == ">+" {
		// block scalar: gather raw lines indented deeper than the parent
		var b []string
		start := n // raw index of next line is n (n is 1-based current line)
		i := start
		for ; i < len(p.raw); i++ {
			rl := strings.TrimRight(p.raw[i], "\r")
			if strings.TrimSpace(rl) == "" {
				b = append(b, "")
				continue
			}
			ind := len(rl) - len(strings.TrimLeft(rl, " "))
			if ind <= parentIndent {
				break
			}
			b = append(b, strings.TrimSpace(rl))
		}
		for p.pos < len(p.lines) && p.lines[p.pos].n <= i {
			p.pos++
		}
		sep := "\n"
		if v[0] == '>' {
			sep = " "
		}
		return strings.TrimRight(strings.Join(b, sep), "\n "), nil
	}
	if v[0] == '[' || v[0] == '{' {
		val, rest, err := flow(v, n)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(rest) != "" {
			return nil, &yamlErr{n, "unexpected text after flow value"}
		}
		return val, nil
	}
	return plain(v, n)
}

func unquote(s string) (string, error) {
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		u, err := strconv.Unquote(s)
		if err != nil {
			return s[1 : len(s)-1], nil
		}
		return u, nil
	}
	return s, fmt.Errorf("not quoted")
}

func plain(v string, n int) (any, error) {
	if len(v) >= 1 && (v[0] == '"' || v[0] == '\'') {
		if len(v) < 2 || v[len(v)-1] != v[0] {
			return nil, &yamlErr{n, "unterminated quoted string (multi-line quoted strings are not supported)"}
		}
		s, _ := unquote(v)
		return s, nil
	}
	switch v {
	case "true", "True", "TRUE":
		return true, nil
	case "false", "False", "FALSE":
		return false, nil
	case "null", "Null", "NULL", "~":
		return nil, nil
	}
	if f, err := strconv.ParseFloat(v, 64); err == nil && !strings.ContainsAny(v, "xXeE_") {
		return f, nil
	}
	return v, nil
}

// flow parses [a, b] and {k: v}. It returns the value and the unread rest.
func flow(s string, n int) (any, string, error) {
	s = strings.TrimLeft(s, " ")
	if s == "" {
		return nil, "", &yamlErr{n, "empty flow value"}
	}
	switch s[0] {
	case '[':
		out := []any{}
		s = strings.TrimLeft(s[1:], " ")
		for {
			if s == "" {
				return nil, "", &yamlErr{n, "unterminated [ list (multi-line flow lists are not supported)"}
			}
			if s[0] == ']' {
				return out, s[1:], nil
			}
			v, rest, err := flowItem(s, n)
			if err != nil {
				return nil, "", err
			}
			out = append(out, v)
			s = strings.TrimLeft(rest, " ")
			if strings.HasPrefix(s, ",") {
				s = strings.TrimLeft(s[1:], " ")
			}
		}
	case '{':
		m := map[string]any{}
		s = strings.TrimLeft(s[1:], " ")
		for {
			if s == "" {
				return nil, "", &yamlErr{n, "unterminated { map (multi-line flow maps are not supported)"}
			}
			if s[0] == '}' {
				return m, s[1:], nil
			}
			ci := scanTo(s, ":")
			if ci < 0 {
				return nil, "", &yamlErr{n, "expected key: value inside { }"}
			}
			k := strings.TrimSpace(s[:ci])
			if kq, err := unquote(k); err == nil {
				k = kq
			}
			v, rest, err := flowItem(strings.TrimLeft(s[ci+1:], " "), n)
			if err != nil {
				return nil, "", err
			}
			m[k] = v
			s = strings.TrimLeft(rest, " ")
			if strings.HasPrefix(s, ",") {
				s = strings.TrimLeft(s[1:], " ")
			}
		}
	}
	return flowItem(s, n)
}

func scanTo(s, chars string) int {
	inS, inD := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\'' && !inD:
			inS = !inS
		case c == '"' && !inS:
			inD = !inD
		case !inS && !inD && strings.IndexByte(chars, c) >= 0:
			return i
		}
	}
	return -1
}

func flowItem(s string, n int) (any, string, error) {
	if s != "" && (s[0] == '[' || s[0] == '{') {
		return flow(s, n)
	}
	if s != "" && (s[0] == '"' || s[0] == '\'') {
		q := s[0]
		for i := 1; i < len(s); i++ {
			if s[i] == q && (q == '\'' || s[i-1] != '\\') {
				v, _ := unquote(s[:i+1])
				return v, s[i+1:], nil
			}
		}
		return nil, "", &yamlErr{n, "unterminated quoted string"}
	}
	end := scanTo(s, ",]}")
	if end < 0 {
		end = len(s)
	}
	v, err := plain(strings.TrimSpace(s[:end]), n)
	return v, s[end:], err
}
