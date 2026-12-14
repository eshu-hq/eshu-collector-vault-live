// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// policyMaxNesting bounds list/object nesting while parsing an ACL policy
// body, so a hostile or corrupt policy cannot exhaust the stack.
const policyMaxNesting = 32

// hclTokenKind classifies one lexical token of the Vault policy HCL subset.
type hclTokenKind int

const (
	hclEOF hclTokenKind = iota
	hclIdent
	hclString
	hclNumber
	hclPunct
)

type hclToken struct {
	kind hclTokenKind
	text string
}

// hclLexer tokenizes the HCL subset Vault ACL policies use: identifiers,
// quoted strings with escapes, heredocs (<<EOF / <<-EOF), numbers, the
// punctuation { } [ ] = : , and the three comment styles (#, //, /* */).
type hclLexer struct {
	src string
	pos int
}

func (l *hclLexer) skipSpaceAndComments() error {
	for l.pos < len(l.src) {
		switch c := l.src[l.pos]; {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			l.pos++
		case c == '#' || strings.HasPrefix(l.src[l.pos:], "//"):
			if end := strings.IndexByte(l.src[l.pos:], '\n'); end >= 0 {
				l.pos += end + 1
			} else {
				l.pos = len(l.src)
			}
		case strings.HasPrefix(l.src[l.pos:], "/*"):
			end := strings.Index(l.src[l.pos+2:], "*/")
			if end < 0 {
				return fmt.Errorf("policy: unterminated block comment")
			}
			l.pos += end + 4
		default:
			return nil
		}
	}
	return nil
}

func (l *hclLexer) next() (hclToken, error) {
	if err := l.skipSpaceAndComments(); err != nil {
		return hclToken{}, err
	}
	if l.pos >= len(l.src) {
		return hclToken{kind: hclEOF}, nil
	}
	c := l.src[l.pos]
	switch {
	case strings.ContainsRune("{}[]=:,", rune(c)):
		l.pos++
		return hclToken{kind: hclPunct, text: string(c)}, nil
	case c == '"':
		return l.quoted()
	case strings.HasPrefix(l.src[l.pos:], "<<"):
		return l.heredoc()
	case c == '-' || (c >= '0' && c <= '9'):
		start := l.pos
		l.pos++
		for l.pos < len(l.src) && strings.ContainsRune("0123456789.eE+-xXabcdefABCDEF", rune(l.src[l.pos])) {
			l.pos++
		}
		return hclToken{kind: hclNumber, text: l.src[start:l.pos]}, nil
	}
	r, _ := utf8.DecodeRuneInString(l.src[l.pos:])
	if !isHCLIdentRune(r) {
		return hclToken{}, fmt.Errorf("policy: unexpected character at offset %d", l.pos)
	}
	start := l.pos
	for l.pos < len(l.src) {
		r, size := utf8.DecodeRuneInString(l.src[l.pos:])
		if !isHCLIdentRune(r) && r != '-' && r != '.' {
			break
		}
		l.pos += size
	}
	return hclToken{kind: hclIdent, text: l.src[start:l.pos]}, nil
}

func isHCLIdentRune(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

// quoted lexes one double-quoted string, decoding the common escapes.
func (l *hclLexer) quoted() (hclToken, error) {
	var b strings.Builder
	l.pos++ // opening quote
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch {
		case c == '"':
			l.pos++
			return hclToken{kind: hclString, text: b.String()}, nil
		case c == '\n':
			return hclToken{}, fmt.Errorf("policy: newline in quoted string")
		case c == '\\' && l.pos+1 < len(l.src):
			l.pos++
			switch e := l.src[l.pos]; e {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			default:
				b.WriteByte(e)
			}
			l.pos++
		default:
			b.WriteByte(c)
			l.pos++
		}
	}
	return hclToken{}, fmt.Errorf("policy: unterminated quoted string")
}

// heredoc lexes <<MARKER ... MARKER (and the indented <<-MARKER form) into
// one string token without its trailing newline. It scans line by line from
// the body start and stops at the terminator, so its cost is linear in the
// heredoc's own length, never in the remaining source.
func (l *hclLexer) heredoc() (hclToken, error) {
	rest := l.src[l.pos+2:]
	indented := strings.HasPrefix(rest, "-")
	if indented {
		rest = rest[1:]
	}
	nl := strings.IndexByte(rest, '\n')
	if nl < 0 {
		return hclToken{}, fmt.Errorf("policy: unterminated heredoc")
	}
	marker := strings.TrimSpace(rest[:nl])
	if marker == "" {
		return hclToken{}, fmt.Errorf("policy: heredoc without marker")
	}
	bodyStart := len(l.src) - len(rest) + nl + 1
	for lineStart := bodyStart; lineStart < len(l.src); {
		lineEnd := len(l.src)
		if i := strings.IndexByte(l.src[lineStart:], '\n'); i >= 0 {
			lineEnd = lineStart + i + 1
		}
		if strings.TrimSpace(l.src[lineStart:lineEnd]) == marker {
			l.pos = lineEnd
			text := strings.TrimSuffix(l.src[bodyStart:lineStart], "\n")
			if indented {
				text = strings.TrimSpace(text)
			}
			return hclToken{kind: hclString, text: text}, nil
		}
		lineStart = lineEnd
	}
	return hclToken{}, fmt.Errorf("policy: unterminated heredoc")
}

// hclEntry is one attribute or block inside an HCL body, in source order:
// `key = value`, `key { ... }`, or `key "label" { ... }`.
type hclEntry struct {
	key    string
	labels []string
	value  any
}

// hclParser builds an ordered entry tree from the token stream. Objects are
// []hclEntry (order and duplicate keys preserved), lists are []any, and
// scalars are strings.
type hclParser struct {
	lex  hclLexer
	peek *hclToken
}

func (p *hclParser) nextToken() (hclToken, error) {
	if p.peek != nil {
		tok := *p.peek
		p.peek = nil
		return tok, nil
	}
	return p.lex.next()
}

func (p *hclParser) peekToken() (hclToken, error) {
	if p.peek == nil {
		tok, err := p.lex.next()
		if err != nil {
			return hclToken{}, err
		}
		p.peek = &tok
	}
	return *p.peek, nil
}

// parseHCLPolicy parses a full policy body into its top-level entries.
func parseHCLPolicy(body string) ([]hclEntry, error) {
	p := &hclParser{lex: hclLexer{src: body}}
	return p.parseBody(true, 0)
}

func (p *hclParser) parseBody(topLevel bool, depth int) ([]hclEntry, error) {
	if depth > policyMaxNesting {
		return nil, fmt.Errorf("policy: nesting exceeds %d levels", policyMaxNesting)
	}
	var entries []hclEntry
	for {
		tok, err := p.nextToken()
		if err != nil {
			return nil, err
		}
		switch {
		case tok.kind == hclEOF && topLevel:
			return entries, nil
		case tok.kind == hclEOF:
			return nil, fmt.Errorf("policy: unterminated block")
		case tok.kind == hclPunct && tok.text == "}" && !topLevel:
			return entries, nil
		case tok.kind == hclPunct && tok.text == ",":
			continue
		case tok.kind != hclIdent && tok.kind != hclString:
			return nil, fmt.Errorf("policy: expected attribute name, got %q", tok.text)
		}
		entry, err := p.parseEntry(tok.text, depth)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
}

func (p *hclParser) parseEntry(key string, depth int) (hclEntry, error) {
	entry := hclEntry{key: key}
	for {
		tok, err := p.nextToken()
		if err != nil {
			return hclEntry{}, err
		}
		switch {
		case tok.kind == hclString:
			entry.labels = append(entry.labels, tok.text)
		case tok.kind == hclPunct && (tok.text == "=" || tok.text == ":"):
			if len(entry.labels) > 0 {
				return hclEntry{}, fmt.Errorf("policy: labeled attribute %q cannot be assigned", key)
			}
			entry.value, err = p.parseValue(depth + 1)
			return entry, err
		case tok.kind == hclPunct && tok.text == "{":
			entry.value, err = p.parseBody(false, depth+1)
			return entry, err
		default:
			return hclEntry{}, fmt.Errorf("policy: unexpected %q after %q", tok.text, key)
		}
	}
}

func (p *hclParser) parseValue(depth int) (any, error) {
	if depth > policyMaxNesting {
		return nil, fmt.Errorf("policy: nesting exceeds %d levels", policyMaxNesting)
	}
	tok, err := p.nextToken()
	if err != nil {
		return nil, err
	}
	switch {
	case tok.kind == hclString || tok.kind == hclNumber || tok.kind == hclIdent:
		return tok.text, nil
	case tok.kind == hclPunct && tok.text == "{":
		return p.parseBody(false, depth+1)
	case tok.kind == hclPunct && tok.text == "[":
		return p.parseList(depth + 1)
	default:
		return nil, fmt.Errorf("policy: expected a value, got %q", tok.text)
	}
}

func (p *hclParser) parseList(depth int) ([]any, error) {
	items := []any{}
	for {
		tok, err := p.peekToken()
		if err != nil {
			return nil, err
		}
		if tok.kind == hclPunct && tok.text == "]" {
			_, _ = p.nextToken()
			return items, nil
		}
		item, err := p.parseValue(depth)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
		sep, err := p.nextToken()
		if err != nil {
			return nil, err
		}
		switch {
		case sep.kind == hclPunct && sep.text == ",":
		case sep.kind == hclPunct && sep.text == "]":
			return items, nil
		default:
			return nil, fmt.Errorf("policy: expected , or ] in list, got %q", sep.text)
		}
	}
}

// hclToGeneric converts an ordered HCL value into the decoded-JSON shape
// (map[string]any, []any, string) so HCL and JSON policies share one rule
// extractor. Labeled blocks nest under their labels. A key repeated with
// object values (HCL1 repeated blocks such as two allowed_parameters blocks)
// accumulates into a []any of objects, which objectKeys merges, as Vault's
// HCL1 decoding does. A key repeated with a non-object value keeps HCL
// attribute semantics: the last value wins.
func hclToGeneric(value any) any {
	switch typed := value.(type) {
	case []hclEntry:
		out := make(map[string]any, len(typed))
		// accumulated marks keys whose []any value was built here from
		// repeated blocks, as distinct from a list literal in the source.
		accumulated := map[string]bool{}
		for _, entry := range typed {
			nested := hclToGeneric(entry.value)
			for i := len(entry.labels) - 1; i >= 0; i-- {
				nested = map[string]any{entry.labels[i]: nested}
			}
			object, isObject := nested.(map[string]any)
			existing, repeated := out[entry.key]
			switch {
			case isObject && accumulated[entry.key]:
				out[entry.key] = append(existing.([]any), object)
				continue
			case isObject && repeated:
				if prior, ok := existing.(map[string]any); ok {
					out[entry.key] = []any{prior, object}
					accumulated[entry.key] = true
					continue
				}
			}
			out[entry.key] = nested
			delete(accumulated, entry.key)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = hclToGeneric(item)
		}
		return out
	default:
		return typed
	}
}
