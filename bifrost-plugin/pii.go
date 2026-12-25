package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// PII / SPI masking, identical in effect to ai-gateway/app/prevent/pii.py. Go's RE2 has no
// lookaround, so the phone pattern anchors on word boundaries instead of (?<!\d)/(?!\d).

// Only free-text fields are masked; identifiers, hashes and amounts stay intact.
var textKeys = map[string]bool{
	"body": true, "remarks": true, "subject": true, "text": true, "message": true,
	"question": true, "title": true, "counterparty_name": true,
}

type piiPattern struct {
	kind        string
	re          *regexp.Regexp
	replacement string
}

var piiPatterns = []piiPattern{
	{"PAN", regexp.MustCompile(`\b[A-Z]{5}[0-9]{4}[A-Z]\b`), "[PAN-MASKED]"},
	{"AADHAAR", regexp.MustCompile(`\b[2-9]\d{3}\s\d{4}\s\d{4}\b`), "[AADHAAR-MASKED]"},
	{"PHONE", regexp.MustCompile(`(?:\+91[\s-]?)?\b[6-9]\d{4}[\s-]?\d{5}\b`), "[PHONE-MASKED]"},
	{"ACCOUNT", regexp.MustCompile(`(?i)\b(a/c|acct\.?|account(?:\s+no\.?)?)(\s*[:#]?\s*)\d{9,18}\b`), "${1}${2}[ACCOUNT-MASKED]"},
}

type maskCounts map[string]int

func (m maskCounts) add(o maskCounts) {
	for k, v := range o {
		m[k] += v
	}
}

func (m maskCounts) String() string {
	kinds := make([]string, 0, len(m))
	for k := range m {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	parts := make([]string, 0, len(kinds))
	for _, k := range kinds {
		parts = append(parts, fmt.Sprintf("%d %s", m[k], k))
	}
	return strings.Join(parts, ", ")
}

func maskText(s string) (string, maskCounts) {
	counts := maskCounts{}
	for _, p := range piiPatterns {
		if n := len(p.re.FindAllStringIndex(s, -1)); n > 0 {
			s = p.re.ReplaceAllString(s, p.replacement)
			counts[p.kind] += n
		}
	}
	return s, counts
}

func maskValue(v any, key string) (any, maskCounts) {
	counts := maskCounts{}
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			masked, c := maskValue(e, k)
			t[k] = masked
			counts.add(c)
		}
		return t, counts
	case []any:
		for i, e := range t {
			masked, c := maskValue(e, key)
			t[i] = masked
			counts.add(c)
		}
		return t, counts
	case string:
		if textKeys[key] {
			return maskText(t)
		}
	}
	return v, counts
}

// maskPayload masks a tool result or message body. JSON payloads are masked field by field
// (free-text fields only); anything else is treated as free text. The original bytes are
// returned untouched when nothing was masked.
func maskPayload(s string) (string, maskCounts) {
	trimmed := strings.TrimSpace(s)
	if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid([]byte(trimmed)) {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err == nil {
			masked, counts := maskValue(v, "")
			if len(counts) == 0 {
				return s, counts
			}
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(false)
			if err := enc.Encode(masked); err == nil {
				return strings.TrimRight(buf.String(), "\n"), counts
			}
		}
	}
	return maskText(s)
}
