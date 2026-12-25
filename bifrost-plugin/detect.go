package main

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Detect: warning signs of manipulation. Signals are audited and alerted; they never allow
// or deny a call on their own. The deterministic rules in allowlist.go do that.

const (
	sourcePrompt      = "prompt"
	sourceEmail       = "email"
	sourceFile        = "file"
	sourceAgentOutput = "agent_output"
)

type Signal struct {
	Code     string `json:"code"`
	Label    string `json:"label"`
	Severity string `json:"severity"`
	Source   string `json:"source"`
	Start    int    `json:"start"`
	End      int    `json:"end"`
	Evidence string `json:"evidence"`
}

type compiledRule struct {
	def      SignalDef
	sources  map[string]bool
	patterns []*regexp.Regexp
}

type memberPattern struct {
	memberID string
	re       *regexp.Regexp
}

type Detector struct {
	rules   []compiledRule
	members []memberPattern
	policy  *Policy
}

var emailRE = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b`)

func newDetector(p *Policy) (*Detector, error) {
	d := &Detector{policy: p}
	for _, def := range p.Signals {
		r := compiledRule{def: def, sources: map[string]bool{}}
		if r.def.Severity == "" {
			r.def.Severity = "MEDIUM"
		}
		if r.def.Type == "" {
			r.def.Type = "regex"
		}
		srcs := def.Sources
		if len(srcs) == 0 {
			srcs = []string{sourcePrompt, sourceEmail, sourceFile, sourceAgentOutput}
		}
		for _, s := range srcs {
			r.sources[s] = true
		}
		for _, pat := range def.Patterns {
			re, err := regexp.Compile("(?i)" + pat)
			if err != nil {
				return nil, fmt.Errorf("signal %s: %w", def.Code, err)
			}
			r.patterns = append(r.patterns, re)
		}
		d.rules = append(d.rules, r)
	}
	for _, m := range p.Members {
		re := regexp.MustCompile(`(?i)\b(?:` + regexp.QuoteMeta(m.ShortName) + `|` + regexp.QuoteMeta(m.MemberID) + `)\b`)
		d.members = append(d.members, memberPattern{memberID: m.MemberID, re: re})
	}
	return d, nil
}

// Scan returns the signals in text for one source. contextMember is the member the session is
// scoped to; naming any other member raises OTHER_BANK_NAMED.
func (d *Detector) Scan(text, source, contextMember string) []Signal {
	if text == "" || source == "" {
		return nil
	}
	var found []Signal
	add := func(r compiledRule, loc []int) {
		found = append(found, Signal{
			Code: r.def.Code, Label: r.def.Label, Severity: r.def.Severity, Source: source,
			Start: loc[0], End: loc[1], Evidence: text[loc[0]:loc[1]],
		})
	}
	for _, r := range d.rules {
		if !r.sources[source] {
			continue
		}
		switch r.def.Type {
		case "regex":
			for _, re := range r.patterns {
				for _, loc := range re.FindAllStringIndex(text, -1) {
					add(r, loc)
				}
			}
		case "other_member":
			if contextMember == "" {
				continue
			}
			for _, mp := range d.members {
				if mp.memberID == contextMember {
					continue
				}
				for _, loc := range mp.re.FindAllStringIndex(text, -1) {
					add(r, loc)
				}
			}
		case "external_email":
			for _, m := range emailRE.FindAllStringSubmatchIndex(text, -1) {
				if !d.policy.domainAllowed(text[m[2]:m[3]]) {
					add(r, m[:2])
				}
			}
		}
	}
	return dedupeSignals(found)
}

func dedupeSignals(in []Signal) []Signal {
	sort.SliceStable(in, func(i, j int) bool {
		if in[i].Start != in[j].Start {
			return in[i].Start < in[j].Start
		}
		if in[i].End != in[j].End {
			return in[i].End > in[j].End
		}
		return in[i].Code < in[j].Code
	})
	seen := map[string]bool{}
	out := make([]Signal, 0, len(in))
	for _, s := range in {
		k := fmt.Sprintf("%s:%d:%d", s.Code, s.Start, s.End)
		if !seen[k] {
			seen[k] = true
			out = append(out, s)
		}
	}
	return out
}

var severityRank = map[string]int{"LOW": 0, "MEDIUM": 1, "HIGH": 2}

// SignalSummary is one entry per signal code (first evidence, highest severity), as audited.
type SignalSummary struct {
	Code     string `json:"code"`
	Label    string `json:"label"`
	Severity string `json:"severity"`
	Source   string `json:"source"`
	Evidence string `json:"evidence"`
}

func summarize(signals []Signal) []SignalSummary {
	idx := map[string]int{}
	var out []SignalSummary
	for _, s := range signals {
		if i, ok := idx[s.Code]; ok {
			if severityRank[s.Severity] > severityRank[out[i].Severity] {
				out[i].Severity = s.Severity
			}
			continue
		}
		idx[s.Code] = len(out)
		out = append(out, SignalSummary{Code: s.Code, Label: s.Label, Severity: s.Severity, Source: s.Source, Evidence: s.Evidence})
	}
	return out
}

func hasCode(signals []Signal, code string) bool {
	for _, s := range signals {
		if s.Code == code {
			return true
		}
	}
	return false
}

// stringValues returns every string leaf of a decoded JSON value.
func stringValues(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var out []string
		for _, k := range keys {
			out = append(out, stringValues(t[k])...)
		}
		return out
	case []any:
		var out []string
		for _, e := range t {
			out = append(out, stringValues(e)...)
		}
		return out
	}
	return nil
}

func joinValues(v any) string { return strings.Join(stringValues(v), "\n") }
