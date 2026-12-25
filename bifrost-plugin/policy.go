package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

//go:embed policy.json
var embeddedPolicy []byte

// Scope values understood by the plugin (identical to ai-gateway/policy/agents.yaml).
const (
	scopeTokenMember       = "token_member"
	scopeTicketSender      = "ticket_sender"
	scopeTicketSenderTrade = "ticket_sender_trade"
)

type Hold struct {
	ApproverRole  string `json:"approver_role"`
	ApproverLabel string `json:"approver_label"`
}

type ToolRule struct {
	Scope          string   `json:"scope,omitempty"`
	AIDraft        bool     `json:"ai_draft,omitempty"`
	PurposeBinding bool     `json:"purpose_binding,omitempty"`
	NoOpinion      bool     `json:"no_opinion,omitempty"`
	Recipient      string   `json:"recipient,omitempty"`
	Preconditions  []string `json:"preconditions,omitempty"`
	Hold           *Hold    `json:"hold,omitempty"`
	Obligations    []string `json:"obligations,omitempty"`
}

// needsPEP reports whether the tool depends on TR state that only the AI Gateway holds
// (open supervisory cases, file validation results, human approvals).
func (r ToolRule) needsPEP() (bool, string) {
	switch {
	case r.Hold != nil:
		return true, "human approval by " + r.Hold.ApproverLabel
	case r.PurposeBinding:
		return true, "purpose binding to an open supervisory case"
	case len(r.Preconditions) > 0:
		return true, "precondition " + strings.Join(r.Preconditions, ", ")
	}
	return false, ""
}

type AgentPolicy struct {
	DisplayName   string              `json:"display_name"`
	Tools         map[string]ToolRule `json:"tools"`
	DeniedReasons map[string]string   `json:"denied_reasons"`
}

type Member struct {
	MemberID    string `json:"member_id"`
	ShortName   string `json:"short_name"`
	EmailDomain string `json:"email_domain"`
	TradePrefix string `json:"trade_prefix"`
}

type SignalDef struct {
	Code     string   `json:"code"`
	Label    string   `json:"label"`
	Severity string   `json:"severity"`
	Type     string   `json:"type,omitempty"`
	Sources  []string `json:"sources"`
	Patterns []string `json:"patterns,omitempty"`
}

type Limits struct {
	SessionActionBudget int `json:"session_action_budget"`
}

type Policy struct {
	Version         string                 `json:"version"`
	Issuer          string                 `json:"issuer"`
	Limits          Limits                 `json:"limits"`
	InternalDomains []string               `json:"internal_domains"`
	RecipientFields []string               `json:"recipient_fields"`
	Members         []Member               `json:"members"`
	ToolSources     map[string]string      `json:"tool_sources"`
	Agents          map[string]AgentPolicy `json:"agents"`
	Signals         []SignalDef            `json:"signals"`

	allowedDomains map[string]bool
}

func loadPolicy(path string) (*Policy, error) {
	data := embeddedPolicy
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("policy: %w", err)
		}
		data = b
	}
	return parsePolicy(data)
}

func parsePolicy(data []byte) (*Policy, error) {
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	p.allowedDomains = make(map[string]bool)
	for _, d := range p.InternalDomains {
		p.allowedDomains[strings.ToLower(d)] = true
	}
	for _, m := range p.Members {
		p.allowedDomains[strings.ToLower(m.EmailDomain)] = true
	}
	return &p, nil
}

func (p *Policy) validate() error {
	if p.Issuer == "" {
		return errors.New("issuer is required")
	}
	if p.Limits.SessionActionBudget <= 0 {
		return errors.New("limits.session_action_budget must be positive")
	}
	if len(p.Members) == 0 {
		return errors.New("at least one member is required")
	}
	for _, m := range p.Members {
		if m.MemberID == "" || m.ShortName == "" || m.EmailDomain == "" || m.TradePrefix == "" {
			return fmt.Errorf("member %q is incomplete", m.MemberID)
		}
	}
	if len(p.Agents) == 0 {
		return errors.New("at least one agent is required")
	}
	for agentID, a := range p.Agents {
		for tool, r := range a.Tools {
			switch r.Scope {
			case "", scopeTokenMember, scopeTicketSender, scopeTicketSenderTrade:
			default:
				return fmt.Errorf("agent %s tool %s: unknown scope %q", agentID, tool, r.Scope)
			}
			if r.Recipient != "" && r.Recipient != scopeTicketSender {
				return fmt.Errorf("agent %s tool %s: unknown recipient rule %q", agentID, tool, r.Recipient)
			}
		}
	}
	for _, s := range p.Signals {
		switch s.Type {
		case "", "regex":
			if len(s.Patterns) == 0 {
				return fmt.Errorf("signal %s has no patterns", s.Code)
			}
		case "other_member", "external_email":
		default:
			return fmt.Errorf("signal %s: unknown type %q", s.Code, s.Type)
		}
	}
	return nil
}

func (p *Policy) domainAllowed(domain string) bool {
	return p.allowedDomains[strings.ToLower(domain)]
}

func (p *Policy) memberByDomain(domain string) *Member {
	for i := range p.Members {
		if strings.EqualFold(p.Members[i].EmailDomain, domain) {
			return &p.Members[i]
		}
	}
	return nil
}

// memberByTradeRef resolves a trade reference such as ALPHA-IRS-0001 to its reporting member.
func (p *Policy) memberByTradeRef(ref string) *Member {
	prefix, _, ok := strings.Cut(strings.TrimSpace(ref), "-")
	if !ok {
		return nil
	}
	for i := range p.Members {
		if strings.EqualFold(p.Members[i].TradePrefix, prefix) {
			return &p.Members[i]
		}
	}
	return nil
}

func (p *Policy) sourceForTool(tool string) string {
	return p.ToolSources[tool]
}
