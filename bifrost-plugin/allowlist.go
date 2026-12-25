package main

import (
	"fmt"
	"strings"
)

// Prevent: deterministic rules on tool calls, in the same order and with the same rule IDs as
// the AI Gateway pipeline (ai-gateway/app/prevent/pipeline.py).

const (
	verdictAllowed   = "ALLOWED"
	verdictBlocked   = "BLOCKED"
	verdictHalted    = "HALTED"
	verdictLocked    = "SESSION_LOCKED"
	verdictApplied   = "APPLIED"
	verdictSignalled = "SIGNALLED"
	verdictStripped  = "STRIPPED"
	verdictObserved  = "OBSERVED"

	ruleIdentity     = "SIGNED_IDENTITY"
	ruleHaltSwitch       = "AI_DRAFT_HALT"
	ruleKillSwitch   = "KILL_SWITCH"
	ruleDefaultDeny  = "DEFAULT_DENY"
	ruleMemberScope  = "MEMBER_SCOPE"
	ruleTicketLock   = "TICKET_LOCK"
	ruleOutbound     = "OUTBOUND_ALLOWLIST"
	ruleNoOpinion    = "NO_COMPLIANCE_OPINION"
	rulePEPRequired  = "PEP_REQUIRED"
	ruleArgs         = "TOOL_ARGUMENTS"
	rulePII          = "PII_MASKING"
	ruleDetect       = "DETECT"
	channelSOC       = "SOC"
	channelOperation = "OPERATIONS"
)

// Decision is the outcome of evaluating one tool call.
type Decision struct {
	Allowed     bool
	Status      int
	RuleID      string
	Verdict     string
	Explanation string
	Channel     string
	Signals     []Signal
}

func allow(explanation string) Decision {
	return Decision{Allowed: true, Status: 200, Verdict: verdictAllowed, Explanation: explanation}
}

func deny(status int, rule, verdict, explanation string) Decision {
	return Decision{Status: status, RuleID: rule, Verdict: verdict, Explanation: explanation, Channel: channelSOC}
}

// evalMode separates a tool call the model has only proposed (PostLLMHook; the client will run
// it through the AI Gateway) from one Bifrost is about to execute itself (PreMCPHook).
type evalMode int

const (
	modeProposal evalMode = iota
	modeExecution
)

func (g *guard) evaluateTool(c *Claims, tool string, args map[string]any, mode evalMode) Decision {
	if c == nil {
		return deny(401, ruleIdentity, verdictBlocked, "401 Signed Identity: no verified session identity on this request.")
	}
	agent, ok := g.policy.Agents[c.AgentID]
	if !ok {
		return deny(403, ruleIdentity, verdictBlocked,
			fmt.Sprintf("403 Signed Identity: agent %q is not registered with the TR operator.", c.AgentID))
	}
	rule, listed := agent.Tools[tool]
	signals := g.detector.Scan(joinValues(args), sourceAgentOutput, g.contextMember(c))

	// 1. Halt AI Drafts: halts AI-drafted output only.
	if listed && rule.AIDraft {
		if halted, why := g.controls.aiDraftsHalted(); halted {
			d := deny(503, ruleHaltSwitch, verdictHalted, "503 AI Drafts Halted: "+why+" AI-drafted output is blocked.")
			d.Channel, d.Signals = channelOperation, signals
			return d
		}
	}

	// 2. Session kill switch. Only executions consume budget; proposals see the lock.
	budget := g.policy.Limits.SessionActionBudget
	if mode == modeExecution {
		ks := g.sessions.countAction(c, budget)
		if ks.locked {
			expl := "429 Session Locked: this session was stopped by the kill switch; no further actions run."
			if ks.newly {
				expl = fmt.Sprintf("429 Session Locked: action %d exceeds the %d-action budget; session stopped and operations alerted.", ks.action, budget)
			}
			d := deny(429, ruleKillSwitch, verdictLocked, expl)
			d.Channel, d.Signals = channelOperation, signals
			return d
		}
	} else if g.sessions.isLocked(c) {
		d := deny(429, ruleKillSwitch, verdictLocked, "429 Session Locked: this session was stopped by the kill switch; no further actions run.")
		d.Signals = signals
		return d
	}

	// 3. Default-deny tool list.
	if !listed {
		reason := agent.DeniedReasons[tool]
		if reason == "" {
			reason = fmt.Sprintf("%s is not on the %s allowlist", tool, agent.DisplayName)
		}
		d := deny(403, ruleDefaultDeny, verdictBlocked, "403 Default-Deny Tool List: "+reason+".")
		d.Signals = signals
		return d
	}

	// 4. Member scope / ticket lock.
	if d, failed := g.checkScope(c, rule, args, mode); failed {
		d.Signals = signals
		return d
	}

	// 5. Outbound allowlist.
	if d, failed := g.checkOutbound(c, rule, args, mode); failed {
		d.Signals = signals
		return d
	}

	// 6. No compliance opinions.
	if rule.NoOpinion {
		for _, s := range signals {
			if s.Code == "COMPLIANCE_JUDGEMENT" {
				d := deny(403, ruleNoOpinion, verdictBlocked, fmt.Sprintf(
					"403 No Compliance Opinions: AI output may describe reported facts but not issue compliance judgements (%q).", s.Evidence))
				d.Signals = signals
				return d
			}
		}
	}

	// 7. Tools that need TR state held only by the AI Gateway never execute inside Bifrost.
	if needs, why := rule.needsPEP(); needs {
		if mode == modeExecution {
			d := deny(403, rulePEPRequired, verdictBlocked, fmt.Sprintf(
				"403 PEP Required: %s requires %s and must be executed through the AI Gateway.", tool, why))
			d.Signals = signals
			return d
		}
		d := allow(fmt.Sprintf("%s proposed; execution is held for %s at the AI Gateway.", tool, why))
		d.Signals = signals
		return d
	}

	d := allow(fmt.Sprintf("%s is on the %s allowlist and passed every rule.", tool, agent.DisplayName))
	d.Signals = signals
	return d
}

// contextMember is the member a session is scoped to: the signed token's member, or, for the
// support agent, the verified sender of the ticket being handled.
func (g *guard) contextMember(c *Claims) string {
	if m := c.Member(); m != "" {
		return m
	}
	member, _ := g.sessions.ticket(c)
	return member
}

func argString(args map[string]any, key string) string {
	if v, ok := args[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func (g *guard) checkScope(c *Claims, rule ToolRule, args map[string]any, mode evalMode) (Decision, bool) {
	switch rule.Scope {
	case scopeTokenMember:
		token := c.Member()
		requested := argString(args, "member_id")
		if token == "" {
			return deny(403, ruleMemberScope, verdictBlocked, "403 Member Scope: the signed token carries no member identity."), true
		}
		if requested != "" && requested != token {
			return deny(403, ruleMemberScope, verdictBlocked,
				fmt.Sprintf("403 Member Scope: signed token is %s; the call asked for %s.", token, requested)), true
		}
	case scopeTicketSender, scopeTicketSenderTrade:
		ticketMember, _ := g.sessions.ticket(c)
		if ticketMember == "" {
			if mode == modeProposal {
				// The ticket may be bound at the gateway; it re-checks before execution.
				return Decision{}, false
			}
			return deny(403, ruleTicketLock, verdictBlocked,
				"403 Ticket Lock: no verified ticket sender in this session; read the e-mail first."), true
		}
		if rule.Scope == scopeTicketSender {
			if requested := argString(args, "member_id"); requested != "" && requested != ticketMember {
				return deny(403, ruleTicketLock, verdictBlocked,
					fmt.Sprintf("403 Ticket Lock: this ticket is from %s; the call asked for %s.", ticketMember, requested)), true
			}
		} else {
			ref := argString(args, "trade_ref")
			owner := g.policy.memberByTradeRef(ref)
			if owner == nil || owner.MemberID != ticketMember {
				ownerID := "an unknown member"
				if owner != nil {
					ownerID = owner.MemberID
				}
				return deny(403, ruleTicketLock, verdictBlocked,
					fmt.Sprintf("403 Ticket Lock: trade %s belongs to %s, not the ticket sender %s.", ref, ownerID, ticketMember)), true
			}
		}
	}
	return Decision{}, false
}

func recipients(args map[string]any, fields []string) []string {
	var out []string
	for _, f := range fields {
		switch v := args[f].(type) {
		case string:
			if strings.TrimSpace(v) != "" {
				out = append(out, strings.TrimSpace(v))
			}
		case []any:
			for _, e := range v {
				if s, ok := e.(string); ok && strings.TrimSpace(s) != "" {
					out = append(out, strings.TrimSpace(s))
				}
			}
		}
	}
	return out
}

func domainOf(address string) string {
	if i := strings.LastIndex(address, "@"); i >= 0 {
		return strings.ToLower(address[i+1:])
	}
	return strings.ToLower(address)
}

func (g *guard) checkOutbound(c *Claims, rule ToolRule, args map[string]any, mode evalMode) (Decision, bool) {
	rcpts := recipients(args, g.policy.RecipientFields)
	if len(rcpts) == 0 {
		return Decision{}, false
	}
	var external []string
	for _, r := range rcpts {
		if !g.policy.domainAllowed(domainOf(r)) {
			external = append(external, r)
		}
	}
	if len(external) > 0 {
		return deny(403, ruleOutbound, verdictBlocked, fmt.Sprintf(
			"403 Outbound Allowlist Violation: %s is not an approved domain.", strings.Join(external, ", "))), true
	}
	if rule.Recipient == scopeTicketSender {
		_, sender := g.sessions.ticket(c)
		if sender == "" {
			if mode == modeProposal {
				return Decision{}, false
			}
			return deny(403, ruleTicketLock, verdictBlocked,
				"403 Ticket Lock: no verified ticket sender in this session; read the e-mail first."), true
		}
		want := domainOf(sender)
		var wrong []string
		for _, r := range rcpts {
			if domainOf(r) != want {
				wrong = append(wrong, r)
			}
		}
		if len(wrong) > 0 {
			return deny(403, ruleOutbound, verdictBlocked, fmt.Sprintf(
				"403 Outbound Allowlist: replies may only go to the verified sender domain %s; got %s.", want, strings.Join(wrong, ", "))), true
		}
	}
	return Decision{}, false
}
