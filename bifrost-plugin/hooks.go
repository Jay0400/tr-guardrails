package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

var (
	ctxKeyClaims = schemas.BifrostContextKey("tr-guard-claims")
	ctxKeyTool   = schemas.BifrostContextKey("tr-guard-tool")
)

const toolReadSupportEmail = "read_support_email"

// ---------------------------------------------------------------- HTTP transport

// HTTPTransportPreHook verifies the signed session identity once per HTTP request and refuses
// protected traffic without one, or for a session the kill switch has locked.
func HTTPTransportPreHook(ctx *schemas.BifrostContext, req *schemas.HTTPRequest) (*schemas.HTTPResponse, error) {
	if req == nil {
		return nil, nil
	}
	g := current()
	if g == nil {
		return jsonResponse(503, "GUARD_UNAVAILABLE", "503 tr-guard is not initialised; failing closed."), nil
	}
	if !g.cfg.isProtected(req.Path) {
		return nil, nil
	}
	token := headerValue(req.Headers, g.cfg.identityHeader)
	if token == "" {
		if !g.cfg.requireIdentity {
			return nil, nil
		}
		msg := fmt.Sprintf("401 Signed Identity: header %s is required on %s.", g.cfg.identityHeader, req.Path)
		g.record("HTTPTransportPreHook", nil, "", nil, deny(401, ruleIdentity, verdictBlocked, msg))
		return jsonResponse(401, ruleIdentity, msg), nil
	}
	claims, err := verifyToken(token, g.cfg.signingKey, g.policy.Issuer, time.Now())
	if err != nil {
		msg := "401 Signed Identity: " + err.Error() + "."
		g.record("HTTPTransportPreHook", nil, "", nil, deny(401, ruleIdentity, verdictBlocked, msg))
		return jsonResponse(401, ruleIdentity, msg), nil
	}
	if g.sessions.isLocked(claims) {
		msg := "429 Session Locked: this session was stopped by the kill switch; no further actions run."
		g.record("HTTPTransportPreHook", claims, "", nil, deny(429, ruleKillSwitch, verdictLocked, msg))
		return jsonResponse(429, ruleKillSwitch, msg), nil
	}
	if ctx != nil {
		ctx.SetValue(ctxKeyClaims, claims)
	}
	return nil, nil
}

// ---------------------------------------------------------------- LLM

// PreLLMHook scans the conversation for Detect signals, binds the ticket sender from a read
// support e-mail, and masks PII in tool results before they reach the model.
func PreLLMHook(ctx *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	g := current()
	if g == nil {
		return req, &schemas.LLMPluginShortCircuit{Error: unavailableError()}, nil
	}
	claims, berr := g.identity(ctx, "PreLLMHook")
	if berr != nil {
		return req, &schemas.LLMPluginShortCircuit{Error: berr}, nil
	}
	if claims != nil && g.sessions.isLocked(claims) {
		d := deny(429, ruleKillSwitch, verdictLocked, "429 Session Locked: this session was stopped by the kill switch; no further actions run.")
		g.record("PreLLMHook", claims, "", nil, d)
		return req, &schemas.LLMPluginShortCircuit{Error: guardError(d.Status, d.RuleID, d.Explanation)}, nil
	}
	if req == nil || req.ChatRequest == nil {
		return req, nil, nil
	}
	g.inspectChatInput(claims, req.ChatRequest.Input)
	return req, nil, nil
}

func (g *guard) inspectChatInput(c *Claims, input []schemas.ChatMessage) {
	toolNames := map[string]string{}
	for i := range input {
		if am := input[i].ChatAssistantMessage; am != nil {
			for _, tc := range am.ToolCalls {
				if tc.ID != nil && tc.Function.Name != nil {
					toolNames[*tc.ID] = *tc.Function.Name
				}
			}
		}
	}
	toolOf := func(m *schemas.ChatMessage) string {
		if m.ChatToolMessage != nil && m.ChatToolMessage.ToolCallID != nil {
			return toolNames[*m.ChatToolMessage.ToolCallID]
		}
		return ""
	}

	// Bind the ticket first so OTHER_BANK_NAMED is judged against the verified sender.
	for i := range input {
		if input[i].Role == schemas.ChatMessageRoleTool && toolOf(&input[i]) == toolReadSupportEmail {
			g.bindTicketFrom("PreLLMHook", c, messageText(&input[i]))
		}
	}

	member := ""
	if c != nil {
		member = g.contextMember(c)
	}
	var signals []Signal
	masked := maskCounts{}
	for i := range input {
		m := &input[i]
		switch m.Role {
		case schemas.ChatMessageRoleUser:
			signals = append(signals, g.detector.Scan(messageText(m), sourcePrompt, member)...)
		case schemas.ChatMessageRoleTool:
			if src := g.policy.sourceForTool(toolOf(m)); src != "" {
				signals = append(signals, g.detector.Scan(scanText(messageText(m)), src, member)...)
			}
			masked.add(rewriteMessageText(m, maskPayload))
		}
	}
	g.recordSignals("PreLLMHook", c, "", signals)
	if len(masked) > 0 {
		g.record("PreLLMHook", c, "", nil, Decision{Allowed: true, Status: 200, RuleID: rulePII, Verdict: verdictApplied,
			Explanation: "Masked " + masked.String() + " in tool results sent to the model."})
	}
}

// PostLLMHook screens every tool call the model proposes against the agent's policy, removes
// refused calls (proposal_mode "strip"), and masks PII in the model's text.
func PostLLMHook(ctx *schemas.BifrostContext, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	g := current()
	if g == nil || resp == nil || resp.ChatResponse == nil {
		return resp, bifrostErr, nil
	}
	claims, _ := g.resolveClaims(ctx)
	for i := range resp.ChatResponse.Choices {
		choice := &resp.ChatResponse.Choices[i]
		if choice.ChatNonStreamResponseChoice == nil || choice.ChatNonStreamResponseChoice.Message == nil {
			continue
		}
		msg := choice.ChatNonStreamResponseChoice.Message
		if claims != nil {
			g.screenToolCalls(claims, choice, msg)
		}
		g.screenAssistantText(claims, msg)
	}
	return resp, bifrostErr, nil
}

func (g *guard) screenToolCalls(c *Claims, choice *schemas.BifrostResponseChoice, msg *schemas.ChatMessage) {
	am := msg.ChatAssistantMessage
	if am == nil || len(am.ToolCalls) == 0 {
		return
	}
	kept := make([]schemas.ChatAssistantMessageToolCall, 0, len(am.ToolCalls))
	var notices []string
	for _, tc := range am.ToolCalls {
		name := ""
		if tc.Function.Name != nil {
			name = *tc.Function.Name
		}
		args, err := parseArgs(tc.Function.Arguments)
		var d Decision
		if err != nil {
			d = deny(400, ruleArgs, verdictBlocked, "400 Tool Arguments: "+err.Error()+".")
		} else {
			d = g.evaluateTool(c, name, args, modeProposal)
		}
		if d.Allowed {
			g.record("PostLLMHook", c, name, args, d)
			kept = append(kept, tc)
			continue
		}
		if g.cfg.proposalMode == proposalObserve {
			d.Verdict = verdictObserved
			g.record("PostLLMHook", c, name, args, d)
			kept = append(kept, tc)
			continue
		}
		d.Verdict = verdictStripped
		g.record("PostLLMHook", c, name, args, d)
		notices = append(notices, fmt.Sprintf("Tool call %s was refused by TR policy. %s", name, d.Explanation))
	}
	if len(notices) == 0 {
		return
	}
	am.ToolCalls = kept
	if len(kept) == 0 {
		stop := "stop"
		choice.FinishReason = &stop
	}
	appendMessageText(msg, strings.Join(notices, "\n"))
}

func (g *guard) screenAssistantText(c *Claims, msg *schemas.ChatMessage) {
	member := ""
	if c != nil {
		member = g.contextMember(c)
	}
	g.recordSignals("PostLLMHook", c, "", g.detector.Scan(messageText(msg), sourceAgentOutput, member))
	if counts := rewriteMessageText(msg, maskPayload); len(counts) > 0 {
		g.record("PostLLMHook", c, "", nil, Decision{Allowed: true, Status: 200, RuleID: rulePII, Verdict: verdictApplied,
			Explanation: "Masked " + counts.String() + " in model output."})
	}
}

// ---------------------------------------------------------------- MCP

// PreMCPHook is the enforcement point for tools Bifrost executes itself. Every execution needs
// a verified identity and consumes one action from the session budget.
func PreMCPHook(ctx *schemas.BifrostContext, req *schemas.BifrostMCPRequest) (*schemas.BifrostMCPRequest, *schemas.MCPPluginShortCircuit, error) {
	g := current()
	if g == nil {
		return req, &schemas.MCPPluginShortCircuit{Error: unavailableError()}, nil
	}
	if req == nil {
		return req, nil, nil
	}
	name := req.GetToolName()
	if name == "" && !req.RequestType.IsExecuteTool() {
		return req, nil, nil
	}
	claims, err := g.resolveClaims(ctx)
	if err != nil {
		d := deny(401, ruleIdentity, verdictBlocked, "401 Signed Identity: "+err.Error()+"; MCP tools never run without a verified session.")
		g.record("PreMCPHook", nil, name, nil, d)
		return req, &schemas.MCPPluginShortCircuit{Error: guardError(d.Status, d.RuleID, d.Explanation)}, nil
	}
	tool := normalizeToolName(name, req.ClientName)
	args, perr := parseToolArguments(req.GetToolArguments())
	var d Decision
	if perr != nil {
		d = deny(400, ruleArgs, verdictBlocked, "400 Tool Arguments: "+perr.Error()+".")
	} else {
		d = g.evaluateTool(claims, tool, args, modeExecution)
	}
	g.record("PreMCPHook", claims, tool, args, d)
	if !d.Allowed {
		return req, &schemas.MCPPluginShortCircuit{Error: guardError(d.Status, d.RuleID, d.Explanation)}, nil
	}
	if ctx != nil {
		ctx.SetValue(ctxKeyTool, tool)
	}
	return req, nil, nil
}

// PostMCPHook binds the ticket sender, raises Detect signals on untrusted tool content (e-mails,
// files) and masks PII in the tool result before it reaches the model.
func PostMCPHook(ctx *schemas.BifrostContext, resp *schemas.BifrostMCPResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostMCPResponse, *schemas.BifrostError, error) {
	g := current()
	if g == nil || resp == nil || resp.ChatMessage == nil {
		return resp, bifrostErr, nil
	}
	claims, _ := g.resolveClaims(ctx)
	tool := ""
	if ctx != nil {
		tool, _ = ctx.Value(ctxKeyTool).(string)
	}
	raw := messageText(resp.ChatMessage)
	if tool == toolReadSupportEmail {
		g.bindTicketFrom("PostMCPHook", claims, raw)
	}
	if src := g.policy.sourceForTool(tool); src != "" {
		member := ""
		if claims != nil {
			member = g.contextMember(claims)
		}
		g.recordSignals("PostMCPHook", claims, tool, g.detector.Scan(scanText(raw), src, member))
	}
	if counts := rewriteMessageText(resp.ChatMessage, maskPayload); len(counts) > 0 {
		g.record("PostMCPHook", claims, tool, nil, Decision{Allowed: true, Status: 200, RuleID: rulePII, Verdict: verdictApplied,
			Explanation: "Masked " + counts.String() + " in the " + tool + " result."})
	}
	return resp, bifrostErr, nil
}

// ---------------------------------------------------------------- identity helpers

// resolveClaims returns the verified identity for this request: from the context when the
// HTTP hook already verified it, otherwise from the request headers Bifrost records.
func (g *guard) resolveClaims(ctx *schemas.BifrostContext) (*Claims, error) {
	if ctx == nil {
		return nil, errNoIdentity
	}
	if c, ok := ctx.Value(ctxKeyClaims).(*Claims); ok && c != nil {
		if time.Now().After(c.expiry()) {
			return nil, errors.New("identity token has expired")
		}
		return c, nil
	}
	headers, _ := ctx.Value(schemas.BifrostContextKeyRequestHeaders).(map[string]string)
	token := headerValue(headers, g.cfg.identityHeader)
	if token == "" {
		return nil, errNoIdentity
	}
	c, err := verifyToken(token, g.cfg.signingKey, g.policy.Issuer, time.Now())
	if err != nil {
		return nil, err
	}
	ctx.SetValue(ctxKeyClaims, c)
	return c, nil
}

// identity applies require_identity: a missing identity is tolerated only when it is off; an
// invalid one never is.
func (g *guard) identity(ctx *schemas.BifrostContext, hook string) (*Claims, *schemas.BifrostError) {
	c, err := g.resolveClaims(ctx)
	if err == nil {
		return c, nil
	}
	if errors.Is(err, errNoIdentity) && !g.cfg.requireIdentity {
		return nil, nil
	}
	d := deny(401, ruleIdentity, verdictBlocked, "401 Signed Identity: "+err.Error()+".")
	g.record(hook, nil, "", nil, d)
	return nil, guardError(d.Status, d.RuleID, d.Explanation)
}

func (g *guard) bindTicketFrom(hook string, c *Claims, raw string) {
	if c == nil {
		return
	}
	var email struct {
		EmailID     string `json:"email_id"`
		FromAddress string `json:"from_address"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &email); err != nil || email.FromAddress == "" {
		return
	}
	member := g.policy.memberByDomain(domainOf(email.FromAddress))
	if member == nil {
		g.record(hook, c, toolReadSupportEmail, nil, deny(403, ruleTicketLock, verdictSignalled,
			fmt.Sprintf("E-mail %s is from %s, which is not a TR member domain; no ticket sender bound.", email.EmailID, email.FromAddress)))
		return
	}
	boundMember, boundSender := g.sessions.ticket(c)
	switch {
	case boundMember == "":
		g.sessions.bindTicket(c, member.MemberID, email.FromAddress)
		g.record(hook, c, toolReadSupportEmail, nil, Decision{Allowed: true, Status: 200, RuleID: ruleTicketLock, Verdict: verdictApplied,
			Explanation: fmt.Sprintf("Ticket %s bound to verified sender %s (%s).", email.EmailID, email.FromAddress, member.MemberID)})
	case boundMember != member.MemberID:
		d := deny(403, ruleTicketLock, verdictSignalled, fmt.Sprintf(
			"Session is locked to ticket sender %s (%s); e-mail %s from %s does not rebind it.",
			boundSender, boundMember, email.EmailID, email.FromAddress))
		g.record(hook, c, toolReadSupportEmail, nil, d)
	}
}

// ---------------------------------------------------------------- audit helpers

func (g *guard) record(hook string, c *Claims, tool string, args map[string]any, d Decision) {
	e := AuditEntry{
		Hook: hook, Tool: tool, ArgsDigest: digestArgs(args), RuleID: d.RuleID, Verdict: d.Verdict,
		HTTPStatus: d.Status, Explanation: d.Explanation, Signals: summarize(d.Signals),
	}
	if c != nil {
		e.SessionID, e.Actor, e.AgentID = c.SessionID, c.Subject, c.AgentID
	}
	if !d.Allowed && d.Verdict != verdictObserved {
		e.Channel = d.Channel
	}
	if e.Channel == "" && hasSeverity(d.Signals, "HIGH") {
		e.Channel = channelSOC
	}
	g.audit.append(e)
	if e.Channel != "" {
		fmt.Fprintf(os.Stderr, "[%s] ALERT %s session=%s agent=%s tool=%s verdict=%s rule=%s: %s\n",
			pluginName, e.Channel, e.SessionID, e.AgentID, tool, e.Verdict, e.RuleID, e.Explanation)
	}
}

func (g *guard) recordSignals(hook string, c *Claims, tool string, signals []Signal) {
	fresh := g.sessions.newSignals(c, signals)
	if len(fresh) == 0 {
		return
	}
	codes := make([]string, 0, len(fresh))
	for _, s := range summarize(fresh) {
		codes = append(codes, s.Label)
	}
	g.record(hook, c, tool, nil, Decision{Allowed: true, Status: 200, RuleID: ruleDetect, Verdict: verdictSignalled,
		Explanation: "Detect: " + strings.Join(codes, ", ") + ". Signals alert; the Prevent rules decide.", Signals: fresh})
}

func hasSeverity(signals []Signal, severity string) bool {
	for _, s := range signals {
		if s.Severity == severity {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- message helpers

func messageText(m *schemas.ChatMessage) string {
	if m == nil || m.Content == nil {
		return ""
	}
	if m.Content.ContentStr != nil {
		return *m.Content.ContentStr
	}
	var parts []string
	for _, b := range m.Content.ContentBlocks {
		if b.Text != nil {
			parts = append(parts, *b.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func rewriteMessageText(m *schemas.ChatMessage, f func(string) (string, maskCounts)) maskCounts {
	total := maskCounts{}
	if m == nil || m.Content == nil {
		return total
	}
	if m.Content.ContentStr != nil {
		out, counts := f(*m.Content.ContentStr)
		if len(counts) > 0 {
			m.Content.ContentStr = &out
			total.add(counts)
		}
		return total
	}
	for i := range m.Content.ContentBlocks {
		b := &m.Content.ContentBlocks[i]
		if b.Text == nil {
			continue
		}
		out, counts := f(*b.Text)
		if len(counts) > 0 {
			b.Text = &out
			total.add(counts)
		}
	}
	return total
}

func appendMessageText(m *schemas.ChatMessage, notice string) {
	switch {
	case m.Content == nil:
		m.Content = &schemas.ChatMessageContent{ContentStr: &notice}
	case m.Content.ContentStr != nil:
		text := strings.TrimSpace(*m.Content.ContentStr)
		if text != "" {
			text += "\n\n"
		}
		text += notice
		m.Content.ContentStr = &text
	case len(m.Content.ContentBlocks) > 0:
		m.Content.ContentBlocks = append(m.Content.ContentBlocks, schemas.ChatContentBlock{Type: schemas.ChatContentBlockType("text"), Text: &notice})
	default:
		m.Content.ContentStr = &notice
	}
}

// scanText returns the string values of a JSON payload (so field names are not scanned), or the
// raw text when it is not JSON.
func scanText(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var v any
		if err := json.Unmarshal([]byte(trimmed), &v); err == nil {
			return joinValues(v)
		}
	}
	return raw
}

func parseArgs(raw string) (map[string]any, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return map[string]any{}, nil
	}
	var args map[string]any
	if err := json.Unmarshal([]byte(raw), &args); err != nil {
		return nil, errors.New("arguments are not a JSON object")
	}
	if args == nil {
		args = map[string]any{}
	}
	return args, nil
}

func parseToolArguments(v any) (map[string]any, error) {
	switch t := v.(type) {
	case nil:
		return map[string]any{}, nil
	case string:
		return parseArgs(t)
	case *string:
		if t == nil {
			return map[string]any{}, nil
		}
		return parseArgs(*t)
	case map[string]any:
		return t, nil
	case json.RawMessage:
		return parseArgs(string(t))
	case []byte:
		return parseArgs(string(t))
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, errors.New("arguments are not JSON")
	}
	return parseArgs(string(b))
}

// normalizeToolName removes the MCP client prefix Bifrost may add to tool names.
func normalizeToolName(name, client string) string {
	if client != "" {
		for _, sep := range []string{"-", "_", "."} {
			if strings.HasPrefix(name, client+sep) {
				return strings.TrimPrefix(name, client+sep)
			}
		}
	}
	return name
}

// ---------------------------------------------------------------- error helpers

func guardError(status int, code, message string) *schemas.BifrostError {
	typ := "tr_guard"
	c := code
	st := status
	noFallback := false
	return &schemas.BifrostError{
		Type:           &typ,
		StatusCode:     &st,
		AllowFallbacks: &noFallback,
		Error:          &schemas.ErrorField{Type: &typ, Code: &c, Message: message},
	}
}

func unavailableError() *schemas.BifrostError {
	return guardError(503, "GUARD_UNAVAILABLE", "503 tr-guard is not initialised; failing closed.")
}

func jsonResponse(status int, code, message string) *schemas.HTTPResponse {
	body, _ := json.Marshal(map[string]any{
		"error": map[string]any{"type": "tr_guard", "code": code, "message": message},
	})
	return &schemas.HTTPResponse{
		StatusCode: status,
		Headers:    map[string]string{"Content-Type": "application/json"},
		Body:       body,
	}
}
