// Command tr-guard is a Bifrost native plugin (built with -buildmode=plugin) that enforces the
// Trade Repository AI guardrails on LLM and MCP traffic passing through Bifrost:
//
//   - signed session identity (HS256 token issued by the AI Gateway)
//   - Detect signals (the same lexicon as ai-gateway/policy/signals.yaml), audited and alerted
//   - per-agent default-deny tool allowlist, member scope and ticket lock
//   - outbound recipient allowlist and no-compliance-opinion rule
//   - session kill switch (action budget) and the Halt AI Drafts switch
//   - PII / SPI masking of tool results and model output
//
// Decisions are written to a SHA-256 hash-chained JSONL audit file.
package main

import (
	"errors"
	"fmt"
	"os"
	"sync"
)

const pluginName = "tr-guard"

type guard struct {
	cfg      *settings
	policy   *Policy
	detector *Detector
	sessions *sessionStore
	controls *controls
	audit    *auditLog
}

var (
	activeMu sync.RWMutex
	active   *guard
)

func current() *guard {
	activeMu.RLock()
	defer activeMu.RUnlock()
	return active
}

func newGuard(config any) (*guard, error) {
	cfg, err := parseConfig(config)
	if err != nil {
		return nil, err
	}
	pol, err := loadPolicy(cfg.policyPath)
	if err != nil {
		return nil, err
	}
	det, err := newDetector(pol)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	aud, err := openAudit(cfg.auditPath)
	if err != nil {
		return nil, err
	}
	return &guard{
		cfg:      cfg,
		policy:   pol,
		detector: det,
		sessions: newSessionStore(),
		controls: newControls(cfg),
		audit:    aud,
	}, nil
}

func (g *guard) shutdown() error {
	g.controls.stop()
	return g.audit.close()
}

// Init is called once by Bifrost with the plugin entry's `config` object.
func Init(config any) error {
	g, err := newGuard(config)
	if err != nil {
		return fmt.Errorf("%s: %w", pluginName, err)
	}
	g.controls.start()

	activeMu.Lock()
	previous := active
	active = g
	activeMu.Unlock()
	if previous != nil {
		if err := previous.shutdown(); err != nil {
			fmt.Fprintf(os.Stderr, "[%s] closing previous instance: %v\n", pluginName, err)
		}
	}

	halted, why := g.controls.aiDraftsHalted()
	g.audit.append(AuditEntry{
		Hook: "Init", Verdict: "CONTROL", HTTPStatus: 200,
		Explanation: fmt.Sprintf("Loaded policy %s: %d agents, %d signals, %d-action session budget, proposal mode %s. %s",
			g.policy.Version, len(g.policy.Agents), len(g.policy.Signals), g.policy.Limits.SessionActionBudget, g.cfg.proposalMode, why),
	})
	fmt.Fprintf(os.Stderr, "[%s] initialised (policy %s, ai drafts halted=%t)\n", pluginName, g.policy.Version, halted)
	return nil
}

// GetName returns the plugin name Bifrost registers it under.
func GetName() string { return pluginName }

// Cleanup is called on Bifrost shutdown.
func Cleanup() error {
	activeMu.Lock()
	g := active
	active = nil
	activeMu.Unlock()
	if g == nil {
		return nil
	}
	g.audit.append(AuditEntry{Hook: "Cleanup", Verdict: "CONTROL", HTTPStatus: 200, Explanation: "Plugin shut down."})
	if err := g.shutdown(); err != nil {
		return errors.Join(errors.New(pluginName+": cleanup"), err)
	}
	return nil
}
