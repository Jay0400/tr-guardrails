package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Config is the `config` object of the plugin entry in Bifrost's config.json.
// Unknown keys are rejected so that a typo never silently disables a control.
type Config struct {
	// PolicyPath points at a policy.json; empty means the policy compiled into the plugin.
	PolicyPath string `json:"policy_path"`
	// SigningKeyEnv names the environment variable holding the HS256 key shared with the
	// AI Gateway (the gateway signs session identities, this plugin verifies them).
	SigningKeyEnv string `json:"signing_key_env"`
	// IdentityHeader carries the signed session identity on every inference request.
	IdentityHeader string `json:"identity_header"`
	// RequireIdentity refuses protected traffic that carries no valid identity (default true).
	RequireIdentity *bool `json:"require_identity"`
	// ProtectedPathPrefixes are the HTTP paths that require an identity.
	ProtectedPathPrefixes []string `json:"protected_path_prefixes"`
	// ControlsURL is the gateway endpoint exposing the Halt AI Drafts switch ({"halt_ai_drafts": bool}).
	ControlsURL string `json:"controls_url"`
	// ControlsPollSeconds is the poll interval for ControlsURL (default 5).
	ControlsPollSeconds int `json:"controls_poll_seconds"`
	// ControlsFailClosed halts AI drafts when ControlsURL has been unreachable for three
	// consecutive intervals (default true).
	ControlsFailClosed *bool `json:"controls_fail_closed"`
	// HaltAIDrafts forces the Halt AI Drafts switch ON regardless of ControlsURL.
	HaltAIDrafts bool `json:"halt_ai_drafts"`
	// ProposalMode decides what happens to a model-proposed tool call that policy denies:
	// "strip" removes it from the response, "observe" only audits it (default "strip").
	ProposalMode string `json:"proposal_mode"`
	// AuditPath is the hash-chained JSONL audit file; empty writes entries to stderr.
	AuditPath string `json:"audit_path"`
}

type settings struct {
	policyPath      string
	signingKey      []byte
	identityHeader  string
	requireIdentity bool
	protected       []string
	controlsURL     string
	pollEvery       time.Duration
	failClosed      bool
	haltStatic      bool
	proposalMode    string
	auditPath       string
}

const (
	defaultSigningKeyEnv  = "TR_GUARD_SIGNING_KEY"
	defaultIdentityHeader = "x-tr-identity"
	minSigningKeyBytes    = 32
	proposalStrip         = "strip"
	proposalObserve       = "observe"
)

var defaultProtectedPrefixes = []string{"/v1/", "/openai/", "/anthropic/", "/genai/", "/mcp"}

func parseConfig(raw any) (*settings, error) {
	var c Config
	if raw != nil {
		var data []byte
		switch v := raw.(type) {
		case []byte:
			data = v
		case json.RawMessage:
			data = v
		case string:
			data = []byte(v)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				return nil, fmt.Errorf("config: %w", err)
			}
			data = b
		}
		if len(bytes.TrimSpace(data)) > 0 && string(bytes.TrimSpace(data)) != "null" {
			dec := json.NewDecoder(bytes.NewReader(data))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&c); err != nil {
				return nil, fmt.Errorf("config: %w", err)
			}
		}
	}

	s := &settings{
		policyPath:      strings.TrimSpace(c.PolicyPath),
		identityHeader:  strings.ToLower(strings.TrimSpace(c.IdentityHeader)),
		requireIdentity: c.RequireIdentity == nil || *c.RequireIdentity,
		protected:       c.ProtectedPathPrefixes,
		controlsURL:     strings.TrimSpace(c.ControlsURL),
		pollEvery:       time.Duration(c.ControlsPollSeconds) * time.Second,
		failClosed:      c.ControlsFailClosed == nil || *c.ControlsFailClosed,
		haltStatic:      c.HaltAIDrafts,
		proposalMode:    strings.ToLower(strings.TrimSpace(c.ProposalMode)),
		auditPath:       strings.TrimSpace(c.AuditPath),
	}
	if s.identityHeader == "" {
		s.identityHeader = defaultIdentityHeader
	}
	if len(s.protected) == 0 {
		s.protected = defaultProtectedPrefixes
	}
	if s.pollEvery <= 0 {
		s.pollEvery = 5 * time.Second
	}
	switch s.proposalMode {
	case "":
		s.proposalMode = proposalStrip
	case proposalStrip, proposalObserve:
	default:
		return nil, fmt.Errorf("config: proposal_mode must be %q or %q", proposalStrip, proposalObserve)
	}

	keyEnv := strings.TrimSpace(c.SigningKeyEnv)
	if keyEnv == "" {
		keyEnv = defaultSigningKeyEnv
	}
	key := os.Getenv(keyEnv)
	if key == "" {
		return nil, fmt.Errorf("config: environment variable %s (signing key) is not set", keyEnv)
	}
	if len(key) < minSigningKeyBytes {
		return nil, errors.New("config: signing key must be at least 32 bytes")
	}
	s.signingKey = []byte(key)
	return s, nil
}

func (s *settings) isProtected(path string) bool {
	for _, p := range s.protected {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}
