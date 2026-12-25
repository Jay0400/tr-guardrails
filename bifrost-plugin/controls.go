package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// Halt AI Drafts. The switch lives in the AI Gateway; the plugin
// polls it so that LLM traffic through Bifrost halts at the same moment as the gateway.
type controls struct {
	static     bool
	url        string
	every      time.Duration
	failClosed bool
	client     *http.Client

	mu      sync.RWMutex
	halted  bool
	lastOK  time.Time
	lastErr string

	cancel context.CancelFunc
	done   chan struct{}
}

func newControls(s *settings) *controls {
	return &controls{
		static:     s.haltStatic,
		url:        s.controlsURL,
		every:      s.pollEvery,
		failClosed: s.failClosed,
		client:     &http.Client{Timeout: 2 * time.Second},
	}
}

func (c *controls) start() {
	if c.url == "" {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	c.done = make(chan struct{})
	c.poll(ctx)
	go func() {
		defer close(c.done)
		t := time.NewTicker(c.every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				c.poll(ctx)
			}
		}
	}()
}

func (c *controls) stop() {
	if c.cancel != nil {
		c.cancel()
		<-c.done
	}
}

func (c *controls) poll(ctx context.Context) {
	halted, err := c.fetch(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.lastErr = err.Error()
		return
	}
	c.halted, c.lastOK, c.lastErr = halted, time.Now(), ""
}

func (c *controls) fetch(ctx context.Context) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("controls endpoint returned %d", resp.StatusCode)
	}
	var body struct {
		HaltAIDrafts *bool `json:"halt_ai_drafts"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body); err != nil {
		return false, fmt.Errorf("controls endpoint: %w", err)
	}
	if body.HaltAIDrafts == nil {
		return false, fmt.Errorf("controls endpoint: halt_ai_drafts missing")
	}
	return *body.HaltAIDrafts, nil
}

// aiDraftsHalted reports whether the Halt AI Drafts switch is ON, and why.
func (c *controls) aiDraftsHalted() (bool, string) {
	if c.static {
		return true, "The Halt AI Drafts switch is ON (plugin configuration)."
	}
	if c.url == "" {
		return false, "The Halt AI Drafts switch is OFF."
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.failClosed && time.Since(c.lastOK) > 3*c.every {
		return true, "The Halt AI Drafts switch state is unknown (gateway unreachable: " + c.lastErr + "); failing closed."
	}
	if c.halted {
		return true, "The Halt AI Drafts switch is ON."
	}
	return false, "The Halt AI Drafts switch is OFF."
}
