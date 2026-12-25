package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Hash-chained JSONL audit, same construction as the gateway's audit trail:
// entry_hash = sha256(prev_hash + JSON(entry with entry_hash = "")), genesis = 64 zeros.

const genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

type AuditEntry struct {
	Seq         int64           `json:"seq"`
	OccurredAt  string          `json:"occurred_at"`
	Plugin      string          `json:"plugin"`
	Hook        string          `json:"hook"`
	SessionID   string          `json:"session_id,omitempty"`
	Actor       string          `json:"actor,omitempty"`
	AgentID     string          `json:"agent_id,omitempty"`
	Tool        string          `json:"tool,omitempty"`
	ArgsDigest  string          `json:"args_digest,omitempty"`
	RuleID      string          `json:"rule_id,omitempty"`
	Verdict     string          `json:"verdict"`
	HTTPStatus  int             `json:"http_status"`
	Channel     string          `json:"channel,omitempty"`
	Explanation string          `json:"explanation"`
	Signals     []SignalSummary `json:"signals,omitempty"`
	PrevHash    string          `json:"prev_hash"`
	EntryHash   string          `json:"entry_hash"`
}

type auditLog struct {
	mu   sync.Mutex
	w    io.Writer
	file *os.File
	seq  int64
	last string
}

func openAudit(path string) (*auditLog, error) {
	a := &auditLog{w: os.Stderr, last: genesisHash}
	if path == "" {
		return a, nil
	}
	if f, err := os.Open(path); err == nil {
		seq, last, verr := verifyAuditStream(f)
		f.Close()
		if verr != nil {
			return nil, fmt.Errorf("audit: existing file %s failed verification: %w", path, verr)
		}
		a.seq, a.last = seq, last
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("audit: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	a.file, a.w = f, f
	return a, nil
}

func entryHash(e AuditEntry) (string, error) {
	e.EntryHash = ""
	b, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte(e.PrevHash), b...))
	return hex.EncodeToString(sum[:]), nil
}

func (a *auditLog) append(e AuditEntry) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.seq++
	e.Seq = a.seq
	e.OccurredAt = time.Now().UTC().Format(time.RFC3339Nano)
	e.Plugin = pluginName
	e.PrevHash = a.last
	h, err := entryHash(e)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] audit: %v\n", pluginName, err)
		a.seq--
		return
	}
	e.EntryHash = h
	line, err := json.Marshal(e)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] audit: %v\n", pluginName, err)
		a.seq--
		return
	}
	if _, err := a.w.Write(append(line, '\n')); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] audit write failed: %v\n", pluginName, err)
		a.seq--
		return
	}
	a.last = h
}

func (a *auditLog) close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.file != nil {
		err := a.file.Close()
		a.file = nil
		a.w = os.Stderr
		return err
	}
	return nil
}

// verifyAuditStream recomputes the chain and returns the last sequence number and hash.
func verifyAuditStream(r io.Reader) (int64, string, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	var seq int64
	last := genesisHash
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e AuditEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return 0, "", fmt.Errorf("entry %d: %w", seq+1, err)
		}
		if e.Seq != seq+1 {
			return 0, "", fmt.Errorf("entry %d: sequence gap (found %d)", seq+1, e.Seq)
		}
		if e.PrevHash != last {
			return 0, "", fmt.Errorf("entry %d: prev_hash does not link to entry %d", e.Seq, seq)
		}
		h, err := entryHash(e)
		if err != nil {
			return 0, "", err
		}
		if h != e.EntryHash {
			return 0, "", fmt.Errorf("entry %d: entry_hash mismatch (record altered)", e.Seq)
		}
		seq, last = e.Seq, e.EntryHash
	}
	return seq, last, sc.Err()
}

func digestArgs(args map[string]any) string {
	if args == nil {
		return ""
	}
	b, err := json.Marshal(args)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
