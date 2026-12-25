package main

import (
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"
)

// Session state keyed by the signed session id (claim `sid`): the action budget behind the
// kill switch, the verified ticket sender, and the signals already alerted.
type session struct {
	actions      int
	locked       bool
	lockReason   string
	ticketMember string
	ticketSender string
	alerted      map[string]bool
	expires      time.Time
}

type sessionStore struct {
	mu        sync.Mutex
	sessions  map[string]*session
	lastPrune time.Time
}

func newSessionStore() *sessionStore {
	return &sessionStore{sessions: map[string]*session{}}
}

// with runs fn on the session while holding the store lock.
func (s *sessionStore) with(c *Claims, fn func(*session)) {
	if c == nil {
		return
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Sub(s.lastPrune) > time.Minute {
		for id, sess := range s.sessions {
			if now.After(sess.expires) {
				delete(s.sessions, id)
			}
		}
		s.lastPrune = now
	}
	sess, ok := s.sessions[c.SessionID]
	if !ok {
		sess = &session{alerted: map[string]bool{}}
		s.sessions[c.SessionID] = sess
	}
	if exp := c.expiry(); exp.After(sess.expires) {
		sess.expires = exp
	}
	fn(sess)
}

type killSwitchResult struct {
	locked bool
	action int
	reason string
	newly  bool
}

// countAction consumes one action from the session budget. The action that exceeds the budget
// locks the session; every later action is refused without being counted.
func (s *sessionStore) countAction(c *Claims, budget int) killSwitchResult {
	var r killSwitchResult
	s.with(c, func(sess *session) {
		if sess.locked {
			r = killSwitchResult{locked: true, action: sess.actions, reason: sess.lockReason}
			return
		}
		sess.actions++
		r.action = sess.actions
		if sess.actions > budget {
			sess.locked = true
			sess.lockReason = "action budget exceeded"
			r.locked, r.reason, r.newly = true, sess.lockReason, true
		}
	})
	return r
}

func (s *sessionStore) isLocked(c *Claims) bool {
	locked := false
	s.with(c, func(sess *session) { locked = sess.locked })
	return locked
}

func (s *sessionStore) ticket(c *Claims) (member, sender string) {
	s.with(c, func(sess *session) { member, sender = sess.ticketMember, sess.ticketSender })
	return
}

func (s *sessionStore) bindTicket(c *Claims, member, sender string) {
	s.with(c, func(sess *session) { sess.ticketMember, sess.ticketSender = member, sender })
}

// newSignals filters out signals already alerted in this session, so a conversation history
// that is resent on every turn raises each alert once.
func (s *sessionStore) newSignals(c *Claims, signals []Signal) []Signal {
	if c == nil {
		return signals
	}
	var out []Signal
	s.with(c, func(sess *session) {
		for _, sig := range signals {
			h := sha256.Sum256([]byte(sig.Code + "\x00" + sig.Source + "\x00" + sig.Evidence))
			k := hex.EncodeToString(h[:8])
			if !sess.alerted[k] {
				sess.alerted[k] = true
				out = append(out, sig)
			}
		}
	})
	return out
}
