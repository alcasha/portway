package session

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/alcasha/portway/libs/common"
	"github.com/alcasha/portway/libs/oidc"
	"github.com/alcasha/portway/libs/protocol"
)

var (
	ErrSessionNotFound = errors.New("session not found or expired")
	ErrInvalidKey      = errors.New("invalid encryption key")
	ErrSessionExpired  = errors.New("session expired")
)

// Manager stores sessions in memory.
type Manager struct {
	mu       sync.RWMutex
	sessions map[string]*common.Session
	Cfg      oidc.Config
}

func NewManager(cfg oidc.Config) *Manager {
	return &Manager{
		sessions: make(map[string]*common.Session),
		Cfg:      cfg,
	}
}

func (m *Manager) Create(userID, ip string, enc protocol.EncryptionAlgorithm) (*common.Session, error) {
	var idBytes [32]byte
	var key [32]byte

	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(key[:]); err != nil {
		return nil, err
	}

	now := time.Now()

	s := &common.Session{
		ID:                hex.EncodeToString(idBytes[:]),
		Key:               key,
		Encrypted:         enc,
		UserID:            userID,
		ClientIP:          ip,
		CreatedAt:         now,
		AbsoluteExpiresAt: now.Add(m.Cfg.SessionMaxLifetime),
		IdleExpiresAt:     now.Add(m.Cfg.SessionIdleTimeout),
		Connection:        make(map[string]string),
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.sessions[s.ID] = s
	return s, nil
}

// Get returns a session if it exists and has not expired.
func (m *Manager) Get(id string) (*common.Session, error) {
	m.mu.RLock()
	s, ok := m.sessions[id]
	if !ok {
		m.mu.RUnlock()
		return nil, ErrSessionNotFound
	}

	now := time.Now()

	if !now.Before(s.AbsoluteExpiresAt) ||
		!now.Before(s.IdleExpiresAt) {
		m.mu.RUnlock()

		m.Delete(id)
		return nil, ErrSessionNotFound
	}

	m.mu.RUnlock()
	return s, nil
}

// Delete removes a session from memory.
func (m *Manager) Delete(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if s, ok := m.sessions[id]; ok {
		// Best-effort overwrite before removing the key.
		for i := range s.Key {
			s.Key[i] = 0
		}
		delete(m.sessions, id)
	}
}

func (m *Manager) Touch(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	s, ok := m.sessions[id]
	if !ok {
		return ErrSessionNotFound
	}

	now := time.Now()

	if !now.Before(s.AbsoluteExpiresAt) ||
		!now.Before(s.IdleExpiresAt) {
		return ErrSessionNotFound
	}

	nextIdleExpiry := now.Add(m.Cfg.SessionIdleTimeout)

	if nextIdleExpiry.After(s.AbsoluteExpiresAt) {
		nextIdleExpiry = s.AbsoluteExpiresAt
	}

	s.IdleExpiresAt = nextIdleExpiry
	return nil
}
func (m *Manager) CleanupExpired() int {
	now := time.Now()
	removed := 0

	m.mu.Lock()
	defer m.mu.Unlock()

	for id, s := range m.sessions {
		if !now.Before(s.AbsoluteExpiresAt) ||
			!now.Before(s.IdleExpiresAt) {
			// Best-effort key overwrite.
			for i := range s.Key {
				s.Key[i] = 0
			}

			delete(m.sessions, id)
			removed++
		}
	}

	return removed
}

func StartSessionCleanup(
	manager *Manager,
	interval time.Duration,
) {
	if interval <= 0 {
		panic("cleanup interval must be positive")
	}

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for range ticker.C {
			removed := manager.CleanupExpired()
			if removed > 0 {
				log.Printf(
					"[Session] Cleaned up %d expired sessions",
					removed,
				)
			}
		}
	}()
}
