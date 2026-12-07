package main

// Shared by the tview and the Fyne apps (copy this file into each project).

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/alcasha/portway/libs/protocol"
)

// Config is the user-editable connection settings.
type Config struct {
	Host       string                       `json:"host"`     // host[:port], no scheme
	Hostname   string                       `json:"hostname"` // host[:port], no scheme
	SSL        bool                         `json:"ssl"`
	Insecure   bool                         `json:"allow_insecure"`
	CaPath     string                       `json:"ca_path"`
	Encrypted  bool                         `json:"encrypted"`  // encrypt tunnel payloads
	Encryption protocol.EncryptionAlgorithm `json:"encryption"` // only meaningful when Encrypted
}

func DefaultConfig() Config {
	return Config{
		Host:       "localhost:8080",
		Hostname:   "backend.example.com",
		SSL:        false,
		Encrypted:  false,
		Encryption: protocol.EncryptionNone,
	}
}

// algorithmOptions are the choices offered when Encrypted is on.
// EncryptionNone is not listed: "Encrypted = no" already means None.
var algorithmOptions = []struct {
	Label string
	Value protocol.EncryptionAlgorithm
}{

	{"None", protocol.EncryptionNone},
	{"AES-256-GCM", protocol.EncryptionAES256GCM},
	{"ChaCha20-Poly1305", protocol.EncryptionChaCha20Poly1305},
}

func algorithmLabels() []string {
	out := make([]string, len(algorithmOptions))
	for i, o := range algorithmOptions {
		out[i] = o.Label
	}
	return out
}

func algorithmFromLabel(label string) (protocol.EncryptionAlgorithm, bool) {
	for _, o := range algorithmOptions {
		if o.Label == label {
			return o.Value, true
		}
	}
	return protocol.EncryptionNone, false
}

// algorithmIndex returns the option index for a, or -1 (e.g. for None).
func algorithmIndex(a protocol.EncryptionAlgorithm) int {
	for i, o := range algorithmOptions {
		if o.Value == a {
			return i
		}
	}
	return -1
}

// Normalize keeps the fields consistent with each other.
func (c *Config) Normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if !c.Encrypted {
		c.Encryption = protocol.EncryptionNone
	} else if c.Encryption == protocol.EncryptionNone {
		c.Encryption = protocol.EncryptionAES256GCM
	}
}

func validateHost(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return errors.New("host is required")
	}
	if strings.Contains(s, "://") || strings.ContainsAny(s, "/?#@ ") {
		return errors.New("use host[:port] only, without scheme or path")
	}
	u, err := url.Parse("//" + s)
	if err != nil || u.Hostname() == "" {
		return errors.New("invalid host or port")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return errors.New("port must be between 1 and 65535")
		}
	}
	return nil
}

func (c Config) Validate() error {
	if err := validateHost(c.Host); err != nil {
		return err
	}
	switch c.Encryption {
	case protocol.EncryptionNone, protocol.EncryptionAES256GCM, protocol.EncryptionChaCha20Poly1305:
	default:
		return fmt.Errorf("unknown encryption algorithm 0x%02x", byte(c.Encryption))
	}
	if c.Encrypted && c.Encryption == protocol.EncryptionNone {
		return errors.New("choose an encryption algorithm")
	}
	return nil
}

// Backend derives the single-host Backend (login URL + tunnel dialing).
func (c Config) Backend() (*Backend, error) {
	scheme := "http"
	if c.SSL {
		scheme = "https"
	}
	backend, err := ParseBackend(scheme + "://" + strings.TrimSpace(c.Host))
	if err != nil {
		return nil, err
	}
	if h := strings.TrimSpace(c.Hostname); h != "" {
		backend.Hostname = h
	}

	return backend, nil
}

// ---------------- persistence ----------------

func configPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "portway", "config.json"), nil
}

// LoadConfig returns the saved config, or defaults if missing/invalid.
func LoadConfig() Config {
	cfg := DefaultConfig()
	path, err := configPath()
	if err != nil {
		return cfg
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return DefaultConfig()
	}
	cfg.Normalize()
	if cfg.Validate() != nil {
		return DefaultConfig()
	}
	return cfg
}

func (c Config) Save() error {
	path, err := configPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if c.SSL {
		if c.CaPath != "" {
			if _, err := os.Stat(c.CaPath); os.IsNotExist(err) {
				return fmt.Errorf("Certificate file not found at path: %s", c.CaPath)
			} else if err != nil {
				// return fm("Cannot read certificate path: %v", err)
				return err
			}
		}
	}
	return os.WriteFile(path, data, 0o600)
}
