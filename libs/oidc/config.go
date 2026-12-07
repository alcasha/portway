package oidc

import (
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	ProviderOIDC   = "oidc"
	ProviderGitHub = "github"
	ProviderLocal  = "local"
)

type LocalToken struct {
	User  string
	Token string
}

type Config struct {
	Provider    string
	IssuerURL   string
	BaseURL     string
	Realm       string
	ClientID    string
	Secret      string
	RedirectURL string

	LocalAuthTokens []LocalToken
	LocalTokensFile string
	ClientCAPath    string

	AllowedEmails       []string
	AllowedEmailDomains []string

	SessionMaxLifetime time.Duration
	SessionIdleTimeout time.Duration
}

func envOrDefault(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func envOrFallback(primary, secondary, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(primary)); value != "" {
		return value
	}
	if value := strings.TrimSpace(os.Getenv(secondary)); value != "" {
		return value
	}
	return fallback
}

func splitCSV(raw string, stripAt bool) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		v := strings.ToLower(strings.TrimSpace(p))
		if stripAt {
			v = strings.TrimPrefix(v, "@")
		}
		if v != "" {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// Providers returns the normalized list of configured auth providers.
// Defaults to ["oidc"] when Provider is empty.
func (c Config) Providers() []string {
	raw := strings.TrimSpace(c.Provider)
	if raw == "" {
		return []string{ProviderOIDC}
	}
	parts := strings.Split(raw, ",")
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		name := strings.ToLower(strings.TrimSpace(p))
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	if len(out) == 0 {
		return []string{ProviderOIDC}
	}
	return out
}

func (c Config) HasProvider(name string) bool {
	target := strings.ToLower(strings.TrimSpace(name))
	for _, p := range c.Providers() {
		if p == target {
			return true
		}
	}
	return false
}

func (c Config) HasLocal() bool {
	return c.HasProvider(ProviderLocal)
}

func (c Config) RemoteProvider() string {
	for _, p := range c.Providers() {
		if p == ProviderOIDC || p == ProviderGitHub {
			return p
		}
	}
	return ""
}

func (c Config) HasRemote() bool {
	return c.RemoteProvider() != ""
}

func parseLocalTokens(raw string) []LocalToken {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]LocalToken, 0, len(parts))
	for _, entry := range parts {
		if tok, ok := parseLocalTokenLine(entry); ok {
			out = append(out, tok)
		}
	}
	return out
}

func parseLocalTokenLine(line string) (LocalToken, bool) {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") {
		return LocalToken{}, false
	}
	if idx := strings.IndexByte(s, ':'); idx != -1 {
		user := strings.TrimSpace(s[:idx])
		token := strings.TrimSpace(s[idx+1:])
		if token == "" {
			return LocalToken{}, false
		}
		if user == "" {
			user = "local-user"
		}
		return LocalToken{User: user, Token: token}, true
	}
	return LocalToken{User: "local-user", Token: s}, true
}

// EffectiveIssuerURL returns the configured OIDC_ISSUER_URL, or constructs a
// Keycloak realm issuer URL from BaseURL and Realm as a backward-compatible fallback.
func (c Config) EffectiveIssuerURL() string {
	if issuer := strings.TrimSpace(c.IssuerURL); issuer != "" {
		return strings.TrimRight(issuer, "/")
	}
	baseURL := strings.TrimRight(c.BaseURL, "/")
	return baseURL + "/realms/" + url.PathEscape(c.Realm)
}

func LoadConfig() Config {
	provider := strings.ToLower(strings.TrimSpace(envOrDefault("AUTH_PROVIDER", ProviderOIDC)))
	return Config{
		Provider:    provider,
		IssuerURL:   strings.TrimSpace(os.Getenv("OIDC_ISSUER_URL")),
		BaseURL:     envOrDefault("KEYCLOAK_BASE_URL", "https://sso.example.com/auth"),
		Realm:       envOrDefault("KEYCLOAK_REALM", "example"),
		ClientID:    envOrFallback("OIDC_CLIENT_ID", "KEYCLOAK_CLIENT_ID", "portway"),
		Secret:      envOrFallback("OIDC_CLIENT_SECRET", "KEYCLOAK_CLIENT_SECRET", ""),
		RedirectURL: envOrFallback("OIDC_REDIRECT_URL", "KEYCLOAK_REDIRECT_URL", "http://localhost:8015/callback"),

		LocalAuthTokens: parseLocalTokens(os.Getenv("LOCAL_AUTH_TOKENS")),
		LocalTokensFile: strings.TrimSpace(os.Getenv("LOCAL_TOKENS_FILE")),
		ClientCAPath:    strings.TrimSpace(os.Getenv("TLS_CLIENT_CA")),

		AllowedEmails:       splitCSV(os.Getenv("ALLOWED_EMAILS"), false),
		AllowedEmailDomains: splitCSV(os.Getenv("ALLOWED_EMAIL_DOMAINS"), true),

		SessionMaxLifetime: durationOrDefault("SESSION_MAX_LIFETIME", 8*time.Hour),
		SessionIdleTimeout: durationOrDefault("SESSION_IDLE_TIMEOUT", 15*time.Minute),
	}
}

func durationOrDefault(key string, fallback time.Duration) time.Duration {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}

	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return fallback
	}

	return duration
}
