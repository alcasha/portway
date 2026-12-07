package oidc

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/github"
)

const defaultGitHubAPIBaseURL = "https://api.github.com"

type Auth struct {
	Config   Config
	Provider *oidc.Provider
	Verifier *oidc.IDTokenVerifier
	OAuth    oauth2.Config

	// Local auth tokens (from LOCAL_AUTH_TOKENS, LOCAL_TOKENS_FILE, or auto-generated).
	LocalTokens         []LocalToken
	GeneratedLocalToken string

	// GitHubAPIBaseURL and HTTPClient can be overridden in tests.
	GitHubAPIBaseURL string
	HTTPClient       *http.Client

	mu     sync.Mutex
	states map[string]struct{}
}

func NewAuth(ctx context.Context, cfg Config) (*Auth, error) {
	providers := cfg.Providers()
	var remoteProvider string
	hasLocal := false

	for _, p := range providers {
		switch p {
		case ProviderLocal:
			hasLocal = true
		case ProviderOIDC, ProviderGitHub:
			if remoteProvider != "" && remoteProvider != p {
				return nil, fmt.Errorf("cannot combine %q and %q in AUTH_PROVIDER", remoteProvider, p)
			}
			remoteProvider = p
		default:
			return nil, fmt.Errorf("unsupported AUTH_PROVIDER %q (supported: %q, %q, %q)", p, ProviderOIDC, ProviderGitHub, ProviderLocal)
		}
	}

	httpClient := &http.Client{Timeout: 10 * time.Second}
	auth := &Auth{
		Config:           cfg,
		GitHubAPIBaseURL: defaultGitHubAPIBaseURL,
		HTTPClient:       httpClient,
		states:           make(map[string]struct{}),
	}

	if hasLocal {
		tokens, err := loadLocalTokens(cfg)
		if err != nil {
			return nil, err
		}
		if len(tokens) == 0 && cfg.ClientCAPath == "" && remoteProvider == "" {
			generated, err := randomURLToken(24)
			if err != nil {
				return nil, fmt.Errorf("generate local auth token: %w", err)
			}
			tokens = append(tokens, LocalToken{User: "local-admin", Token: generated})
			auth.GeneratedLocalToken = generated
		}
		auth.LocalTokens = tokens
	}

	switch remoteProvider {
	case ProviderGitHub:
		auth.OAuth = oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.Secret,
			RedirectURL:  cfg.RedirectURL,
			Endpoint:     github.Endpoint,
			Scopes:       []string{"read:user", "user:email"},
		}
	case ProviderOIDC:
		issuer := cfg.EffectiveIssuerURL()
		provider, err := oidc.NewProvider(ctx, issuer)
		if err != nil {
			return nil, fmt.Errorf("oidc discovery for %q: %w", issuer, err)
		}
		auth.Provider = provider
		auth.Verifier = provider.Verifier(&oidc.Config{ClientID: cfg.ClientID})
		auth.OAuth = oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.Secret,
			RedirectURL:  cfg.RedirectURL,
			Endpoint:     provider.Endpoint(),
			Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
		}
	}

	return auth, nil
}

func (auth *Auth) HasLocal() bool {
	return auth.Config.HasLocal()
}

func (auth *Auth) HasRemote() bool {
	return auth.Config.HasRemote()
}

func (auth *Auth) RemoteProviderName() string {
	return auth.Config.RemoteProvider()
}

func loadLocalTokens(cfg Config) ([]LocalToken, error) {
	tokens := make([]LocalToken, 0, len(cfg.LocalAuthTokens))
	tokens = append(tokens, cfg.LocalAuthTokens...)

	if cfg.LocalTokensFile == "" {
		return tokens, nil
	}

	f, err := os.Open(cfg.LocalTokensFile)
	if err != nil {
		return nil, fmt.Errorf("open LOCAL_TOKENS_FILE %q: %w", cfg.LocalTokensFile, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if tok, ok := parseLocalTokenLine(scanner.Text()); ok {
			tokens = append(tokens, tok)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read LOCAL_TOKENS_FILE %q: %w", cfg.LocalTokensFile, err)
	}
	return tokens, nil
}

func randomURLToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// VerifyLocalToken checks token against configured local tokens in constant time.
func (auth *Auth) VerifyLocalToken(token string) (string, bool) {
	candidate := strings.TrimSpace(strings.TrimPrefix(token, "Bearer "))
	if candidate == "" || !auth.HasLocal() {
		return "", false
	}

	var matchedUser string
	matched := false
	for _, entry := range auth.LocalTokens {
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(entry.Token)) == 1 {
			matchedUser = entry.User
			matched = true
		}
	}
	return matchedUser, matched
}

// OAuthConfig returns a copy of the OAuth2 configuration, optionally overriding RedirectURL.
func (auth *Auth) OAuthConfig(redirectOverride string) oauth2.Config {
	oc := auth.OAuth
	if strings.TrimSpace(redirectOverride) != "" {
		oc.RedirectURL = redirectOverride
	}
	return oc
}

// VerifyOAuthToken validates an exchanged OAuth2/OIDC token (preferring the signed
// OIDC id_token when using an OIDC provider) and returns the authorized user email.
func (auth *Auth) VerifyOAuthToken(ctx context.Context, tok *oauth2.Token) (string, error) {
	if tok == nil {
		return "", fmt.Errorf("missing oauth token")
	}

	var email string
	var err error

	switch auth.Config.RemoteProvider() {
	case ProviderGitHub:
		email, err = auth.verifyGitHubToken(ctx, tok.AccessToken)
	case ProviderOIDC:
		email, err = auth.verifyOIDCOAuthToken(ctx, tok)
	default:
		return "", fmt.Errorf("remote OAuth provider is not enabled")
	}
	if err != nil {
		return "", err
	}

	if err := auth.CheckEmailAllowed(email); err != nil {
		return "", err
	}
	return email, nil
}

// Verify validates a Bearer token (local token, OIDC ID/access token, or GitHub access token)
// and returns the authorized user identity.
func (auth *Auth) Verify(ctx context.Context, bearer string) (string, error) {
	token := strings.TrimSpace(strings.TrimPrefix(bearer, "Bearer "))
	if token == "" {
		return "", fmt.Errorf("empty bearer token")
	}

	if auth.HasLocal() {
		if user, ok := auth.VerifyLocalToken(token); ok {
			return user, nil
		}
	}

	var email string
	var err error

	switch auth.Config.RemoteProvider() {
	case ProviderGitHub:
		email, err = auth.verifyGitHubToken(ctx, token)
	case ProviderOIDC:
		email, err = auth.verifyOIDCBearer(ctx, token)
	default:
		return "", fmt.Errorf("invalid local token")
	}
	if err != nil {
		return "", err
	}

	if err := auth.CheckEmailAllowed(email); err != nil {
		return "", err
	}
	return email, nil
}

func (auth *Auth) verifyOIDCOAuthToken(ctx context.Context, tok *oauth2.Token) (string, error) {
	if rawIDToken, ok := tok.Extra("id_token").(string); ok && strings.TrimSpace(rawIDToken) != "" {
		email, err := auth.verifyIDToken(ctx, rawIDToken)
		if err != nil {
			return "", err
		}
		if email != "" {
			return email, nil
		}
		// Some OIDC providers omit email from id_token and only return it on /userinfo.
		if tok.AccessToken != "" && auth.Provider != nil {
			return auth.fetchUserInfoEmail(ctx, tok.AccessToken)
		}
		return "", fmt.Errorf("id_token missing email claim")
	}

	if tok.AccessToken == "" {
		return "", fmt.Errorf("token response missing both id_token and access_token")
	}
	return auth.verifyOIDCBearer(ctx, tok.AccessToken)
}

func (auth *Auth) verifyOIDCBearer(ctx context.Context, token string) (string, error) {
	if auth.Verifier != nil {
		if email, err := auth.verifyIDToken(ctx, token); err == nil && email != "" {
			return email, nil
		}
	}
	if auth.Provider == nil {
		return "", fmt.Errorf("oidc provider not initialized")
	}
	return auth.fetchUserInfoEmail(ctx, token)
}

func (auth *Auth) verifyIDToken(ctx context.Context, rawIDToken string) (string, error) {
	if auth.Verifier == nil {
		return "", fmt.Errorf("oidc verifier not initialized")
	}
	idToken, err := auth.Verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return "", fmt.Errorf("failed to verify id_token: %w", err)
	}
	var claims struct {
		Email string `json:"email"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return "", fmt.Errorf("failed to parse id_token claims: %w", err)
	}
	return strings.TrimSpace(claims.Email), nil
}

func (auth *Auth) fetchUserInfoEmail(ctx context.Context, accessToken string) (string, error) {
	userInfo, err := auth.Provider.UserInfo(ctx, oauth2.StaticTokenSource(&oauth2.Token{
		AccessToken: accessToken,
		TokenType:   "Bearer",
	}))
	if err != nil {
		return "", fmt.Errorf("userinfo request failed: %w", err)
	}
	var claims struct {
		Email string `json:"email"`
	}
	if err := userInfo.Claims(&claims); err != nil {
		return "", fmt.Errorf("failed to parse userinfo claims: %w", err)
	}
	email := strings.TrimSpace(claims.Email)
	if email == "" {
		return "", fmt.Errorf("userinfo response missing email")
	}
	return email, nil
}

func (auth *Auth) verifyGitHubToken(ctx context.Context, accessToken string) (string, error) {
	if strings.TrimSpace(accessToken) == "" {
		return "", fmt.Errorf("empty github access token")
	}
	baseURL := strings.TrimRight(auth.GitHubAPIBaseURL, "/")
	if baseURL == "" {
		baseURL = defaultGitHubAPIBaseURL
	}
	client := auth.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/user/emails", nil)
	if err != nil {
		return "", fmt.Errorf("build github request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "portway")

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("github /user/emails request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("github /user/emails returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&emails); err != nil {
		return "", fmt.Errorf("decode github /user/emails: %w", err)
	}

	var fallbackVerified string
	for _, entry := range emails {
		if !entry.Verified || strings.TrimSpace(entry.Email) == "" {
			continue
		}
		if entry.Primary {
			return strings.TrimSpace(entry.Email), nil
		}
		if fallbackVerified == "" {
			fallbackVerified = strings.TrimSpace(entry.Email)
		}
	}
	if fallbackVerified != "" {
		return fallbackVerified, nil
	}

	return "", fmt.Errorf("github account has no verified email")
}

// CheckEmailAllowed enforces ALLOWED_EMAILS and ALLOWED_EMAIL_DOMAINS when configured.
// If neither is configured, any non-empty email is allowed.
func (auth *Auth) CheckEmailAllowed(email string) error {
	normalized := strings.ToLower(strings.TrimSpace(email))
	if normalized == "" {
		return fmt.Errorf("empty email")
	}

	if len(auth.Config.AllowedEmails) == 0 && len(auth.Config.AllowedEmailDomains) == 0 {
		return nil
	}

	for _, allowed := range auth.Config.AllowedEmails {
		if normalized == allowed {
			return nil
		}
	}

	if at := strings.LastIndex(normalized, "@"); at != -1 && at+1 < len(normalized) {
		domain := normalized[at+1:]
		for _, allowedDomain := range auth.Config.AllowedEmailDomains {
			if domain == allowedDomain {
				return nil
			}
		}
	}

	return fmt.Errorf("email %q is not in allowlist", normalized)
}
