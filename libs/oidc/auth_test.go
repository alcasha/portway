package oidc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func TestLoadConfig_OIDCAndKeycloakFallback(t *testing.T) {
	t.Setenv("AUTH_PROVIDER", "")
	t.Setenv("OIDC_ISSUER_URL", "")
	t.Setenv("OIDC_CLIENT_ID", "")
	t.Setenv("OIDC_CLIENT_SECRET", "")
	t.Setenv("OIDC_REDIRECT_URL", "")
	t.Setenv("KEYCLOAK_BASE_URL", "https://kc.example.org/auth")
	t.Setenv("KEYCLOAK_REALM", "corp")
	t.Setenv("KEYCLOAK_CLIENT_ID", "kc-client")
	t.Setenv("KEYCLOAK_CLIENT_SECRET", "kc-secret")
	t.Setenv("KEYCLOAK_REDIRECT_URL", "https://tunnel.example.org/callback")
	t.Setenv("ALLOWED_EMAILS", "Alice@Example.com, bob@other.org ")
	t.Setenv("ALLOWED_EMAIL_DOMAINS", "@Example.com, corp.io")

	cfg := LoadConfig()
	if cfg.Provider != ProviderOIDC {
		t.Fatalf("expected provider %q, got %q", ProviderOIDC, cfg.Provider)
	}
	if got := cfg.EffectiveIssuerURL(); got != "https://kc.example.org/auth/realms/corp" {
		t.Fatalf("unexpected fallback issuer: %q", got)
	}
	if cfg.ClientID != "kc-client" || cfg.Secret != "kc-secret" || cfg.RedirectURL != "https://tunnel.example.org/callback" {
		t.Fatalf("unexpected keycloak fallback config: %+v", cfg)
	}
	if len(cfg.AllowedEmails) != 2 || cfg.AllowedEmails[0] != "alice@example.com" || cfg.AllowedEmails[1] != "bob@other.org" {
		t.Fatalf("unexpected AllowedEmails: %+v", cfg.AllowedEmails)
	}
	if len(cfg.AllowedEmailDomains) != 2 || cfg.AllowedEmailDomains[0] != "example.com" || cfg.AllowedEmailDomains[1] != "corp.io" {
		t.Fatalf("unexpected AllowedEmailDomains: %+v", cfg.AllowedEmailDomains)
	}

	// OIDC_* should take precedence over KEYCLOAK_*.
	t.Setenv("OIDC_ISSUER_URL", "https://accounts.google.com/")
	t.Setenv("OIDC_CLIENT_ID", "google-client")
	t.Setenv("OIDC_CLIENT_SECRET", "google-secret")
	t.Setenv("OIDC_REDIRECT_URL", "https://tunnel.example.org/cb2")

	cfg = LoadConfig()
	if got := cfg.EffectiveIssuerURL(); got != "https://accounts.google.com" {
		t.Fatalf("expected OIDC_ISSUER_URL to override Keycloak, got %q", got)
	}
	if cfg.ClientID != "google-client" || cfg.Secret != "google-secret" || cfg.RedirectURL != "https://tunnel.example.org/cb2" {
		t.Fatalf("expected OIDC_* env vars to take precedence, got %+v", cfg)
	}
}

func TestCheckEmailAllowed(t *testing.T) {
	a := &Auth{Config: Config{}}
	if err := a.CheckEmailAllowed("anyone@anywhere.com"); err != nil {
		t.Fatalf("empty allowlist should allow any email, got %v", err)
	}
	if err := a.CheckEmailAllowed("   "); err == nil {
		t.Fatal("expected error for empty email")
	}

	a.Config.AllowedEmails = []string{"alice@example.com"}
	a.Config.AllowedEmailDomains = []string{"corp.io"}

	for _, allowed := range []string{"alice@example.com", "ALICE@Example.com", "bob@corp.io", "bob@CORP.IO"} {
		if err := a.CheckEmailAllowed(allowed); err != nil {
			t.Errorf("expected %q to be allowed, got %v", allowed, err)
		}
	}
	for _, denied := range []string{"eve@example.com", "bob@evilcorp.io", "notanemail"} {
		if err := a.CheckEmailAllowed(denied); err == nil {
			t.Errorf("expected %q to be denied", denied)
		}
	}
}

func TestGitHubAuth_VerifyAndAllowlist(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/user/emails" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer gh-good-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"email": "unverified@example.com", "primary": true, "verified": false},
			{"email": "dev@corp.io", "primary": false, "verified": true},
		})
	}))
	defer srv.Close()

	auth, err := NewAuth(context.Background(), Config{
		Provider:            ProviderGitHub,
		ClientID:            "gh-id",
		Secret:              "gh-secret",
		RedirectURL:         "http://localhost:8080/callback",
		AllowedEmailDomains: []string{"corp.io"},
	})
	if err != nil {
		t.Fatalf("NewAuth(github) failed: %v", err)
	}
	auth.GitHubAPIBaseURL = srv.URL

	tok := &oauth2.Token{AccessToken: "gh-good-token"}
	email, err := auth.VerifyOAuthToken(context.Background(), tok)
	if err != nil {
		t.Fatalf("VerifyOAuthToken failed: %v", err)
	}
	if email != "dev@corp.io" {
		t.Fatalf("expected verified email dev@corp.io, got %q", email)
	}

	// Verify Bearer path as well.
	email, err = auth.Verify(context.Background(), "Bearer gh-good-token")
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if email != "dev@corp.io" {
		t.Fatalf("expected dev@corp.io, got %q", email)
	}

	// Bad token should fail.
	if _, err := auth.Verify(context.Background(), "gh-bad-token"); err == nil {
		t.Fatal("expected error for invalid github token")
	}

	// Email not in allowlist should fail.
	auth.Config.AllowedEmailDomains = []string{"other.io"}
	if _, err := auth.VerifyOAuthToken(context.Background(), tok); err == nil {
		t.Fatal("expected allowlist error")
	}
}

func TestGenericOIDC_VerifyIDTokenAndUserInfoFallback(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}

	const keyID = "test-key-1"
	var issuerURL string

	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	issuerURL = srv.URL

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                issuerURL,
			"authorization_endpoint":                issuerURL + "/auth",
			"token_endpoint":                        issuerURL + "/token",
			"jwks_uri":                              issuerURL + "/jwks",
			"userinfo_endpoint":                     issuerURL + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})

	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		nBytes := privKey.PublicKey.N.Bytes()
		eBytes := big.NewInt(int64(privKey.PublicKey.E)).Bytes()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA",
					"use": "sig",
					"alg": "RS256",
					"kid": keyID,
					"n":   base64.RawURLEncoding.EncodeToString(nBytes),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
				},
			},
		})
	})

	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer opaque-access-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub":   "user-123",
			"email": "alice@example.com",
		})
	})

	auth, err := NewAuth(context.Background(), Config{
		Provider:            ProviderOIDC,
		IssuerURL:           issuerURL,
		ClientID:            "my-client",
		Secret:              "my-secret",
		RedirectURL:         "http://localhost:8080/callback",
		AllowedEmailDomains: []string{"example.com"},
	})
	if err != nil {
		t.Fatalf("NewAuth(oidc) failed: %v", err)
	}

	signJWT := func(claims map[string]any) string {
		headerJSON, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": keyID})
		claimsJSON, _ := json.Marshal(claims)
		signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
		h := sha256.Sum256([]byte(signingInput))
		sig, err := rsa.SignPKCS1v15(rand.Reader, privKey, crypto.SHA256, h[:])
		if err != nil {
			t.Fatalf("rsa.SignPKCS1v15: %v", err)
		}
		return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	now := time.Now()
	validIDToken := signJWT(map[string]any{
		"iss":   issuerURL,
		"sub":   "user-123",
		"aud":   "my-client",
		"exp":   now.Add(5 * time.Minute).Unix(),
		"iat":   now.Unix(),
		"email": "alice@example.com",
	})

	tok := (&oauth2.Token{AccessToken: "opaque-access-token"}).WithExtra(map[string]any{
		"id_token": validIDToken,
	})
	email, err := auth.VerifyOAuthToken(context.Background(), tok)
	if err != nil {
		t.Fatalf("VerifyOAuthToken failed: %v", err)
	}
	if email != "alice@example.com" {
		t.Fatalf("expected alice@example.com, got %q", email)
	}

	// Tampered signature must be rejected.
	parts := strings.Split(validIDToken, ".")
	tampered := parts[0] + "." + parts[1] + ".invalid-signature"
	tamperedTok := (&oauth2.Token{AccessToken: "opaque-access-token"}).WithExtra(map[string]any{
		"id_token": tampered,
	})
	if _, err := auth.VerifyOAuthToken(context.Background(), tamperedTok); err == nil {
		t.Fatal("expected tampered id_token to be rejected")
	}

	// Wrong audience must be rejected.
	wrongAudToken := signJWT(map[string]any{
		"iss":   issuerURL,
		"sub":   "user-123",
		"aud":   "other-client",
		"exp":   now.Add(5 * time.Minute).Unix(),
		"iat":   now.Unix(),
		"email": "alice@example.com",
	})
	wrongAudTok := (&oauth2.Token{AccessToken: "opaque-access-token"}).WithExtra(map[string]any{
		"id_token": wrongAudToken,
	})
	if _, err := auth.VerifyOAuthToken(context.Background(), wrongAudTok); err == nil {
		t.Fatal("expected wrong-audience id_token to be rejected")
	}

	// Verify Bearer with opaque access token falls back to /userinfo.
	email, err = auth.Verify(context.Background(), "opaque-access-token")
	if err != nil {
		t.Fatalf("Verify with opaque access token failed: %v", err)
	}
	if email != "alice@example.com" {
		t.Fatalf("expected alice@example.com from userinfo, got %q", email)
	}
}

func TestLocalAuth_TokensFileAndAutoGenerated(t *testing.T) {
	// 1. Auto-generated token when local mode has no configured tokens or client CA.
	auth, err := NewAuth(context.Background(), Config{Provider: ProviderLocal})
	if err != nil {
		t.Fatalf("NewAuth(local) failed: %v", err)
	}
	if auth.GeneratedLocalToken == "" {
		t.Fatal("expected GeneratedLocalToken when no tokens are configured")
	}
	user, err := auth.Verify(context.Background(), "Bearer "+auth.GeneratedLocalToken)
	if err != nil || user != "local-admin" {
		t.Fatalf("expected local-admin, got user=%q err=%v", user, err)
	}
	if _, err := auth.Verify(context.Background(), "wrong-token"); err == nil {
		t.Fatal("expected wrong local token to fail")
	}

	// 2. Load from LOCAL_AUTH_TOKENS + LOCAL_TOKENS_FILE.
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "tokens.txt")
	if err := os.WriteFile(tokFile, []byte("# comment\nalice:secret-a\nplain-token\n"), 0600); err != nil {
		t.Fatalf("write tokens file: %v", err)
	}

	t.Setenv("AUTH_PROVIDER", "local")
	t.Setenv("LOCAL_AUTH_TOKENS", "bob@corp.io:secret-b")
	t.Setenv("LOCAL_TOKENS_FILE", tokFile)

	cfg := LoadConfig()
	auth, err = NewAuth(context.Background(), cfg)
	if err != nil {
		t.Fatalf("NewAuth with tokens file failed: %v", err)
	}
	if auth.GeneratedLocalToken != "" {
		t.Fatal("did not expect GeneratedLocalToken when tokens are configured")
	}

	for token, want := range map[string]string{
		"secret-a":    "alice",
		"secret-b":    "bob@corp.io",
		"plain-token": "local-user",
	} {
		got, err := auth.Verify(context.Background(), token)
		if err != nil || got != want {
			t.Errorf("Verify(%q) = (%q, %v), want (%q, nil)", token, got, err, want)
		}
	}
}

func TestDualMode_GitHubAndLocal(t *testing.T) {
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/user/emails" || r.Header.Get("Authorization") != "Bearer gh-sso-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"email": "sso@corp.io", "primary": true, "verified": true},
		})
	}))
	defer ghSrv.Close()

	auth, err := NewAuth(context.Background(), Config{
		Provider:            "github,local",
		ClientID:            "gh-id",
		Secret:              "gh-secret",
		RedirectURL:         "http://localhost:8080/callback",
		LocalAuthTokens:     []LocalToken{{User: "ci-runner", Token: "ci-secret"}},
		AllowedEmailDomains: []string{"corp.io"},
	})
	if err != nil {
		t.Fatalf("NewAuth(github,local) failed: %v", err)
	}
	auth.GitHubAPIBaseURL = ghSrv.URL

	if !auth.HasLocal() || !auth.HasRemote() || auth.RemoteProviderName() != ProviderGitHub {
		t.Fatalf("unexpected provider flags: local=%v remote=%v remoteName=%q", auth.HasLocal(), auth.HasRemote(), auth.RemoteProviderName())
	}

	// Local token succeeds even though "ci-runner" is not in AllowedEmailDomains.
	if user, err := auth.Verify(context.Background(), "ci-secret"); err != nil || user != "ci-runner" {
		t.Fatalf("expected local token to succeed, got user=%q err=%v", user, err)
	}

	// GitHub token also succeeds.
	if user, err := auth.Verify(context.Background(), "gh-sso-token"); err != nil || user != "sso@corp.io" {
		t.Fatalf("expected github token to succeed, got user=%q err=%v", user, err)
	}
}
