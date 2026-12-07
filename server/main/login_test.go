package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/alcasha/portway/libs/oidc"
	"github.com/alcasha/portway/server/session"
)

func TestLoginDualModeAndLocalTokenFlow(t *testing.T) {
	cfg := oidc.Config{
		Provider:           "github,local",
		ClientID:           "gh-id",
		Secret:             "gh-secret",
		RedirectURL:        "http://localhost:8080/callback",
		LocalAuthTokens:    []oidc.LocalToken{{User: "alice", Token: "tok-123"}},
		SessionMaxLifetime: time.Hour,
		SessionIdleTimeout: 10 * time.Minute,
	}
	auth, err := oidc.NewAuth(context.Background(), cfg)
	if err != nil {
		t.Fatalf("NewAuth: %v", err)
	}
	store := newLoginStore()
	sessions := session.NewManager(cfg)
	oc := auth.OAuthConfig("")

	reqID := "0123456789abcdef0123456789abcdef"

	// GET /login shows both SSO and local token options.
	getReq := httptest.NewRequest(http.MethodGet, "/login?request_id="+reqID, nil)
	getRec := httptest.NewRecorder()
	handleLogin(store, auth, &oc, getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /login status = %d", getRec.Code)
	}
	body := getRec.Body.String()
	if !strings.Contains(body, "Continue with SSO") || !strings.Contains(body, "Sign in with local token") {
		t.Fatalf("expected both SSO and local token forms in login page, got:\n%s", body)
	}

	// POST /login with invalid local_token returns 401.
	badForm := url.Values{"request_id": {reqID}, "local_token": {"wrong"}}
	badReq := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(badForm.Encode()))
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badRec := httptest.NewRecorder()
	handleLogin(store, auth, &oc, badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad local token, got %d", badRec.Code)
	}

	// POST /login with valid local_token approves the login.
	goodForm := url.Values{"request_id": {reqID}, "local_token": {"tok-123"}}
	goodReq := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(goodForm.Encode()))
	goodReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	goodRec := httptest.NewRecorder()
	handleLogin(store, auth, &oc, goodRec, goodReq)
	if goodRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid local token, got %d", goodRec.Code)
	}

	// GET /login/pool returns approved session.
	pollReq := httptest.NewRequest(http.MethodGet, "/login/pool?request_id="+reqID, nil)
	pollReq.Header.Set("X-Poll-Secret", strings.Repeat("a", 32))
	pollReq.Header.Set("X-Encrypted", "0")
	pollRec := httptest.NewRecorder()
	handleLoginPoll(store, sessions, pollRec, pollReq)
	if pollRec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /login/pool, got %d (%s)", pollRec.Code, pollRec.Body.String())
	}
	var pr struct {
		Status    string `json:"status"`
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(pollRec.Body.Bytes(), &pr); err != nil {
		t.Fatalf("unmarshal poll response: %v", err)
	}
	if pr.Status != "approved" || pr.SessionID == "" {
		t.Fatalf("unexpected poll response: %+v", pr)
	}
}

func TestHandleSession_LocalBearerAndMTLS(t *testing.T) {
	cfg := oidc.Config{
		Provider:           oidc.ProviderLocal,
		LocalAuthTokens:    []oidc.LocalToken{{User: "cli-user", Token: "cli-tok"}},
		SessionMaxLifetime: time.Hour,
		SessionIdleTimeout: 10 * time.Minute,
	}
	auth, err := oidc.NewAuth(context.Background(), cfg)
	if err != nil {
		t.Fatalf("NewAuth: %v", err)
	}
	sessions := session.NewManager(cfg)

	// 1. Bearer local token.
	req := httptest.NewRequest(http.MethodPost, "/session", nil)
	req.Header.Set("Authorization", "Bearer cli-tok")
	req.Header.Set("X-Encrypted", "0")
	rec := httptest.NewRecorder()
	handleSession(sessions, auth, rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for local bearer token, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 2. Verified mTLS client certificate (without Bearer header).
	mtlsReq := httptest.NewRequest(http.MethodPost, "/session", nil)
	mtlsReq.Header.Set("X-Encrypted", "0")
	mtlsReq.TLS = &tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{
			{
				{
					Subject:        pkix.Name{CommonName: "edge-node-1"},
					EmailAddresses: []string{"node1@corp.io"},
				},
			},
		},
	}
	mtlsRec := httptest.NewRecorder()
	handleSession(sessions, auth, mtlsRec, mtlsReq)
	if mtlsRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for mTLS client cert, got %d (%s)", mtlsRec.Code, mtlsRec.Body.String())
	}
}
