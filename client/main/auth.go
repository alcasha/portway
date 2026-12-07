package main

// Client side of the login. The SERVER talks to Keycloak; the client never does.
//
//	open  <host>/login?request_id=<id>                  (browser; server redirects to Keycloak)
//	poll  <host>/login/pool?request_id=<id>             (header X-Poll-Secret: <secret>)
//	      202 pending | 403 denied | 410 expired
//	      200 {"status":"approved","session_id":..,"key":<base64 32B>,"expires_at":..}
//
// <id> is public (it is in the URL). <secret> never leaves the client except in the
// poll header, so someone who only sees the URL cannot collect the session.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/alcasha/portway/libs/protocol"
)

// Path as requested ("pool"). If your server actually uses /login/poll, change it here.
const loginPollPath = "/login/pool"

var (
	ErrLoginDenied  = errors.New("sign-in was denied")
	ErrLoginExpired = errors.New("sign-in request expired")
)

var HttpClient = &http.Client{Timeout: 60 * time.Second}

// PollURL -> <host>/login/pool?request_id=<same id used in the login URL>
func (b *Backend) PollURL(baseURL, requestID string) string {
	return baseURL + loginPollPath + "?request_id=" + url.QueryEscape(requestID)
}

// userCode is the short code the server's confirmation page shows too, so the user
// can check that the browser page belongs to the sign-in started in this app.
// The server must derive it the same way.
func userCode(requestID string) string {
	if len(requestID) < 8 {
		return strings.ToUpper(requestID)
	}
	return strings.ToUpper(requestID[:4] + "-" + requestID[4:8])
}

type SessionInfo struct {
	ID        string
	Key       [32]byte
	ExpiresAt time.Time
}

// PollLogin polls until the server approves (returns the session), denies, the
// request expires, or ctx ends. onAttempt runs after every unfinished attempt.
func PollLogin(
	ctx context.Context,
	b *Backend,
	baseURL, requestID, secret string,
	interval time.Duration,
	onAttempt func(attempt int, lastErr error),
	enc protocol.EncryptionAlgorithm,
) (*SessionInfo, error) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for attempt := 1; ; attempt++ {
		sess, done, err := pollOnce(ctx, b, baseURL, requestID, secret, enc)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if done {
			return sess, err
		}
		if onAttempt != nil {
			onAttempt(attempt, err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

func pollOnce(ctx context.Context, b *Backend, baseURL, requestID, secret string, encrypted protocol.EncryptionAlgorithm) (*SessionInfo, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.PollURL(baseURL, requestID), nil)
	if err != nil {
		return nil, true, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Poll-Secret", secret)
	req.Header.Set("X-Encrypted", strconv.Itoa(int(encrypted)))
	resp, err := HttpClient.Do(req)
	if err != nil {
		return nil, false, err // network hiccup: keep polling
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	switch resp.StatusCode {
	case http.StatusAccepted:
		return nil, false, nil
	case http.StatusForbidden:
		var dr struct {
			Status string `json:"status"`
			Reason string `json:"reason"`
		}
		_ = json.Unmarshal(body, &dr)
		if dr.Status == "forbidden" {
			return nil, true, fmt.Errorf("server refused the request: %s", dr.Reason)
		}
		if dr.Reason != "" {
			return nil, true, fmt.Errorf("%w: %s", ErrLoginDenied, dr.Reason)
		}
		return nil, true, ErrLoginDenied
	case http.StatusNotFound, http.StatusGone:
		return nil, true, ErrLoginExpired
	case http.StatusOK:
		// handled below
	default:
		return nil, false, fmt.Errorf("server returned HTTP %d", resp.StatusCode)
	}

	var pr struct {
		Status    string    `json:"status"`
		SessionID string    `json:"session_id"`
		Key       string    `json:"key"` // base64, 32 bytes
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(body, &pr); err != nil {
		return nil, false, fmt.Errorf("unexpected response: %w", err)
	}
	if strings.ToLower(pr.Status) != "approved" {
		return nil, false, nil
	}
	key, err := base64.StdEncoding.DecodeString(pr.Key)
	if err != nil || len(key) != 32 || pr.SessionID == "" {
		return nil, true, errors.New("server returned an invalid session")
	}
	s := &SessionInfo{ID: pr.SessionID, ExpiresAt: pr.ExpiresAt}
	copy(s.Key[:], key)
	return s, true, nil
}

// DeleteSession revokes the session on the server (best effort, used on sign-out).
func DeleteSession(ctx context.Context, url, id string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, url+"/session", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Session-ID", id)
	resp, err := HttpClient.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}
