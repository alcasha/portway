package main

// Server-driven login for the desktop / terminal client.
//
//	GET  /login?request_id=<id>     confirmation page showing a short code
//	POST /login                     -> 302 to Keycloak (authorization-code flow, confidential client)
//	GET  /callback?code&state       Keycloak redirects back here; server exchanges the code
//	                                using the client secret and verifies the access token
//	GET  /login/pool?request_id=<id>  polled by the client (header X-Poll-Secret)
//	                                202 pending | 403 denied | 200 session (delivered once)
//
// Keycloak: KEYCLOAK_REDIRECT_URL must be this server's public https://<host>/callback
// and must be listed in the client's "Valid redirect URIs".

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"

	"github.com/alcasha/portway/libs/oidc"
	"github.com/alcasha/portway/libs/protocol"
	"github.com/alcasha/portway/server/session"
)

const (
	loginTTL         = 10 * time.Minute
	maxPendingLogins = 10000
	stateCookieName  = "tunnel_login_state"
)

var requestIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ---------------------------------------------------------------- store

type loginStatus int

const (
	loginPending loginStatus = iota
	loginApproved
	loginDenied
)

type pendingLogin struct {
	pollHash  [32]byte // sha256 of the client's poll secret, set on the first poll
	hasHash   bool
	state     string // OAuth state for the browser leg
	status    loginStatus
	email     string
	reason    string // why it was denied (shown to the client)
	createdAt time.Time
}

type loginStore struct {
	mu      sync.Mutex
	byID    map[string]*pendingLogin
	byState map[string]string // state -> request id
}

func newLoginStore() *loginStore {
	s := &loginStore{byID: map[string]*pendingLogin{}, byState: map[string]string{}}
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for range t.C {
			s.cleanup()
		}
	}()
	return s
}

func (s *loginStore) cleanup() {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := time.Now().Add(-loginTTL)
	for id, p := range s.byID {
		if p.createdAt.Before(cutoff) {
			delete(s.byState, p.state)
			delete(s.byID, id)
		}
	}
}

// getLocked returns the entry for id, creating it if needed (nil when full).
// Caller holds s.mu.
func (s *loginStore) getLocked(id string) *pendingLogin {
	p := s.byID[id]
	if p == nil {
		if len(s.byID) >= maxPendingLogins {
			return nil
		}
		p = &pendingLogin{createdAt: time.Now()}
		s.byID[id] = p
	}
	return p
}

func (s *loginStore) finish(p *pendingLogin, st loginStatus, email, reason string) {
	s.mu.Lock()
	p.status, p.email, p.reason = st, email, reason
	s.mu.Unlock()
}

// ---------------------------------------------------------------- helpers

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failing is unrecoverable
	}
	return hex.EncodeToString(b)
}

// userCode must match the client's userCode().
func userCode(id string) string {
	return strings.ToUpper(id[:4] + "-" + id[4:8])
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

var pageTmpl = template.Must(template.New("page").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Tunnel sign-in</title>
<style>
 body{font-family:system-ui,sans-serif;background:#1a1b26;color:#c0caf5;display:grid;place-items:center;min-height:100vh;margin:0}
 main{background:#292e42;padding:2rem 2.5rem;border-radius:14px;max-width:26rem;width:100%;box-sizing:border-box;text-align:center}
 .code{font:700 2rem ui-monospace,monospace;letter-spacing:.15em;color:#e0af68;margin:1rem 0}
 button{background:#7aa2f7;color:#1a1b26;border:0;border-radius:8px;padding:.7rem 1.4rem;font-size:1rem;cursor:pointer;width:100%}
 button.secondary{background:#414868;color:#c0caf5}
 input[type=password]{width:100%;box-sizing:border-box;padding:.65rem .8rem;border-radius:8px;border:1px solid #414868;background:#1a1b26;color:#c0caf5;font-size:.95rem;margin-bottom:.75rem}
 .divider{margin:1.1rem 0;color:#565f89;font-size:.85rem}
 .err{color:#f7768e;font-size:.9rem;margin:.5rem 0}
 p{color:#9aa5ce}
</style></head><body><main>
{{if .Code}}
 <h2>Sign in to Tunnel</h2>
 <p>Check that this code matches the one shown in your app:</p>
 <div class="code">{{.Code}}</div>
 {{if .Error}}<p class="err">{{.Error}}</p>{{end}}
 {{if .HasRemote}}
 <form method="post" action="/login">
  <input type="hidden" name="request_id" value="{{.ID}}">
  <button type="submit">Continue with SSO</button>
 </form>
 {{end}}
 {{if and .HasRemote .HasLocal}}<div class="divider">or</div>{{end}}
 {{if .HasLocal}}
 <form method="post" action="/login">
  <input type="hidden" name="request_id" value="{{.ID}}">
  <input type="password" name="local_token" placeholder="Enter local access token" autocomplete="current-password" required>
  <button type="submit" {{if .HasRemote}}class="secondary"{{end}}>Sign in with local token</button>
 </form>
 {{end}}
 <p>Didn't start this from the Tunnel app? Close this page.</p>
{{else}}
 <h2>{{.Title}}</h2><p>{{.Message}}</p>
  <p id="closeHint">This tab will close in 3 seconds…</p>
 <script>
   (function () {
     var hint = document.getElementById('closeHint');
     var secs = 3;

     var tick = setInterval(function () {
       secs--;
       if (secs > 0) {
         hint.textContent = 'This tab will close in ' + secs + ' second' + (secs === 1 ? '' : 's') + '…';
       } else {
         clearInterval(tick);
         hint.textContent = 'Closing…';
         window.close(); // works only if window.opener is set
         // If close was blocked, replace with a manual hint after a short delay.
         setTimeout(function () {
           hint.textContent = 'You can close this tab now.';
         }, 100);
       }
     }, 1000);
   })();
 </script>
{{end}}
</main></body></html>`))

func renderPage(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = pageTmpl.Execute(w, data)
}

// ---------------------------------------------------------------- handlers

type loginPageData struct {
	ID        string
	Code      string
	HasLocal  bool
	HasRemote bool
	Error     string
	Title     string
	Message   string
}

// handleLogin: GET shows the confirmation page, POST handles local token auth or starts the SSO redirect.
func handleLogin(store *loginStore, auth *oidc.Auth, oc *oauth2.Config, w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		id := r.URL.Query().Get("request_id")
		if !requestIDRe.MatchString(id) {
			renderPage(w, http.StatusBadRequest, loginPageData{Title: "Invalid link", Message: "This sign-in link is not valid."})
			return
		}
		renderPage(w, http.StatusOK, loginPageData{
			ID:        id,
			Code:      userCode(id),
			HasLocal:  auth.HasLocal(),
			HasRemote: auth.HasRemote(),
		})

	case http.MethodPost:
		id := r.FormValue("request_id")
		if !requestIDRe.MatchString(id) {
			http.Error(w, "Invalid request", http.StatusBadRequest)
			return
		}

		if localToken := strings.TrimSpace(r.FormValue("local_token")); localToken != "" {
			if !auth.HasLocal() {
				http.Error(w, "Local authentication is not enabled", http.StatusBadRequest)
				return
			}
			user, ok := auth.VerifyLocalToken(localToken)
			if !ok {
				renderPage(w, http.StatusUnauthorized, loginPageData{
					ID:        id,
					Code:      userCode(id),
					HasLocal:  auth.HasLocal(),
					HasRemote: auth.HasRemote(),
					Error:     "Invalid local access token.",
				})
				return
			}
			store.mu.Lock()
			p := store.getLocked(id)
			if p == nil {
				store.mu.Unlock()
				http.Error(w, "Too many pending logins, try again later", http.StatusServiceUnavailable)
				return
			}
			if p.status != loginPending {
				store.mu.Unlock()
				renderPage(w, http.StatusGone, loginPageData{Title: "Link already used", Message: "Start a new sign-in from the app."})
				return
			}
			store.mu.Unlock()

			store.finish(p, loginApproved, user, "")
			log.Printf("[Login] %s approved a local sign-in", user)
			renderPage(w, http.StatusOK, loginPageData{Title: "You're signed in", Message: "You can close this tab and return to the app."})
			return
		}

		if !auth.HasRemote() {
			renderPage(w, http.StatusBadRequest, loginPageData{
				ID:        id,
				Code:      userCode(id),
				HasLocal:  auth.HasLocal(),
				HasRemote: false,
				Error:     "Please enter your local access token.",
			})
			return
		}

		state := randomHex(16)

		store.mu.Lock()
		p := store.getLocked(id)
		if p == nil {
			store.mu.Unlock()
			http.Error(w, "Too many pending logins, try again later", http.StatusServiceUnavailable)
			return
		}
		if p.status != loginPending {
			store.mu.Unlock()
			renderPage(w, http.StatusGone, loginPageData{Title: "Link already used", Message: "Start a new sign-in from the app."})
			return
		}
		delete(store.byState, p.state) // allow retrying: invalidate the previous attempt
		p.state = state
		store.byState[state] = id
		store.mu.Unlock()

		http.SetCookie(w, &http.Cookie{
			Name:     stateCookieName,
			Value:    state,
			Path:     "/",
			MaxAge:   int(loginTTL.Seconds()),
			HttpOnly: true,
			Secure:   r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
			SameSite: http.SameSiteLaxMode,
		})
		http.Redirect(w, r, oc.AuthCodeURL(state), http.StatusFound)

	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleCallback: Keycloak sends the browser back here with ?code&state.
func handleCallback(store *loginStore, auth *oidc.Auth, oc *oauth2.Config, w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state := q.Get("state")

	ck, err := r.Cookie(stateCookieName)
	if state == "" || err != nil || subtle.ConstantTimeCompare([]byte(ck.Value), []byte(state)) != 1 {
		renderPage(w, http.StatusBadRequest, map[string]string{"Title": "Sign-in failed", "Message": "This sign-in attempt is invalid or expired. Start again from the app."})
		return
	}
	http.SetCookie(w, &http.Cookie{Name: stateCookieName, Value: "", Path: "/", MaxAge: -1})

	store.mu.Lock()
	id, ok := store.byState[state]
	delete(store.byState, state) // single use
	p := store.byID[id]
	store.mu.Unlock()
	if !ok || p == nil {
		renderPage(w, http.StatusBadRequest, map[string]string{"Title": "Sign-in failed", "Message": "This sign-in attempt expired. Start again from the app."})
		return
	}

	if q.Get("error") != "" {
		log.Printf("[Login] Provider returned error=%q: %s", q.Get("error"), q.Get("error_description"))
		store.finish(p, loginDenied, "", "cancelled or refused on the sign-in page")
		renderPage(w, http.StatusForbidden, map[string]string{"Title": "Sign-in cancelled", "Message": "You can close this tab."})
		return
	}

	tok, err := oc.Exchange(r.Context(), q.Get("code"))
	if err != nil {
		log.Printf("[Login] code exchange failed: %v", err)
		store.finish(p, loginDenied, "", "server could not exchange the code with the auth provider (check client secret / redirect URL)")
		renderPage(w, http.StatusBadGateway, map[string]string{"Title": "Sign-in failed", "Message": "Could not complete sign-in. Try again from the app."})
		return
	}
	email, err := auth.VerifyOAuthToken(r.Context(), tok)
	if err != nil {
		log.Printf("[Login] token verification failed: %v", err)
		store.finish(p, loginDenied, "", "server rejected the token (issuer / audience / allowlist)")
		renderPage(w, http.StatusForbidden, map[string]string{"Title": "Sign-in failed", "Message": "Your account is not allowed to use this service."})
		return
	}

	store.finish(p, loginApproved, email, "")
	log.Printf("[Login] %s approved a sign-in", email)
	renderPage(w, http.StatusOK, map[string]string{"Title": "You're signed in", "Message": "You can close this tab and return to the app."})
}

// pollApproved is the 200 body: status plus the usual session fields.
type pollApproved struct {
	Status string `json:"status"`
	sessionResponse
}

// handleLoginPoll: polled by the client. The session is created and handed over once.
func handleLoginPoll(store *loginStore, sessions *session.Manager, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := r.URL.Query().Get("request_id")
	secret := r.Header.Get("X-Poll-Secret")
	headerVal := r.Header.Get("X-Encrypted")
	if headerVal == "" {
		fmt.Println("Error: X-Encrypted header is missing")
		return
	}

	// 2. Parse the string ("1") back into a standard integer (1)
	num, err := strconv.Atoi(headerVal)
	if err != nil {
		fmt.Println("Error: Header value is not a valid number")
		return
	}
	if num < 0 || num > 2 {
		fmt.Println("Error: Invalid encryption algorithm ID")
		return
	}
	algo := protocol.EncryptionAlgorithm(num)
	if !requestIDRe.MatchString(id) || len(secret) < 32 {
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}
	sum := sha256.Sum256([]byte(secret))

	store.mu.Lock()
	p := store.getLocked(id)
	if p == nil {
		store.mu.Unlock()
		http.Error(w, "Too many pending logins, try again later", http.StatusServiceUnavailable)
		return
	}
	// The first poll binds the request to this client's secret.
	if !p.hasHash {
		p.pollHash, p.hasHash = sum, true
	} else if subtle.ConstantTimeCompare(p.pollHash[:], sum[:]) != 1 {
		store.mu.Unlock()
		log.Printf("[Login] poll for %s rejected: poll secret mismatch", id[:8])
		writeJSON(w, http.StatusForbidden, map[string]string{"status": "forbidden", "reason": "poll secret mismatch"})
		return
	}
	status, email, reason := p.status, p.email, p.reason
	if status != loginPending { // result is delivered exactly once
		delete(store.byState, p.state)
		delete(store.byID, id)
	}
	store.mu.Unlock()

	switch status {
	case loginPending:
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "pending"})
	case loginDenied:
		writeJSON(w, http.StatusForbidden, map[string]string{"status": "denied", "reason": reason})
	case loginApproved:
		s, err := sessions.Create(email, getClientIP(r), algo)
		if err != nil {
			http.Error(w, "Failed to create session", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, pollApproved{
			Status: "approved",
			sessionResponse: sessionResponse{
				SessionID:     s.ID,
				Key:           base64.StdEncoding.EncodeToString(s.Key[:]),
				ExpiresAt:     s.AbsoluteExpiresAt,
				IdleExpiresAt: s.IdleExpiresAt,
			},
		})
	}
}
