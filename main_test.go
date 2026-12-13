package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// setupTest resets the package globals the handlers depend on.
func setupTest(t *testing.T) {
	t.Helper()
	cfg = config{port: "8080", user: "admin", pass: "secret"}
	sessions = newSessionStore()
}

func TestLoadConfigDefaults(t *testing.T) {
	t.Setenv("PORT", "")
	t.Setenv("APP_USER", "")
	t.Setenv("APP_PASS", "x")
	got := loadConfig()
	if got.port != "8080" || got.user != "admin" {
		t.Fatalf("defaults: got %+v", got)
	}
}

func TestLoadConfigFromEnv(t *testing.T) {
	t.Setenv("PORT", "9090")
	t.Setenv("APP_USER", "alice")
	t.Setenv("APP_PASS", "hunter2")
	got := loadConfig()
	if got.port != "9090" || got.user != "alice" || got.pass != "hunter2" {
		t.Fatalf("env: got %+v", got)
	}
}

func TestSessionCreateValidRevoke(t *testing.T) {
	s := newSessionStore()
	token := s.create()
	if token == "" || !s.valid(token) {
		t.Fatalf("new session should be valid")
	}
	if s.valid("") || s.valid("nope") {
		t.Fatalf("empty/unknown token should be invalid")
	}
	s.revoke(token)
	if s.valid(token) {
		t.Fatalf("revoked session should be invalid")
	}
}

func TestSessionExpired(t *testing.T) {
	s := newSessionStore()
	token := s.create()
	s.mu.Lock()
	s.sessions[token] = time.Now().Add(-time.Hour)
	s.mu.Unlock()
	if s.valid(token) {
		t.Fatalf("expired session should be invalid")
	}
}

func TestHandleIndexRedirectsWhenLoggedOut(t *testing.T) {
	setupTest(t)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handleIndex(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("want 302, got %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/login" {
		t.Fatalf("want redirect to /login, got %q", loc)
	}
}

func TestHandleLoginWrongPassword(t *testing.T) {
	setupTest(t)
	form := url.Values{"username": {"admin"}, "password": {"wrong"}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handleLogin(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", rec.Code)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("failed login should not set a session cookie")
	}
}

func TestHandleLoginSuccessSetsCookie(t *testing.T) {
	setupTest(t)
	form := url.Values{"username": {"admin"}, "password": {"secret"}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handleLogin(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("want 302, got %d", rec.Code)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "session" || cookies[0].Value == "" {
		t.Fatalf("want one session cookie, got %v", cookies)
	}
	if !cookies[0].HttpOnly {
		t.Fatalf("session cookie should be HttpOnly")
	}
	// The cookie from a successful login must actually authenticate.
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.AddCookie(cookies[0])
	rec2 := httptest.NewRecorder()
	handleIndex(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("logged-in index: want 200, got %d", rec2.Code)
	}
}

func authedRequest(t *testing.T, method, target, body string) *http.Request {
	t.Helper()
	token := sessions.create()
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, target, nil)
	} else {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
	}
	req.AddCookie(&http.Cookie{Name: "session", Value: token})
	return req
}

func TestHandleFetchRequiresLogin(t *testing.T) {
	setupTest(t)
	req := httptest.NewRequest(http.MethodPost, "/api/fetch", strings.NewReader(`{"protocol":"http","count":1}`))
	rec := httptest.NewRecorder()
	handleFetch(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", rec.Code)
	}
}

func TestHandleFetchRejectsBadProtocolAndCountry(t *testing.T) {
	setupTest(t)
	for _, tc := range []struct {
		body string
		want string
	}{
		{`{"protocol":"ftp","count":10}`, "protocol must be"},
		{`{"protocol":"http","country":"USA","count":10}`, "country must be"},
		{`{"protocol":"http","country":"H","count":10}`, "country must be"},
	} {
		req := authedRequest(t, http.MethodPost, "/api/fetch", tc.body)
		rec := httptest.NewRecorder()
		handleFetch(rec, req)
		var resp fetchResp
		if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if resp.OK || !strings.Contains(resp.Error, tc.want) {
			t.Fatalf("body %s: want error containing %q, got %+v", tc.body, tc.want, resp)
		}
	}
}

func TestHandleTestRejectsBadAddress(t *testing.T) {
	setupTest(t)
	req := authedRequest(t, http.MethodPost, "/api/test", `{"proxy":"not-an-address"}`)
	rec := httptest.NewRecorder()
	handleTest(rec, req)
	var resp testResp
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.OK || resp.Error != "bad proxy address" {
		t.Fatalf("want bad proxy address error, got %+v", resp)
	}
}
