package login

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// NOTE: the login endpoint path is an assumption; confirm it from the
// browser's Network tab and change if needed.
const LoginEndpoint = "https://www.sohobcom.ye/api/auth/login"

type CookieInfo struct {
	Expires  string `json:"expires,omitempty"`
	HTTPOnly bool   `json:"httpOnly"`
	Path     string `json:"path,omitempty"`
	SameSite string `json:"samesite,omitempty"`
	Secure   bool   `json:"secure"`
	Value    string `json:"value"`
}

// LoginResult is serialized as {"Response Cookies": {"<name>": {...}}}.
type LoginResult struct {
	ResponseCookies map[string]CookieInfo `json:"Response Cookies"`
	UserID          string                `json:"User ID"`
}

var (
	ErrTwoFactorRequired        = errors.New("two-factor authentication required")
	ErrAccountSelectionRequired = errors.New("account selection required")
)

func sameSiteString(s http.SameSite) string {
	switch s {
	case http.SameSiteLaxMode:
		return "Lax"
	case http.SameSiteStrictMode:
		return "Strict"
	case http.SameSiteNoneMode:
		return "None"
	}
	return ""
}

// Login posts {"email","password"} and returns the response cookies
// (e.g. auth-session) in the JSON shape the browser would store.
func Login(ctx context.Context, httpClient *http.Client, email, password, csrf string) (*LoginResult, error) {
	return login(ctx, httpClient, LoginEndpoint, email, password, csrf)
}

func login(ctx context.Context, httpClient *http.Client, endpoint, email, password, csrf string) (*LoginResult, error) {
	if email == "" || password == "" {
		return nil, errors.New("email and password are required")
	}
	if csrf == "" {
		return nil, errors.New("client_csrf is empty")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}

	payload, err := json.Marshal(map[string]string{"email": email, "password": password})
	if err != nil {
		return nil, fmt.Errorf("encode body: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.AddCookie(&http.Cookie{Name: "client_csrf", Value: csrf})

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 5<<20))

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("login failed: status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var lr struct {
		Success                  bool `json:"success"`
		RequiresTwoFactor        bool `json:"requiresTwoFactor"`
		RequiresAccountSelection bool `json:"requiresAccountSelection"`
		User                     struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	if err := json.Unmarshal(body, &lr); err != nil {
		return nil, fmt.Errorf("decode login response: %w", err)
	}
	if !lr.Success {
		return nil, fmt.Errorf("login unsuccessful: %s", strings.TrimSpace(string(body)))
	}
	if lr.RequiresTwoFactor {
		return nil, ErrTwoFactorRequired
	}
	if lr.RequiresAccountSelection {
		return nil, ErrAccountSelectionRequired
	}
	if lr.User.ID == "" {
		return nil, errors.New("login response has no user id")
	}

	res := &LoginResult{ResponseCookies: map[string]CookieInfo{}, UserID: lr.User.ID}
	for _, c := range resp.Cookies() {
		info := CookieInfo{
			HTTPOnly: c.HttpOnly,
			Path:     c.Path,
			SameSite: sameSiteString(c.SameSite),
			Secure:   c.Secure,
			Value:    c.Value,
		}
		if !c.Expires.IsZero() {
			info.Expires = c.Expires.UTC().Format("2006-01-02T15:04:05.000Z")
		}
		res.ResponseCookies[c.Name] = info
	}
	if len(res.ResponseCookies) == 0 {
		return nil, errors.New("login succeeded but no cookies were returned")
	}
	return res, nil
}

// JSON returns the result as indented JSON.
func (r *LoginResult) JSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "\t")
}

// Session returns the auth-session cookie value ("" if missing).
func (r *LoginResult) Session() string {
	return r.ResponseCookies["auth-session"].Value
}

// ApplyTo adds all login cookies (auth-session, ...) to an outgoing request.
func (r *LoginResult) ApplyTo(req *http.Request) {
	for name, c := range r.ResponseCookies {
		req.AddCookie(&http.Cookie{Name: name, Value: c.Value})
	}
}
