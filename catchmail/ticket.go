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

const TicketsEndpoint = "https://www.sohobcom.ye/api/whmcs/tickets"

type TicketRequest struct {
	ClientID     string `json:"clientId"`
	Subject      string `json:"subject"`
	Message      string `json:"message"`
	Priority     string `json:"priority"` // e.g. "High"
	DepartmentID string `json:"departmentId"`
	Lang         string `json:"lang"` // e.g. "ar"
}

// CreateTicket sends POST /api/whmcs/tickets with the auth-session and
// client_csrf cookies. It succeeds only if the response is {"success":true}.
func CreateTicket(ctx context.Context, httpClient *http.Client, t TicketRequest, authSession, csrf string) error {
	return createTicket(ctx, httpClient, TicketsEndpoint, t, authSession, csrf)
}

func createTicket(ctx context.Context, httpClient *http.Client, endpoint string, t TicketRequest, authSession, csrf string) error {
	if authSession == "" || csrf == "" {
		return errors.New("auth-session and client_csrf are required")
	}
	if t.ClientID == "" || t.Subject == "" || t.Message == "" || t.DepartmentID == "" {
		return errors.New("clientId, subject, message and departmentId are required")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}

	payload, err := json.Marshal(t)
	if err != nil {
		return fmt.Errorf("encode body: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.AddCookie(&http.Cookie{Name: "auth-session", Value: authSession})
	req.AddCookie(&http.Cookie{Name: "client_csrf", Value: csrf})
	req.Header.Set("X-CSRF-Token", csrf)

	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 5<<20))
	if err != nil {
		return fmt.Errorf("read body: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("create ticket failed: status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var r struct {
		Success bool `json:"success"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	if !r.Success {
		return fmt.Errorf("create ticket unsuccessful: %s", strings.TrimSpace(string(body)))
	}
	return nil
}
