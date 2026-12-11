package verification

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type AcceptTermsRequest struct {
	AcceptPlatformTerms  bool   `json:"acceptPlatformTerms"`
	AcceptSlaTerms       bool   `json:"acceptSlaTerms"`
	PlatformTermsVersion string `json:"platformTermsVersion"`
	SlaVersion           string `json:"slaVersion"`
}

func acceptTerms(ctx context.Context, httpClient *http.Client, endpoint string, authSession, csrf string) error {
	if authSession == "" || csrf == "" {
		return errors.New("auth-session and client_csrf are required")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}

	payload, err := json.Marshal(AcceptTermsRequest{
		AcceptPlatformTerms:  true,
		AcceptSlaTerms:       true,
		PlatformTermsVersion: "v1",
		SlaVersion:           "v1",
	})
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

	if resp.StatusCode != 400 {
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return fmt.Errorf("accept terms failed: status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
	}

	return nil
}

func uploadDocument(ctx context.Context, httpClient *http.Client, endpoint, documentType, filePath, authSession, csrf string) error {
	if authSession == "" || csrf == "" {
		return errors.New("auth-session and client_csrf are required")
	}
	if documentType == "" {
		return errors.New("documentType is required")
	}
	if filePath == "" {
		return errors.New("filePath is required")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}

	f, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("open file: %w", err)
	}
	defer f.Close()

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)

	if err := mw.WriteField("documentType", documentType); err != nil {
		return fmt.Errorf("write documentType field: %w", err)
	}

	partHeader := make(textproto.MIMEHeader)
	partHeader.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s"`, filepath.Base(filePath)))
	partHeader.Set("Content-Type", "image/png")

	part, err := mw.CreatePart(partHeader)
	if err != nil {
		return fmt.Errorf("create file part: %w", err)
	}
	if _, err := io.Copy(part, f); err != nil {
		return fmt.Errorf("copy file content: %w", err)
	}
	if err := mw.Close(); err != nil {
		return fmt.Errorf("close multipart writer: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, &buf)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	// مهم: multipart لا يستخدم application/json
	req.Header.Set("Content-Type", mw.FormDataContentType())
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
		return fmt.Errorf("upload document failed: status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	return nil
}

func submitVerification(ctx context.Context, httpClient *http.Client, endpoint, authSession, csrf string) error {
	if authSession == "" || csrf == "" {
		return errors.New("auth-session and client_csrf are required")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, http.NoBody)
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
		return fmt.Errorf("submit verification failed: status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	return nil
}

func VerificationLifeCycle(
	ctx context.Context,
	httpClient *http.Client,
	email string,
	authSession, csrf string,
	logger *slog.Logger,
) error {
	if logger == nil {
		logger = slog.Default()
	}

	const baseURL = "https://www.sohobcom.ye/api/auth/account-verification"

	// ---------- 1) accept terms ----------
	if err := acceptTerms(ctx, httpClient, baseURL+"/accept-terms", authSession, csrf); err != nil {
		logger.Error("request failed",
			"request", email,
			"status", 400,
			"reason", err)
		return fmt.Errorf("acceptTerms: %w", err)
	}
	// ---------- 2) upload 3 documents concurrently ----------
	documents := []struct {
		docType  string
		filePath string
	}{
		{docType: "personal_id_front", filePath: "test.png"},
		{docType: "personal_id_back", filePath: "test.png"},
		{docType: "id_selfie", filePath: "test.png"},
	}

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)

	for _, d := range documents {
		d := d
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := uploadDocument(ctx, httpClient, baseURL+"/documents", d.docType, d.filePath, authSession, csrf)
			if err != nil {
				logger.Error("request failed",
					"request", "uploadDocument:"+d.docType,
					"status", 400,
					"reason", err)
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s: %w", d.docType, err))
				mu.Unlock()
				return
			}

		}()
	}
	wg.Wait()

	if len(errs) > 0 {
		return fmt.Errorf("upload documents failed: %w", errors.Join(errs...))
	}

	// ---------- 3) submit ----------
	if err := submitVerification(ctx, httpClient, baseURL+"/submit", authSession, csrf); err != nil {
		logger.Error("request failed",
			"request", "submitVerification",
			"status", 400,
			"reason", err)
		return fmt.Errorf("submitVerification: %w", err)
	}
	logger.Info("request succeeded",
		"request", email,
		"status", 200,
		"reason", nil)
	time.Sleep(30 * time.Second)
	return nil
}
