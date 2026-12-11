// Package proton creates guest (credential-less) Proton VPN sessions and
// renders WireGuard / AmneziaWG configs for Proton servers, ported from
// ProtonVPN-Next-WEB (src/lib/{api,auth,spoof,crypto,cert,servers,conf,awg}.js).
//
// Security: session tokens and the WireGuard private key are kept only in the
// 0600 profile store and are never logged or included in error messages.
package proton

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

// AppVersion is the Proton VPN Android version the client identifies as.
const AppVersion = "5.18.75.1"

const defaultAPI = "https://vpn-api.proton.me"

// Proton API response codes.
const (
	CodeOK                = 1000
	CodeHumanVerification = 9001
	CodeCaptchaExpired    = 12087
)

// maxResponse bounds API responses; the logical server list is a few MB.
const maxResponse = 32 << 20

// APIBase returns the API base URL, honoring AWGWARPZT_PROTON_API.
func APIBase() string {
	if v := os.Getenv("AWGWARPZT_PROTON_API"); v != "" {
		return strings.TrimRight(v, "/")
	}
	return defaultAPI
}

// APIError is a Proton API error response.
type APIError struct {
	Code    int
	Status  int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("Proton API error %d (HTTP %d): %s", e.Code, e.Status, e.Message)
}

// NeedsVerification reports whether Proton asked for a captcha.
func (e *APIError) NeedsVerification() bool {
	return e.Code == CodeHumanVerification || e.Code == CodeCaptchaExpired
}

// Unauthorized reports whether the access token was rejected.
func (e *APIError) Unauthorized() bool { return e.Status == http.StatusUnauthorized }

// Client talks to the Proton VPN API.
type Client struct {
	HTTP *http.Client
	Base string // empty uses APIBase()
}

type auth struct{ uid, token string }

func (c *Client) call(ctx context.Context, method, path string, p DeviceProfile, a auth, body, out any) error {
	base := c.Base
	if base == "" {
		base = APIBase()
	}
	if !strings.HasPrefix(base, "https://") {
		return errors.New("Proton API URL must use https")
	}
	var rd io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent(p))
	req.Header.Set("x-pm-appversion", "android-vpn@"+AppVersion+"-dev+play")
	req.Header.Set("x-pm-apiversion", "4")
	req.Header.Set("Accept", "application/vnd.protonmail.v1+json")
	req.Header.Set("Content-Type", "application/json")
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	if a.uid != "" {
		req.Header.Set("x-pm-uid", a.uid)
	}
	client := c.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return err
	}
	var env struct {
		Code  *int   `json:"Code"`
		Error string `json:"Error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.Code == nil {
		return fmt.Errorf("non-API response from Proton (HTTP %d)", resp.StatusCode)
	}
	if *env.Code != CodeOK {
		return &APIError{Code: *env.Code, Status: resp.StatusCode, Message: env.Error}
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}
