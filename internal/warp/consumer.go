package warp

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
	"time"
)

// consumerRegURL is the regular (free / WARP+) registration endpoint, the same
// one used by ProtonVPN-Next-WEB src/lib/warp.js.
const consumerRegURL = "https://api.cloudflareclient.com/v0a2158/reg"

// ConsumerRegURL returns the consumer registration URL, honoring
// AWGWARPZT_CONSUMER_REG_URL (used by tests).
func ConsumerRegURL() string {
	if v := os.Getenv("AWGWARPZT_CONSUMER_REG_URL"); v != "" {
		return v
	}
	return consumerRegURL
}

// RegisterConsumer registers a regular Cloudflare WARP device. No account or
// token is required; the returned device token is kept only so the device
// can be managed later and is never logged.
func RegisterConsumer(ctx context.Context, client *http.Client) (*Device, error) {
	u := ConsumerRegURL()
	if !strings.HasPrefix(u, "https://") {
		return nil, errors.New("registration URL must use https")
	}
	priv, pub, err := generateKeypair()
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]any{
		"key":          pub,
		"install_id":   "",
		"fcm_token":    "",
		"tos":          time.Now().UTC().Format("2006-01-02T15:04:05.000Z07:00"),
		"type":         "Android",
		"locale":       "en_US",
		"warp_enabled": true,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "okhttp/4.12.0")
	req.Header.Set("CF-Client-Version", "a-6.30-3596")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("registration failed: HTTP %d", resp.StatusCode)
	}
	var parsed regResponse
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, err
	}
	dev, err := toDevice(priv, &parsed)
	if err != nil {
		return nil, err
	}
	dev.Consumer = true
	return dev, nil
}
