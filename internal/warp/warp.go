// Package warp registers Cloudflare WARP Zero Trust devices.
//
// Security: the Access JWT is only sent in the Cf-Access-Jwt-Assertion header
// over HTTPS and is never persisted. The generated X25519 private key never
// leaves the machine except inside the rendered config.
package warp

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// Zero Trust devices must be registered on the Zero Trust API host used by
	// the official Cloudflare One Agent. The consumer host accepts the request
	// but hands back the consumer peer (162.159.192.x, consumer public key),
	// which silently drops handshakes from Zero Trust devices.
	defaultRegURL  = "https://zero-trust-client.cloudflareclient.com/v0a2158/reg"
	fallbackRegURL = "https://api.cloudflareclient.com/v0a2158/reg"
)

// Device is a registered WARP device with the material needed to render a config.
type Device struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"peer_public_key"`
	Endpoint   string `json:"endpoint"`
	AddressV4  string `json:"address_v4"`
	AddressV6  string `json:"address_v6,omitempty"`
	Reserved   []int  `json:"reserved"`
	DeviceID   string `json:"device_id,omitempty"`
	Token      string `json:"device_token,omitempty"`
	// Consumer marks a regular (non Zero Trust) WARP device.
	Consumer bool `json:"consumer,omitempty"`
}

// peerEndpoint is the WARP peer endpoint block. For Zero Trust devices V4/V6
// carry the real tunnel address (162.159.193.x / 2606:4700:100::) with a
// placeholder port 0, while Host is the generic engage.cloudflareclient.com
// name that resolves to the consumer range and never answers ZT handshakes.
type peerEndpoint struct {
	Host  string `json:"host"`
	V4    string `json:"v4"`
	V6    string `json:"v6"`
	Ports []int  `json:"ports"`
}

// pickEndpoint returns ip:port for the tunnel, preferring the explicit IPv4
// address over the hostname.
func pickEndpoint(e peerEndpoint) (string, error) {
	port := 0
	if reHostPort.MatchString(e.Host) {
		port, _ = strconv.Atoi(e.Host[strings.LastIndex(e.Host, ":")+1:])
	}
	if port < 1 || port > 65535 {
		port = 0
		for _, p := range e.Ports {
			if p >= 1 && p <= 65535 {
				port = p
				break
			}
		}
	}
	if port == 0 {
		port = 2408
	}
	if v4 := e.V4; v4 != "" {
		if i := strings.LastIndex(v4, ":"); i >= 0 {
			v4 = v4[:i]
		}
		if validIPv4(v4) {
			return v4 + ":" + strconv.Itoa(port), nil
		}
	}
	if !reHostPort.MatchString(e.Host) {
		return "", errors.New("invalid WARP response: no endpoint")
	}
	return e.Host[:strings.LastIndex(e.Host, ":")] + ":" + strconv.Itoa(port), nil
}

type regResponse struct {
	ID     string `json:"id"`
	Token  string `json:"token"`
	Config struct {
		ClientID string `json:"client_id"`
		Peers    []struct {
			PublicKey string       `json:"public_key"`
			Endpoint  peerEndpoint `json:"endpoint"`
		} `json:"peers"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

var (
	reKey      = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)
	reHostPort = regexp.MustCompile(`^(?:[a-zA-Z0-9.-]+|\[[a-fA-F0-9:]+\]):[0-9]{1,5}$`)
	reIPv4     = regexp.MustCompile(`^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$`)
)

// RegURL returns the WARP registration URL, honoring AWGWARPZT_REG_URL.
func RegURL() string {
	if v := os.Getenv("AWGWARPZT_REG_URL"); v != "" {
		return v
	}
	return defaultRegURL
}

func generateKeypair() (string, string, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()),
		base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", b), nil
}

// Register registers a new WARP device using a Cloudflare Zero Trust JWT.
func Register(ctx context.Context, client *http.Client, jwt string) (*Device, error) {
	jwt = strings.TrimSpace(jwt)
	if jwt == "" {
		return nil, errors.New("empty token")
	}
	priv, pub, err := generateKeypair()
	if err != nil {
		return nil, err
	}
	installID, err := randomHex(11)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]any{
		"key":           pub,
		"install_id":    installID,
		"fcm_token":     "",
		"tos":           time.Now().UTC().Format("2006-01-02T15:04:05.000Z07:00"),
		"model":         "PC",
		"serial_number": installID,
		"locale":        "en_US",
		"type":          "Linux",
	})
	if err != nil {
		return nil, err
	}
	urls := []string{RegURL()}
	if urls[0] == defaultRegURL {
		urls = append(urls, fallbackRegURL)
	}
	var lastErr error
	for _, u := range urls {
		if !strings.HasPrefix(u, "https://") {
			return nil, errors.New("registration URL must use https")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "okhttp/3.12.1")
		req.Header.Set("CF-Client-Version", "a-6.30-3596")
		req.Header.Set("Cf-Access-Jwt-Assertion", jwt)
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("registration failed: HTTP %d", resp.StatusCode)
			continue
		}
		var parsed regResponse
		if err := json.Unmarshal(data, &parsed); err != nil {
			lastErr = err
			continue
		}
		dev, err := toDevice(priv, &parsed)
		if err != nil {
			lastErr = err
			continue
		}
		return dev, nil
	}
	if lastErr == nil {
		lastErr = errors.New("registration failed")
	}
	return nil, lastErr
}

func validIPv4(s string) bool {
	if !reIPv4.MatchString(s) {
		return false
	}
	for _, oct := range strings.Split(s, ".") {
		if n, _ := strconv.Atoi(oct); n > 255 {
			return false
		}
	}
	return true
}

func toDevice(priv string, r *regResponse) (*Device, error) {
	if len(r.Config.Peers) == 0 {
		return nil, errors.New("invalid WARP response: no peers")
	}
	peer := r.Config.Peers[0]
	ip := r.Config.Interface.Addresses
	if !reKey.MatchString(priv) || !reKey.MatchString(peer.PublicKey) {
		return nil, errors.New("invalid WARP response")
	}
	endpoint, err := pickEndpoint(peer.Endpoint)
	if err != nil {
		return nil, err
	}
	if !validIPv4(ip.V4) {
		return nil, errors.New("invalid WARP address")
	}
	if ip.V6 != "" && !strings.Contains(ip.V6, ":") {
		return nil, errors.New("invalid WARP address")
	}
	raw, err := base64.StdEncoding.DecodeString(r.Config.ClientID)
	if err != nil || len(raw) != 3 {
		return nil, errors.New("invalid WARP reserved bytes")
	}
	return &Device{
		PrivateKey: priv,
		PublicKey:  peer.PublicKey,
		Endpoint:   endpoint,
		AddressV4:  ip.V4,
		AddressV6:  ip.V6,
		Reserved:   []int{int(raw[0]), int(raw[1]), int(raw[2])},
		DeviceID:   r.ID,
		Token:      r.Token,
	}, nil
}
