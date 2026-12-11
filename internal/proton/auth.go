package proton

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
)

// ErrVerificationExhausted is returned when every device profile was asked
// for human verification.
var ErrVerificationExhausted = errors.New("Proton asked every device profile for a captcha; try again later or from another network")

// Account is a guest Proton VPN session together with the WireGuard key
// registered for it.
type Account struct {
	UID           string `json:"uid"`
	AccessToken   string `json:"access_token"`
	RefreshToken  string `json:"refresh_token,omitempty"`
	DeviceProfile string `json:"device_profile"`
	Seed          string `json:"device_seed"`
	PrivateKey    string `json:"private_key"`
	PublicKeyPEM  string `json:"public_key_pem"`
	CertExpires   int64  `json:"cert_expires,omitempty"`
	// Free servers cached when the profile is created or a config is
	// generated, so checks work offline (see CacheServers).
	Servers        []Server `json:"servers,omitempty"`
	ServersFetched int64    `json:"servers_fetched,omitempty"`
}

func (a *Account) profile() DeviceProfile { return ProfileByID(a.DeviceProfile) }

type tokens struct {
	UID          string `json:"UID"`
	AccessToken  string `json:"AccessToken"`
	RefreshToken string `json:"RefreshToken"`
}

func randomSeed() (string, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 48))
	if err != nil {
		return "", err
	}
	return n.String(), nil
}

func randomIndex(n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

// LoginGuest creates an anonymous session and upgrades it to a
// credential-less VPN session, rotating device profiles on captchas.
func (c *Client) LoginGuest(ctx context.Context) (*Account, error) {
	seed, err := randomSeed()
	if err != nil {
		return nil, err
	}
	n := len(DeviceProfiles)
	offset := randomIndex(n)
	for i := 0; i < n; i++ {
		p := DeviceProfiles[(i+offset)%n]
		var anon tokens
		err := c.call(ctx, http.MethodPost, "/auth/v4/sessions", p, auth{}, challengePayload(p, seed), &anon)
		if err == nil {
			var full tokens
			err = c.call(ctx, http.MethodPost, "/auth/v4/credentialless", p, auth{anon.UID, anon.AccessToken}, challengePayload(p, seed), &full)
			if err == nil {
				a := &Account{UID: full.UID, AccessToken: full.AccessToken, RefreshToken: full.RefreshToken, DeviceProfile: p.ID, Seed: seed}
				if a.UID == "" {
					a.UID = anon.UID
				}
				if a.AccessToken == "" {
					a.AccessToken = anon.AccessToken
				}
				if a.RefreshToken == "" {
					a.RefreshToken = anon.RefreshToken
				}
				if a.UID == "" || a.AccessToken == "" {
					return nil, errors.New("invalid Proton session response")
				}
				return a, nil
			}
		}
		var ae *APIError
		if errors.As(err, &ae) && ae.NeedsVerification() {
			continue
		}
		return nil, err
	}
	return nil, ErrVerificationExhausted
}

// Refresh trades the refresh token for a fresh token pair. Only the UID is
// sent in the headers, because the access token may already be rejected.
func (c *Client) Refresh(ctx context.Context, a *Account) error {
	if a.RefreshToken == "" {
		return errors.New("Proton session has no refresh token; log in again")
	}
	var t tokens
	err := c.call(ctx, http.MethodPost, "/auth/v4/refresh", a.profile(), auth{uid: a.UID}, map[string]any{
		"ResponseType": "token",
		"GrantType":    "refresh_token",
		"RefreshToken": a.RefreshToken,
		"RedirectURI":  "https://protonvpn.com",
	}, &t)
	if err != nil {
		return err
	}
	if t.AccessToken != "" {
		a.AccessToken = t.AccessToken
	}
	if t.UID != "" {
		a.UID = t.UID
	}
	if t.RefreshToken != "" {
		a.RefreshToken = t.RefreshToken
	}
	return nil
}

// WithAuth runs fn and, if Proton rejects the access token, refreshes the
// session once and retries. refreshed tells the caller to persist the account.
func (c *Client) WithAuth(ctx context.Context, a *Account, fn func() error) (refreshed bool, err error) {
	err = fn()
	var ae *APIError
	if !errors.As(err, &ae) || !ae.Unauthorized() {
		return false, err
	}
	if rerr := c.Refresh(ctx, a); rerr != nil {
		return false, rerr
	}
	return true, fn()
}

// WireGuardKey derives the X25519 private key from an Ed25519 seed the way
// the Proton apps do: the first half of SHA-512(seed), clamped. Proton's
// servers derive the matching X25519 public key from the certificate key.
func WireGuardKey(seed []byte) string {
	d := sha512.Sum512(seed)
	k := d[:32]
	k[0] &= 248
	k[31] &= 127
	k[31] |= 64
	return base64.StdEncoding.EncodeToString(k)
}

// GenerateKeys creates an Ed25519 key pair and stores the derived WireGuard
// private key and the PEM public key on the account.
func (a *Account) GenerateKeys() error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	a.PrivateKey = WireGuardKey(priv.Seed())
	a.PublicKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
	return nil
}

// RegisterCertificate registers the account public key with Proton in
// persistent mode, which lets servers accept the WireGuard key.
func (c *Client) RegisterCertificate(ctx context.Context, a *Account) error {
	if a.PublicKeyPEM == "" {
		return errors.New("no public key")
	}
	var out struct {
		ExpirationTime int64 `json:"ExpirationTime"`
	}
	err := c.call(ctx, http.MethodPost, "/vpn/v1/certificate", a.profile(), auth{a.UID, a.AccessToken}, map[string]any{
		"ClientPublicKey": a.PublicKeyPEM,
		"Mode":            "persistent",
	}, &out)
	if err != nil {
		return err
	}
	a.CertExpires = out.ExpirationTime
	return nil
}
