// Package auth implements the Cloudflare Access one-time-PIN login used by the
// WARP Zero Trust enrollment page and returns the enrollment JWT.
//
// Security: requests go only to https://<team>.cloudflareaccess.com, redirects
// are never followed automatically and cross-host redirects are ignored, so
// cookies and the code cannot leak to another origin.
package auth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	userAgent  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0"
	acceptHTML = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
	appPath    = "/warp"
)

var (
	reToken = regexp.MustCompile(`com\.cloudflare\.warp://[^/]+/auth\?token=([A-Za-z0-9._-]+)`)
	reTeam  = regexp.MustCompile(`^[A-Za-z0-9-]{1,63}$`)
)

// Session holds the state between requesting and submitting the one-time code.
type Session struct {
	origin    string
	host      string
	verifyURL string
	nonce     string
	client    *http.Client
}

func newClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Jar:     jar,
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ParsePortal normalizes a team name, hostname or URL into an https origin on
// *.cloudflareaccess.com.
func ParsePortal(value string) (origin, host string, err error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", "", errors.New("empty team name")
	}
	if reTeam.MatchString(value) {
		host = strings.ToLower(value) + ".cloudflareaccess.com"
		return "https://" + host, host, nil
	}
	if !strings.Contains(value, "://") {
		value = "https://" + value
	}
	u, err := url.Parse(value)
	if err != nil {
		return "", "", err
	}
	host = strings.ToLower(u.Hostname())
	if !strings.HasSuffix(host, ".cloudflareaccess.com") {
		return "", "", errors.New("portal must be a *.cloudflareaccess.com host")
	}
	return "https://" + host, host, nil
}

// ExtractToken accepts a raw JWT or a com.cloudflare.warp://.../auth?token=... URL.
func ExtractToken(input string) (string, error) {
	input = strings.TrimSpace(input)
	if m := reToken.FindStringSubmatch(input); m != nil {
		return m[1], nil
	}
	if input != "" && !strings.ContainsAny(input, " \t\r\n") {
		return input, nil
	}
	return "", errors.New("could not parse a token")
}

// Start asks Cloudflare Access to email a one-time code and returns a Session.
func Start(ctx context.Context, portal, email string) (*Session, error) {
	origin, host, err := ParsePortal(portal)
	if err != nil {
		return nil, err
	}
	email = strings.TrimSpace(email)
	if !strings.Contains(email, "@") {
		return nil, errors.New("invalid email")
	}
	s := &Session{origin: origin, host: host, client: newClient()}

	resp, err := s.do(ctx, http.MethodGet, origin+appPath, nil, "")
	if err != nil {
		return nil, err
	}
	loc := resp.Header.Get("Location")
	resp.Body.Close()
	loginURL, ok := s.sameHost(loc)
	if !ok || !strings.Contains(loginURL, "/cdn-cgi/access/login/") {
		return nil, errors.New("unexpected portal response; check the team name")
	}
	s.verifyURL = strings.Replace(loginURL, "/cdn-cgi/access/login/", "/cdn-cgi/access/verify-code/", 1)

	form := url.Values{
		"email":          {email},
		"client_id":      {""},
		"connector_id":   {""},
		"connector_type": {""},
		"redirect_url":   {""},
	}
	resp, err = s.do(ctx, http.MethodPost, s.verifyURL, strings.NewReader(form.Encode()), loginURL)
	if err != nil {
		return nil, err
	}
	loc = resp.Header.Get("Location")
	resp.Body.Close()
	s.nonce = queryParam(loc, "nonce")
	if s.nonce == "" {
		return nil, errors.New("no code was sent; the email may not be allowed by the Access policy")
	}
	return s, nil
}

// Complete submits the one-time code and returns the WARP enrollment JWT.
func (s *Session) Complete(ctx context.Context, code string) (string, error) {
	sep := "?"
	if strings.Contains(s.verifyURL, "?") {
		sep = "&"
	}
	referer := s.verifyURL + sep + "nonce=" + url.QueryEscape(s.nonce)
	form := url.Values{"code": {strings.TrimSpace(code)}, "nonce": {s.nonce}}
	resp, err := s.do(ctx, http.MethodPost, s.origin+"/cdn-cgi/access/callback", strings.NewReader(form.Encode()), referer)
	if err != nil {
		return "", err
	}
	loc := resp.Header.Get("Location")
	resp.Body.Close()
	if !s.hasAuthCookie() {
		return "", errors.New("the code was rejected or has expired")
	}
	if target, ok := s.sameHost(loc); ok {
		if r, err := s.do(ctx, http.MethodGet, target, nil, ""); err == nil {
			r.Body.Close()
		}
	}
	resp, err = s.do(ctx, http.MethodGet, s.origin+appPath, nil, "")
	if err != nil {
		return "", err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if m := reToken.FindStringSubmatch(string(body)); m != nil {
		return m[1], nil
	}
	if m := reToken.FindStringSubmatch(resp.Header.Get("Location")); m != nil {
		return m[1], nil
	}
	return "", errors.New("authenticated, but no WARP token was returned")
}

func (s *Session) do(ctx context.Context, method, rawurl string, body io.Reader, referer string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawurl, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", acceptHTML)
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if referer != "" {
		req.Header.Set("Referer", referer)
		req.Header.Set("Origin", s.origin)
	}
	return s.client.Do(req)
}

func (s *Session) hasAuthCookie() bool {
	u, err := url.Parse(s.origin)
	if err != nil {
		return false
	}
	for _, c := range s.client.Jar.Cookies(u) {
		if c.Name == "CF_Authorization" && c.Value != "" {
			return true
		}
	}
	return false
}

// sameHost resolves loc against the origin and accepts it only if it stays on
// the team host over https.
func (s *Session) sameHost(loc string) (string, bool) {
	if loc == "" {
		return "", false
	}
	base, err := url.Parse(s.origin + "/")
	if err != nil {
		return "", false
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return "", false
	}
	u := base.ResolveReference(ref)
	if u.Scheme != "https" || strings.ToLower(u.Hostname()) != s.host {
		return "", false
	}
	return u.String(), true
}

func queryParam(rawurl, key string) string {
	u, err := url.Parse(rawurl)
	if err != nil {
		return ""
	}
	return u.Query().Get(key)
}
