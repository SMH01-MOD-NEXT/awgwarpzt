package check

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// DefaultURL is a tiny connectivity-check endpoint (HTTP 204, empty body).
const DefaultURL = "https://www.gstatic.com/generate_204"

// TraceURL returns the exit IP and Cloudflare location in key=value lines.
const TraceURL = "https://www.cloudflare.com/cdn-cgi/trace"

// HTTPResult is the response check: First includes DNS, TCP and TLS set-up
// inside the tunnel, Repeat reuses the connection (pure request RTT).
type HTTPResult struct {
	URL           string
	Status        int
	First, Repeat time.Duration
}

func timedGet(ctx context.Context, client *http.Client, url string) (int, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, 0, err
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	d := time.Since(start)
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	return resp.StatusCode, d, nil
}

// HTTPProbe requests url twice and measures the time to response headers.
func HTTPProbe(ctx context.Context, client *http.Client, url string, timeout time.Duration) (HTTPResult, error) {
	res := HTTPResult{URL: url}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	st, d, err := timedGet(ctx, client, url)
	if err != nil {
		return res, err
	}
	res.Status, res.First = st, d
	if st, d, err = timedGet(ctx, client, url); err == nil {
		res.Status, res.Repeat = st, d
	}
	return res, nil
}

// ExitInfo describes where the tunnel exits to the internet.
type ExitInfo struct {
	IP, Country, Colo, Warp string
}

// Exit queries the Cloudflare trace endpoint through the tunnel.
func Exit(ctx context.Context, client *http.Client, timeout time.Duration) (ExitInfo, error) {
	var info ExitInfo
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, TraceURL, nil)
	if err != nil {
		return info, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return info, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return info, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 16<<10))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		switch k {
		case "ip":
			info.IP = v
		case "loc":
			info.Country = v
		case "colo":
			info.Colo = v
		case "warp":
			info.Warp = v
		}
	}
	return info, sc.Err()
}
