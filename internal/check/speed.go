package check

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/showwin/speedtest-go/speedtest"
)

// speedtest-go replaces http.DefaultClient.Transport when it is imported
// (package-level default client) and on every speedtest.New. Other packages
// of this program use http.DefaultClient, so undo that here.
func init() { http.DefaultClient.Transport = nil }

// SpeedOptions configures the Ookla speedtest.
type SpeedOptions struct {
	ServerID string        // empty: lowest-latency server
	Duration time.Duration // capture time per direction
	Upload   bool
	Progress func(stage string, mbps float64) // stage: "download" or "upload"
}

// SpeedResult is the outcome of the Ookla speedtest through the tunnel.
type SpeedResult struct {
	ServerID, Server, Sponsor, Country string
	DistanceKm                         float64
	Latency, Jitter                    time.Duration
	Download, Upload                   float64 // Mbit/s, negative when not measured
	ISP, IP                            string  // as seen by speedtest.net
}

type uaTransport struct{ base http.RoundTripper }

func (u uaTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("User-Agent", speedtest.DefaultUserAgent)
	return u.base.RoundTrip(r)
}

// Speed runs latency, download and upload tests against a speedtest.net
// (Ookla) server. Every request, including the server list, goes through
// client, i.e. through the tunnel. HTTP ping mode is used on purpose: the
// TCP and ICMP modes of speedtest-go dial directly and would bypass it.
func Speed(ctx context.Context, client *http.Client, o SpeedOptions) (SpeedResult, error) {
	res := SpeedResult{Download: -1, Upload: -1}
	doer := &http.Client{Transport: uaTransport{client.Transport}}
	st := speedtest.New(speedtest.WithDoer(doer))
	http.DefaultClient.Transport = nil
	if o.Duration > 0 {
		st.Manager.SetCaptureTime(o.Duration)
	}
	if u, err := st.FetchUserInfoContext(ctx); err == nil && u != nil {
		res.ISP, res.IP = u.Isp, u.IP
	}
	var srv *speedtest.Server
	if o.ServerID != "" {
		s, err := st.FetchServerByIDContext(ctx, o.ServerID)
		if err != nil {
			return res, err
		}
		srv = s
	} else {
		list, err := st.FetchServerListContext(ctx)
		if err != nil {
			return res, err
		}
		found, err := list.Available().FindServer(nil)
		if err != nil || len(found) == 0 {
			if err == nil {
				err = errors.New("no servers")
			}
			return res, err
		}
		srv = found[0]
	}
	res.ServerID, res.Server, res.Sponsor, res.Country, res.DistanceKm = srv.ID, srv.Name, srv.Sponsor, srv.Country, srv.Distance
	if err := srv.PingTestContext(ctx, nil); err != nil {
		return res, err
	}
	res.Latency, res.Jitter = srv.Latency, srv.Jitter
	progress := func(stage string) func(speedtest.ByteRate) {
		return func(r speedtest.ByteRate) {
			if o.Progress != nil {
				o.Progress(stage, r.Mbps())
			}
		}
	}
	st.Manager.SetCallbackDownload(progress("download"))
	if err := srv.DownloadTestContext(ctx); err != nil {
		return res, err
	}
	res.Download = srv.DLSpeed.Mbps()
	if o.Upload {
		st.Manager.SetCallbackUpload(progress("upload"))
		if err := srv.UploadTestContext(ctx); err != nil {
			return res, err
		}
		res.Upload = srv.ULSpeed.Mbps()
	}
	return res, nil
}
