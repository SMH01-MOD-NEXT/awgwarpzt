package check

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/i18n"
)

// BatchCounts counts results per status.
func BatchCounts(rs []BatchResult) [len(StatusNames)]int {
	var n [len(StatusNames)]int
	for _, r := range rs {
		n[r.Status]++
	}
	return n
}

func msCell(d time.Duration) string {
	if d <= 0 {
		return "-"
	}
	return fmt.Sprintf("%.0f", float64(d)/float64(time.Millisecond))
}

func mbps(v float64) string {
	if v < 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f", v)
}

func cut(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

const rowFormat = "%4s  %-6s  %-34s  %-21s  %6s  %6s  %5s  %6s  %-9s  %s\n"

// PrintBatch writes the working results (status partial or better, in the
// given order) as a table, at most top rows (0 = all), then the summary.
func PrintBatch(w io.Writer, rs []BatchResult, top int, elapsed time.Duration) {
	fmt.Fprintf(w, rowFormat, "#", i18n.T("batch_col_group"), i18n.T("batch_col_name"), i18n.T("batch_col_endpoint"),
		i18n.T("batch_col_hs"), i18n.T("batch_col_ping"), i18n.T("batch_col_loss"), i18n.T("batch_col_http"),
		i18n.T("batch_col_exit"), i18n.T("batch_col_speed"))
	shown, working := 0, 0
	for _, r := range rs {
		if r.Status < StatusPartial {
			continue
		}
		working++
		if top > 0 && shown >= top {
			continue
		}
		shown++
		ping, loss := "-", "-"
		if r.Ping != nil && r.Ping.Received > 0 {
			ping, loss = msCell(r.Ping.Avg), fmt.Sprintf("%.0f%%", r.Ping.Loss())
		}
		httpCell, exit, speed := "-", "-", "-"
		if r.HTTP != nil {
			httpCell = msCell(r.HTTP.First)
		}
		if r.Exit != nil {
			exit = r.Exit.Country + "/" + r.Exit.Colo
		}
		if r.Speed != nil {
			speed = mbps(r.Speed.Download) + " / " + mbps(r.Speed.Upload)
		} else if r.SpeedErr != nil {
			speed = "!"
		}
		ep := "-"
		if r.Endpoint.IsValid() {
			ep = r.Endpoint.String()
		}
		num := strconv.Itoa(shown)
		if r.Status == StatusPartial {
			num += "*"
		}
		fmt.Fprintf(w, rowFormat, num, r.Group, cut(r.Name, 34), ep, msCell(r.Handshake), ping, loss, httpCell, exit, speed)
	}
	if working > shown {
		fmt.Fprintf(w, i18n.T("batch_more")+"\n", working-shown)
	}
	errs := 0
	for _, r := range rs {
		if r.Status == StatusError && r.Err != nil && errs < 5 {
			fmt.Fprintf(w, i18n.T("batch_error_item")+"\n", r.Group, r.Name, r.Err)
			errs++
		}
	}
	n := BatchCounts(rs)
	fmt.Fprintf(w, i18n.T("batch_summary")+"\n", n[StatusOK], n[StatusPartial], n[StatusNoPing],
		n[StatusNoHandshake], n[StatusError], n[StatusSkipped], len(rs), elapsed.Round(100*time.Millisecond))
}

// WriteBatchCSV writes every result, one row each.
func WriteBatchCSV(w io.Writer, rs []BatchResult) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"group", "name", "endpoint", "status", "handshake_ms", "ping_sent", "ping_received",
		"loss_pct", "ping_avg_ms", "http_status", "http_first_ms", "exit_ip", "exit_country", "exit_colo", "warp",
		"download_mbps", "upload_mbps", "error"})
	for _, r := range rs {
		row := make([]string, 18)
		row[0], row[1], row[3] = r.Group, r.Name, r.Status.String()
		if r.Endpoint.IsValid() {
			row[2] = r.Endpoint.String()
		}
		row[4] = msCell(r.Handshake)
		if r.Ping != nil {
			row[5], row[6] = strconv.Itoa(r.Ping.Sent), strconv.Itoa(r.Ping.Received)
			row[7], row[8] = fmt.Sprintf("%.0f", r.Ping.Loss()), msCell(r.Ping.Avg)
		}
		if r.HTTP != nil {
			row[9], row[10] = strconv.Itoa(r.HTTP.Status), msCell(r.HTTP.First)
		}
		if r.Exit != nil {
			row[11], row[12], row[13], row[14] = r.Exit.IP, r.Exit.Country, r.Exit.Colo, r.Exit.Warp
		}
		if r.Speed != nil {
			row[15], row[16] = mbps(r.Speed.Download), mbps(r.Speed.Upload)
		}
		switch {
		case r.Err != nil:
			row[17] = r.Err.Error()
		case r.SpeedErr != nil:
			row[17] = r.SpeedErr.Error()
		}
		_ = cw.Write(row)
	}
	cw.Flush()
	return cw.Error()
}
