package tui

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/check"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/i18n"
)

// checkConfig tests a WireGuard / AmneziaWG config through a user-space
// tunnel: handshake, ping, HTTP response, exit IP and optional Ookla speed.
func (u *UI) checkConfig() {
	path, ok := u.askPath("check_path", u.lastConf)
	if !ok || path == "" {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		u.errf(err)
		return
	}
	if check.IsMasque(data) {
		fmt.Println(i18n.T("check_masque_unsupported"))
		return
	}
	c, err := check.ParseConf(bytes.NewReader(data))
	if err != nil {
		u.errf(err)
		return
	}
	o := check.DefaultOptions()
	ans, ok := u.prompt("check_ask_speed")
	if !ok {
		return
	}
	if a := strings.ToLower(ans); a == "n" || a == "no" || a == "н" || a == "нет" {
		o.Speed = false
	}
	if check.IsTerminal(os.Stderr) {
		o.Progress = os.Stderr
	}
	// Ctrl+C cancels the running checks and returns to the menu.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	fmt.Printf(i18n.T("check_start")+"\n", path)
	rep, err := check.Run(ctx, c, o, os.Stdout)
	if err != nil {
		u.errf(err)
		return
	}
	if rep.OK() {
		fmt.Printf(i18n.T("check_summary_ok")+"\n", "-")
	} else {
		fmt.Printf(i18n.T("check_summary_fail")+"\n", rep.Failed, "-")
	}
}
