package tui

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/bulk"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/check"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/i18n"
)

func isNo(s string) bool {
	s = strings.ToLower(s)
	return s == "n" || s == "no" || s == "н" || s == "нет"
}

// checkBatch runs the mass check: every endpoint of the saved WARP / Zero
// Trust profiles, every Proton server, or a folder of configs.
func (u *UI) checkBatch() {
	fmt.Println(i18n.T("batch_kind_menu"))
	choice, ok := u.prompt("menu_prompt")
	if !ok {
		return
	}
	bo := bulk.Options{}
	var paths []string
	switch choice {
	case "1":
	case "2":
		bo.Kinds = []string{bulk.GroupWarp}
	case "3":
		bo.Kinds = []string{bulk.GroupZT}
	case "4":
		bo.Kinds = []string{bulk.GroupProton}
	case "5":
		def := "."
		if u.lastConf != "" {
			def = filepath.Dir(u.lastConf)
		}
		p, ok := u.askPath("batch_path", def)
		if !ok || p == "" {
			return
		}
		paths = []string{p}
	default:
		fmt.Println(i18n.T("choose_invalid"))
		return
	}
	if paths == nil && (len(bo.Kinds) == 0 || bo.Kinds[0] == bulk.GroupProton) {
		c, ok := u.prompt("batch_proton_country")
		if !ok {
			return
		}
		bo.ProtonCountry = strings.ToUpper(strings.TrimSpace(c))
	}
	mode, ok := u.prompt("batch_ask_mode")
	if !ok {
		return
	}
	tcp := strings.TrimSpace(mode) == "2"
	o := check.DefaultOptions()
	o.HandshakeTimeout = 6 * o.HandshakeTimeout / 12
	ro := bulk.RunOptions{BatchOptions: check.BatchOptions{Check: o, Jobs: 8, Retry: 1, HTTP: true}, Top: 30, Out: os.Stdout}
	if !tcp {
		ans, ok := u.prompt("batch_ask_http")
		if !ok {
			return
		}
		ro.HTTP = !isNo(ans)
		ans, ok = u.prompt("batch_ask_speed_top")
		if !ok {
			return
		}
		if n, err := strconv.Atoi(strings.TrimSpace(ans)); err == nil && n > 0 {
			ro.SpeedTop = n
		}
	}
	// Several tunnels at once speed the check up a lot; Proton tends to drop
	// parallel handshakes from one address, hence the hint in the prompt.
	ans, ok := u.prompt("batch_ask_parallel")
	if !ok {
		return
	}
	parallel := !isNo(ans)
	if !parallel {
		ro.Jobs = 1
	}
	ans, ok = u.prompt("batch_ask_save_top")
	if !ok {
		return
	}
	if n, err := strconv.Atoi(strings.TrimSpace(ans)); err == nil && n > 0 {
		dir, ok := u.askPath("batch_save_dir", bulk.DefaultSaveDir(time.Now()))
		if !ok {
			return
		}
		ro.Save, ro.SaveDir = n, dir
	}
	if check.IsTerminal(os.Stderr) {
		ro.Status = os.Stderr
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	var items []check.Item
	var skipped []string
	if paths != nil {
		it, sk, err := bulk.FromPaths(paths)
		if err != nil {
			u.errf(err)
			return
		}
		items, skipped = it, sk
	} else {
		res, err := bulk.FromProfiles(u.profiles, bo, time.Now())
		if err != nil {
			u.errf(err)
			return
		}
		bulk.PrintProton(os.Stdout, res.Proton)
		items, skipped = res.Items, res.Skipped
	}
	if len(skipped) > 0 {
		fmt.Printf(i18n.T("batch_skipped_masque")+"\n", strings.Join(skipped, ", "))
	}
	if len(items) == 0 {
		fmt.Println(i18n.T("batch_no_items"))
		return
	}
	if tcp {
		to := check.DefaultTCPOptions()
		if !parallel {
			to.Jobs = 1
		}
		bulk.RunTCP(ctx, items, bulk.TCPRunOptions{TCPOptions: to, Top: 30, Out: os.Stdout, Status: ro.Status, Save: ro.Save, SaveDir: ro.SaveDir})
		return
	}
	bulk.Run(ctx, items, ro)
}
