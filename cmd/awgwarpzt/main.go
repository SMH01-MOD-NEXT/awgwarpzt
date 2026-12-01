// Command awgwarpzt is an interactive AmneziaWG/WireGuard config generator for
// Cloudflare WARP Zero Trust.
package main

import (
	"flag"
	"fmt"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/i18n"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/tui"
)

// version is set at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	lang := flag.String("lang", "", "UI language (en, ru)")
	flag.Parse()
	if *showVersion {
		fmt.Println("awgwarpzt", version)
		return
	}
	if *lang != "" {
		i18n.SetLang(*lang)
	}
	configureDNS()
	tui.New().Run()
}
