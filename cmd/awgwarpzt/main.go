// Command awgwarpzt is an interactive AmneziaWG/WireGuard config generator for
// Cloudflare WARP Zero Trust.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/i18n"
	"github.com/SMH01-MOD-NEXT/awgwarpzt/internal/tui"
)

// version is set at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "check" {
		configureDNS()
		os.Exit(runCheck(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "test" {
		configureDNS()
		os.Exit(runTest(os.Args[2:]))
	}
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
