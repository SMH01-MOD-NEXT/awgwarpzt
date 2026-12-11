package check

import "os"

// IsTerminal reports whether f is a character device. Live speedtest
// progress uses carriage returns, which only make sense on a terminal;
// redirected output gets the final numbers only.
func IsTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
