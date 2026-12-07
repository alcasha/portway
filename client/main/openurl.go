package main

import (
	"os"
	"os/exec"
	"runtime"
)

// openBrowser opens u in the user's default browser without letting the browser
// write into our terminal (Chrome prints "Opening in existing browser session."
// and zygote errors, which would garble a TUI).
func openBrowser(u string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default: // linux, bsd
		if sid, err := exec.LookPath("setsid"); err == nil {
			// own session -> the browser has no controlling terminal to write to
			cmd = exec.Command(sid, "xdg-open", u)
		} else {
			cmd = exec.Command("xdg-open", u)
		}
	}

	// All three standard streams go to /dev/null.
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err == nil {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = devNull, devNull, devNull
	}

	if cmd.Start() != nil {
		if devNull != nil {
			devNull.Close()
		}
		return
	}
	go func() { // reap the child
		_ = cmd.Wait()
		if devNull != nil {
			devNull.Close()
		}
	}()
}
