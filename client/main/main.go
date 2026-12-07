package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"
	"strconv"

	"github.com/alcasha/portway/libs/common"
)

func main() {
	if IsElevated() {
		fmt.Fprintln(os.Stderr, "error: this application must NOT be run as root/admin.")
		os.Exit(1)
		return
	}
	clientHost := ""
	clientPort := 8080
	uiMode := "auto"
	flag.StringVar(&clientHost, "h", "localhost", "Address the client listens on")
	flag.IntVar(&clientPort, "p", 8080, "Port to bind the listener to (1-65535)")
	flag.StringVar(&uiMode, "ui", "auto", "Interface mode: auto, gui, or tui")
	showHelp := flag.Bool("help", false, "Show help")
	flag.Parse()
	if *showHelp {
		flag.Usage()
		os.Exit(0)
		return
	}
	if clientPort < 1024 {
		fmt.Fprintf(os.Stderr,
			"warning: port %d is privileged; binding it usually requires admin/root.\n",
			clientPort)
		os.Exit(2)
		return
	}
	addr := "localhost:" + strconv.Itoa(clientPort)
	if err := common.CheckPortFree(addr); err != nil {
		fmt.Printf("%v\n", err)
		flag.Usage()
		return
	}
	m := NewManager(LoadConfig(), func(f func()) {})
	m.ClientHost = clientHost
	m.ClientPort = clientPort
	m.UIMode = uiMode
	m.ProxyURL = "http://" + m.ClientHost + ":" + strconv.Itoa(m.ClientPort)

	m.Init()
	Show(m)
}
func hasGUI() bool {
	// Windows and macOS almost always have a GUI context
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return true
	}

	// On Linux/Unix, check for X11 or Wayland display servers
	if os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" {
		return true
	}

	return false
}
