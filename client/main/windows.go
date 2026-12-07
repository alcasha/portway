//go:build windows

package main

import (
	"log/slog"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

var (
	moduser32            = syscall.NewLazyDLL("user32.dll")
	modkernel32          = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleWindow = modkernel32.NewProc("GetConsoleWindow")
	procShowWindow       = moduser32.NewProc("ShowWindow")
)

func IsElevated() bool {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer token.Close()

	// Check if the token is a member of the Built-in Administrators group
	return token.IsElevated()
}
func hideConsole() {
	hwnd, _, _ := procGetConsoleWindow.Call()
	if hwnd != 0 {
		procShowWindow.Call(hwnd, 0) // SW_HIDE = 0
	}
}

func showConsole() {
	hwnd, _, _ := procGetConsoleWindow.Call()
	if hwnd != 0 {
		procShowWindow.Call(hwnd, 5) // SW_SHOW = 5
	}
}

func Show(m *Manager) {
	switch m.UIMode {
	case "tui":
		showConsole()
		StartTUI(m)
		return
	case "gui":
		if !hasGUI() {
			slog.Warn("GUI mode requested but no GUI context detected. Falling back to TUI.")
			showConsole()
			StartTUI(m)
			return
		}
		StartGUI(m)

	case "auto":
		if hasGUI() {
			hideConsole()
			StartGUI(m)
		} else {
			showConsole()
			StartTUI(m)
		}

	default:
		slog.Error("Invalid UI mode. Use 'auto', 'gui', or 'tui'.", "provided", m.UIMode)
		os.Exit(1)
	}
}
