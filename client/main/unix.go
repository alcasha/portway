//go:build linux || darwin

package main

import (
	"log/slog"
	"os"
)

func IsElevated() bool { return os.Geteuid() == 0 }

// On Linux and macOS, these functions do nothing since they don't use the Windows API
func hideConsole() {}
func showConsole() {}

func Show(m *Manager) {
	switch m.UIMode {
	case "tui":
		StartTUI(m)

	case "gui":
		if !hasGUI() {
			slog.Warn("GUI mode requested but no GUI context detected. Falling back to TUI.")
			StartTUI(m)
			return
		}
		StartGUI(m)

	case "auto":
		if hasGUI() {
			StartGUI(m)
		} else {
			StartTUI(m)
		}

	default:
		slog.Error("Invalid UI mode. Use 'auto', 'gui', or 'tui'.", "provided", m.UIMode)
		os.Exit(1)
	}
}
