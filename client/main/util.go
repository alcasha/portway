package main

import (
	"fmt"
	"net"
)

func findFreePort(startPort int) int {
	port := startPort
	for {
		// 1. Check if it's already used in our active TUI tunnel list
		usedInTunnels := false

		// 2. Check if the OS actually has this port free to bind
		isOsFree := false
		if !usedInTunnels {
			address := fmt.Sprintf("127.0.0.1:%d", port)
			listener, err := net.Listen("tcp", address)
			if err == nil {
				// Successfully bound! It's free. Close it immediately so we can use it.
				listener.Close()
				isOsFree = true
			}
		}

		// If both our app and the OS agree the port is free, return it!
		if isOsFree {
			return port
		}

		// Otherwise, try the next port
		port++
	}
}
func isPortFree(port int, existingTunnels []Tunnel) bool {
	// 1. Check if already used in active TUI tunnels
	for _, t := range existingTunnels {
		var p int
		fmt.Sscanf(t.LocalPort, "%d", &p)
		if p == port {
			return false
		}
	}

	// 2. Check if the OS can bind to it
	address := fmt.Sprintf("127.0.0.1:%d", port)
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return false // Port is already bound by another app
	}
	listener.Close()
	return true
}
