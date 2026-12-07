package main

import (
	"crypto/x509"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/alcasha/portway/libs/certgen"
)

func runCertCommand(args []string) int {
	if len(args) == 0 {
		printCertUsage()
		return 2
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "init-ca":
		fs := flag.NewFlagSet("cert init-ca", flag.ExitOnError)
		outDir := fs.String("out", filepath.Join("certs", "ca"), "Output directory for ca.crt and ca.key")
		cn := fs.String("cn", "Portway CA", "CA Common Name")
		days := fs.Int("days", 3650, "Validity in days")
		_ = fs.Parse(rest)

		crt, key, err := certgen.InitCA(*outDir, *cn, *days)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return 1
		}
		fmt.Printf("Generated CA certificate:\n  cert: %s\n  key:  %s\n", crt, key)
		return 0

	case "server":
		fs := flag.NewFlagSet("cert server", flag.ExitOnError)
		caCert := fs.String("ca", filepath.Join("certs", "ca", "ca.crt"), "Path to CA certificate")
		caKey := fs.String("ca-key", filepath.Join("certs", "ca", "ca.key"), "Path to CA private key")
		outDir := fs.String("out", filepath.Join("certs", "server"), "Output directory for server.crt and server.key")
		cn := fs.String("cn", "localhost", "Server Common Name")
		hosts := fs.String("hosts", "localhost,127.0.0.1", "Comma-separated SAN DNS names and IPs")
		days := fs.Int("days", 825, "Validity in days")
		_ = fs.Parse(rest)

		crt, key, err := certgen.IssueCert(*caCert, *caKey, *outDir, "server", *cn, strings.Split(*hosts, ","), x509.ExtKeyUsageServerAuth, *days)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return 1
		}
		fmt.Printf("Generated server certificate:\n  cert: %s\n  key:  %s\n", crt, key)
		return 0

	case "agent", "client":
		fs := flag.NewFlagSet("cert "+sub, flag.ExitOnError)
		caCert := fs.String("ca", filepath.Join("certs", "ca", "ca.crt"), "Path to CA certificate")
		caKey := fs.String("ca-key", filepath.Join("certs", "ca", "ca.key"), "Path to CA private key")
		outDir := fs.String("out", "", "Output directory (defaults to certs/"+sub+"s/<id>)")
		days := fs.Int("days", 825, "Validity in days")
		_ = fs.Parse(rest)

		if fs.NArg() < 1 {
			fmt.Fprintf(os.Stderr, "Error: <%s-id> argument is required\n", sub)
			printCertUsage()
			return 2
		}
		id := strings.TrimSpace(fs.Arg(0))
		dir := *outDir
		if dir == "" {
			dir = filepath.Join("certs", sub+"s", id)
		}

		crt, key, err := certgen.IssueCert(*caCert, *caKey, dir, sub, id, []string{id}, x509.ExtKeyUsageClientAuth, *days)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return 1
		}
		fmt.Printf("Generated %s certificate (%s):\n  cert: %s\n  key:  %s\n", sub, id, crt, key)
		return 0

	default:
		printCertUsage()
		return 2
	}
}

func printCertUsage() {
	fmt.Fprintln(os.Stderr, "Usage: portway-server cert <command> [flags]")
	fmt.Fprintln(os.Stderr, "Commands:")
	fmt.Fprintln(os.Stderr, "  init-ca [-out certs/ca] [-cn \"Portway CA\"] [-days 3650]")
	fmt.Fprintln(os.Stderr, "  server  [-ca certs/ca/ca.crt] [-ca-key certs/ca/ca.key] [-out certs/server] [-cn localhost] [-hosts localhost,127.0.0.1] [-days 825]")
	fmt.Fprintln(os.Stderr, "  agent   [-ca certs/ca/ca.crt] [-ca-key certs/ca/ca.key] [-out certs/agents/<id>] [-days 825] <agent-id>")
	fmt.Fprintln(os.Stderr, "  client  [-ca certs/ca/ca.crt] [-ca-key certs/ca/ca.key] [-out certs/clients/<id>] [-days 825] <client-id>")
}
