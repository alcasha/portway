package main

import (
	"flag"
	"fmt"
)

func main() {
	cert := flag.String("cert", "", "Certificate")
	key := flag.String("key", "", "Private key")

	flag.Parse()

	fmt.Printf("cert=%q key=%q\n", *cert, *key)
}
