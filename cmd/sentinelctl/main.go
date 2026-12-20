package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "config":
		fs := flag.NewFlagSet("config", flag.ExitOnError)
		api := fs.String("api", "http://127.0.0.1:8080", "SENTINEL API base URL")
		_ = fs.Parse(os.Args[2:])
		fmt.Printf("API_URL=%s\n", *api)
		fmt.Println("Keep AI credentials server-side; never place keys in frontend or command-line arguments.")
	case "evidence-hash":
		fs := flag.NewFlagSet("evidence-hash", flag.ExitOnError)
		path := fs.String("file", "", "local evidence file to hash")
		_ = fs.Parse(os.Args[2:])
		if *path == "" { fmt.Fprintln(os.Stderr, "evidence-hash requires -file"); os.Exit(2) }
		data, err := os.ReadFile(*path)
		if err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
		sum := sha256.Sum256(data)
		fmt.Printf("sha256:%s  %s\n", hex.EncodeToString(sum[:]), *path)
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Println("SENTINEL CLI\n  sentinelctl config [-api URL]\n  sentinelctl evidence-hash -file PATH")
}
