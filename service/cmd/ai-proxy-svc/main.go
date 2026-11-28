//go:build windows

package main

import (
	"log"
	"os"

	"custom-proxy/service/pkg/daemon"
)

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		args = []string{"--console"}
	}
	handled, err := daemon.HandleCLI(args)
	if err != nil {
		log.Fatal(err)
	}
	if !handled {
		if err := daemon.RunConsole(""); err != nil {
			log.Fatal(err)
		}
	}
}
