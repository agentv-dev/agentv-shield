// Command agentvd is the AgentV Shield background daemon.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/agentv-dev/agentv-shield/daemon"
)

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "version") {
		fmt.Println("agentvd", daemon.Version)
		return
	}
	if err := daemon.Run(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "agentvd:", err)
		os.Exit(1)
	}
}
