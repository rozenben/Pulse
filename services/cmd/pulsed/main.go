// Command pulsed is the single dev process that hosts the Pulse Go services
// (gateway, auth/device, messaging, posts, graph, feed, media, notifications,
// calls) behind their package interfaces. M01 provides only the skeleton.
package main

import (
	"fmt"
	"os"

	"pulse/services/internal/config"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "pulsed: config: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "pulsed: env=%s; services not implemented yet (milestones M05+)\n", cfg.Env)
	os.Exit(2)
}
