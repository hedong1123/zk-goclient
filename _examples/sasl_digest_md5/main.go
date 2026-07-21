package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	zk "github.com/go-zookeeper/zk"
)

const (
	defaultServers        = "127.0.0.1:2181"
	defaultUsername       = "admin"
	defaultSessionTimeout = 30 * time.Second
	connectWaitTimeout    = 15 * time.Second
)

func main() {
	servers := splitServers(getenv("ZK_SERVERS", defaultServers))
	username := getenv("ZK_SASL_USERNAME", defaultUsername)
	password := os.Getenv("ZK_SASL_PASSWORD")
	if password == "" {
		log.Fatal("ZK_SASL_PASSWORD must be set")
	}

	conn, events, err := zk.Connect(
		servers,
		defaultSessionTimeout,
		zk.WithSASLDigest(username, password),
	)
	if err != nil {
		log.Fatalf("create ZooKeeper connection: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), connectWaitTimeout)
	defer cancel()
	if err := waitForSASLSession(ctx, conn, events); err != nil {
		log.Fatal(err)
	}

	children, stat, err := conn.Children("/")
	if err != nil {
		log.Fatalf("list root children: %v", err)
	}

	fmt.Printf("connected: server=%s session=0x%x sasl=%s\n", conn.Server(), conn.SessionID(), conn.SASLState())
	fmt.Printf("root children (%d): %v\n", stat.NumChildren, children)
}

func waitForSASLSession(ctx context.Context, conn *zk.Conn, events <-chan zk.Event) error {
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for SASL session: %w (connection=%s, sasl=%s)", ctx.Err(), conn.State(), conn.SASLState())
		case event, ok := <-events:
			if !ok {
				return fmt.Errorf("ZooKeeper event channel closed before SASL completed")
			}
			fmt.Printf("event: type=%s state=%s server=%s err=%v\n", event.Type, event.State, event.Server, event.Err)

			switch event.State {
			case zk.StateAuthFailed:
				return fmt.Errorf("SASL authentication failed")
			case zk.StateExpired:
				return fmt.Errorf("ZooKeeper session expired")
			case zk.StateHasSession:
				if conn.SASLState() != zk.SASLStateComplete {
					return fmt.Errorf("session established but SASL state is %s", conn.SASLState())
				}
				return nil
			}
		}
	}
}

func splitServers(value string) []string {
	parts := strings.Split(value, ",")
	servers := make([]string, 0, len(parts))
	for _, part := range parts {
		if server := strings.TrimSpace(part); server != "" {
			servers = append(servers, server)
		}
	}
	return servers
}

func getenv(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}
