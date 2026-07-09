package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/go-zookeeper/zk"
)

func main() {
	addr := getenv("ZK_ADDR", "127.0.0.1:2181")
	//username := os.Getenv("ZK_SASL_USER")
	//password := os.Getenv("ZK_SASL_PASSWORD")
	username := "admin"
	password := "Admin@TongZk123"
	if username == "" || password == "" {
		fmt.Fprintln(os.Stderr, "set ZK_SASL_USER and ZK_SASL_PASSWORD")
		os.Exit(2)
	}

	conn, events, err := zk.Connect(
		[]string{addr},
		30*time.Second,
		zk.WithSASLDigest(username, password),
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "connect: %v\n", err)
		os.Exit(1)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := waitForSASL(ctx, events); err != nil {
		fmt.Fprintf(os.Stderr, "sasl auth: %v\n", err)
		os.Exit(1)
	}

	children, stat, err := conn.Children("/")
	if err != nil {
		fmt.Fprintf(os.Stderr, "children: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("SASL authenticated against %s as %s\n", addr, username)
	fmt.Printf("/ children=%v stat=%+v\n", children, stat)
}

func waitForSASL(ctx context.Context, events <-chan zk.Event) error {
	for {
		select {
		case event, ok := <-events:
			if !ok {
				return fmt.Errorf("event channel closed before SASL completed")
			}
			if event.Type != zk.EventSession {
				continue
			}
			switch event.State {
			case zk.StateSaslAuthenticated:
				return nil
			case zk.StateAuthFailed:
				return fmt.Errorf("authentication failed")
			case zk.StateExpired:
				return fmt.Errorf("session expired")
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func getenv(key, fallback string) string {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	return value
}
