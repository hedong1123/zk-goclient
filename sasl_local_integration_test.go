package zk

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestLocalSASLDigestMD5(t *testing.T) {
	addr := os.Getenv("ZK_SASL_TEST_ADDR")
	username := os.Getenv("ZK_SASL_TEST_USER")
	password := os.Getenv("ZK_SASL_TEST_PASSWORD")
	if addr == "" || username == "" || password == "" {
		t.Skip("set ZK_SASL_TEST_ADDR, ZK_SASL_TEST_USER, and ZK_SASL_TEST_PASSWORD to run local SASL integration")
	}

	conn, events, err := Connect([]string{addr}, 10*time.Second, WithSASLDigest(username, password))
	if err != nil {
		t.Fatalf("Connect returned error: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	for {
		select {
		case event, ok := <-events:
			if !ok {
				t.Fatalf("event channel closed before SASL authentication completed")
			}
			if event.Type != EventSession {
				continue
			}
			switch event.State {
			case StateSaslAuthenticated:
				if conn.SASLState() != SASLStateComplete {
					t.Fatalf("SASLState = %s, want COMPLETE", conn.SASLState())
				}
				ok, _, err := conn.Exists("/")
				if err != nil {
					t.Fatalf("Exists(/) returned error after SASL auth: %v", err)
				}
				if !ok {
					t.Fatalf("Exists(/) = false, want true")
				}
				return
			case StateAuthFailed:
				t.Fatalf("SASL authentication failed: %+v", event)
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for SASL authentication: %v", ctx.Err())
		}
	}
}
