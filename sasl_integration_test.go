package zk

import (
	"fmt"
	"os"
	"testing"
	"time"
)

func TestIntegration_SASLDigestMD5(t *testing.T) {
	if os.Getenv("ZK_SASL_TEST") == "" {
		t.Skip("set ZK_SASL_TEST=1 to run against a SASL-enabled ZooKeeper/TongZK server")
	}
	server := os.Getenv("ZK_SASL_SERVER")
	if server == "" {
		server = "127.0.0.1:2181"
	}
	username := os.Getenv("ZK_SASL_USERNAME")
	password := os.Getenv("ZK_SASL_PASSWORD")
	if username == "" || password == "" {
		t.Fatal("ZK_SASL_USERNAME and ZK_SASL_PASSWORD are required")
	}

	t.Run("valid credentials", func(t *testing.T) {
		conn, events, err := Connect([]string{server}, 15*time.Second, WithSASLDigest(username, password))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		waitForSASLState(t, conn, events, SASLStateComplete)
		if _, _, err := conn.Children("/"); err != nil {
			t.Fatalf("Children after SASL authentication: %v", err)
		}

		path := fmt.Sprintf("/zk-go-sasl-integration-%x", conn.SessionID())
		acl := []ACL{{Perms: PermAll, Scheme: "sasl", ID: username}}
		if _, err := conn.Create(path, []byte("authenticated"), 0, acl); err != nil {
			t.Fatalf("Create with SASL ACL: %v", err)
		}
		created := true
		defer func() {
			if created {
				_ = conn.Delete(path, -1)
			}
		}()

		drainEvents(events)
		if err := conn.conn.Close(); err != nil {
			t.Fatalf("force socket reconnect: %v", err)
		}
		waitForReconnectedSASL(t, conn, events)
		if data, _, err := conn.Get(path); err != nil || string(data) != "authenticated" {
			t.Fatalf("Get SASL ACL node after reconnect = %q, %v", data, err)
		}
		if err := conn.Delete(path, -1); err != nil {
			t.Fatalf("Delete SASL ACL node: %v", err)
		}
		created = false
	})

	t.Run("invalid credentials", func(t *testing.T) {
		conn, events, err := Connect([]string{server}, 15*time.Second, WithSASLDigest(username, password+"-invalid"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		waitForSASLState(t, conn, events, SASLStateFailed)
	})
}

func drainEvents(events <-chan Event) {
	for {
		select {
		case <-events:
		default:
			return
		}
	}
}

func waitForReconnectedSASL(t *testing.T, conn *Conn, events <-chan Event) {
	t.Helper()
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	for {
		select {
		case event, ok := <-events:
			if !ok {
				t.Fatal("event channel closed while waiting for SASL reconnect")
			}
			if event.State == StateAuthFailed {
				t.Fatalf("SASL authentication failed during reconnect: %+v", event)
			}
			if event.State == StateHasSession && conn.SASLState() == SASLStateComplete {
				return
			}
		case <-timer.C:
			t.Fatalf("timed out waiting for SASL reconnect; connection state %s, SASL state %s", conn.State(), conn.SASLState())
		}
	}
}

func waitForSASLState(t *testing.T, conn *Conn, events <-chan Event, want SASLState) {
	t.Helper()
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	for {
		if state := conn.SASLState(); state == want {
			return
		}
		select {
		case event, ok := <-events:
			if !ok {
				t.Fatalf("event channel closed while waiting for SASL state %s", want)
			}
			if event.State == StateAuthFailed && want != SASLStateFailed {
				t.Fatalf("SASL authentication failed: %+v", event)
			}
		case <-timer.C:
			t.Fatalf("timed out waiting for SASL state %s; current state %s", want, conn.SASLState())
		}
	}
}
