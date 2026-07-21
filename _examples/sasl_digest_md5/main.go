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
	defaultProtocol       = "zookeeper"
	defaultServerName     = "zk-sasl-md5"
	defaultSessionTimeout = 30 * time.Second
	defaultSASLTimeout    = 10 * time.Second
	connectWaitTimeout    = 15 * time.Second
	demoPathPrefix        = "/zk-go-sasl-demo"
)

func main() {
	servers := splitServers(getenv("ZK_SERVERS", defaultServers))
	username := getenv("ZK_SASL_USERNAME", defaultUsername)
	password := os.Getenv("ZK_SASL_PASSWORD")
	protocol := getenv("ZK_SASL_PROTOCOL", defaultProtocol)
	serverName := getenv("ZK_SASL_SERVER_NAME", defaultServerName)
	if password == "" {
		log.Fatal("ZK_SASL_PASSWORD must be set")
	}

	fmt.Printf(
		"connecting: servers=%v mechanism=%s protocol=%s serverName=%s username=%s\n",
		servers,
		zk.SASLDigestMD5,
		protocol,
		serverName,
		username,
	)

	conn, events, err := zk.Connect(
		servers,
		defaultSessionTimeout,
		zk.WithSASL(zk.SASLConfig{
			Mechanism:  zk.SASLDigestMD5,
			Username:   username,
			Password:   password,
			Required:   true,
			Protocol:   protocol,
			ServerName: serverName,
			Timeout:    defaultSASLTimeout,
		}),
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

	fmt.Printf("connected: server=%s session=0x%x sasl=%s\n", conn.Server(), conn.SessionID(), conn.SASLState())
	if err := runCRUDDemo(conn, username); err != nil {
		log.Fatal(err)
	}
	fmt.Println("CRUD demo completed successfully")
}

func runCRUDDemo(conn *zk.Conn, username string) error {
	path := fmt.Sprintf("%s-%x-%d", demoPathPrefix, conn.SessionID(), time.Now().UnixNano())
	createdData := []byte("created by SASL DIGEST-MD5 demo")
	updatedData := []byte("updated by SASL DIGEST-MD5 demo")
	acl := []zk.ACL{{Perms: zk.PermAll, Scheme: "sasl", ID: username}}

	createdPath, err := conn.Create(path, createdData, zk.FlagPersistent, acl)
	if err != nil {
		return fmt.Errorf("CREATE %s: %w", path, err)
	}
	created := true
	defer func() {
		if created {
			_ = conn.Delete(createdPath, -1)
		}
	}()
	fmt.Printf("CREATE path=%s data=%q acl=sasl:%s\n", createdPath, createdData, username)

	data, stat, err := conn.Get(createdPath)
	if err != nil {
		return fmt.Errorf("READ %s after create: %w", createdPath, err)
	}
	fmt.Printf("READ   path=%s data=%q version=%d\n", createdPath, data, stat.Version)

	updatedStat, err := conn.Set(createdPath, updatedData, stat.Version)
	if err != nil {
		return fmt.Errorf("UPDATE %s: %w", createdPath, err)
	}
	fmt.Printf("UPDATE path=%s data=%q version=%d\n", createdPath, updatedData, updatedStat.Version)

	data, stat, err = conn.Get(createdPath)
	if err != nil {
		return fmt.Errorf("READ %s after update: %w", createdPath, err)
	}
	fmt.Printf("READ   path=%s data=%q version=%d\n", createdPath, data, stat.Version)

	if err := conn.Delete(createdPath, stat.Version); err != nil {
		return fmt.Errorf("DELETE %s: %w", createdPath, err)
	}
	created = false
	fmt.Printf("DELETE path=%s version=%d\n", createdPath, stat.Version)

	exists, _, err := conn.Exists(createdPath)
	if err != nil {
		return fmt.Errorf("EXISTS %s after delete: %w", createdPath, err)
	}
	if exists {
		return fmt.Errorf("DELETE verification failed: %s still exists", createdPath)
	}
	fmt.Printf("VERIFY path=%s exists=%t\n", createdPath, exists)
	return nil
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
