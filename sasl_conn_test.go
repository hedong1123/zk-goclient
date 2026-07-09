package zk

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"reflect"
	"testing"
	"time"
)

func TestSASLRoundTripUsesOpSaslAndByteTokens(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	conn := &Conn{
		conn:        client,
		closeChan:   make(chan struct{}),
		requests:    make(map[int32]*request),
		recvTimeout: time.Second,
		buf:         make([]byte, bufferSize),
		logger:      DefaultLogger,
	}

	recvDone := make(chan error, 1)
	go func() {
		defer close(conn.closeChan)
		recvDone <- conn.recvLoop(client)
	}()

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		lengthBuf := make([]byte, 4)
		if _, err := io.ReadFull(server, lengthBuf); err != nil {
			t.Errorf("read request length: %v", err)
			return
		}
		blen := int(binary.BigEndian.Uint32(lengthBuf))
		packet := make([]byte, blen)
		if _, err := io.ReadFull(server, packet); err != nil {
			t.Errorf("read request packet: %v", err)
			return
		}
		header := &requestHeader{}
		n, err := decodePacket(packet, header)
		if err != nil {
			t.Errorf("decode request header: %v", err)
			return
		}
		if header.Opcode != opSasl {
			t.Errorf("Opcode = %d, want %d", header.Opcode, opSasl)
			return
		}
		req := &getSaslRequest{}
		if _, err := decodePacket(packet[n:], req); err != nil {
			t.Errorf("decode SASL request: %v", err)
			return
		}
		if !reflect.DeepEqual(req.Token, []byte("hello")) {
			t.Errorf("Token = %v, want hello", req.Token)
			return
		}

		response := make([]byte, 128)
		n, err = encodePacket(response[4:], &responseHeader{Xid: header.Xid})
		if err != nil {
			t.Errorf("encode response header: %v", err)
			return
		}
		n2, err := encodePacket(response[4+n:], &setSaslResponse{Token: []byte("challenge")})
		if err != nil {
			t.Errorf("encode response body: %v", err)
			return
		}
		n += n2
		binary.BigEndian.PutUint32(response[:4], uint32(n))
		if _, err := server.Write(response[:4+n]); err != nil {
			t.Errorf("write response: %v", err)
			return
		}
	}()

	token, err := conn.saslRoundTrip(context.Background(), []byte("hello"), time.Second)
	if err != nil {
		t.Fatalf("saslRoundTrip returned error: %v", err)
	}
	if !reflect.DeepEqual(token, []byte("challenge")) {
		t.Fatalf("token = %v, want challenge", token)
	}

	client.Close()
	<-serverDone
	<-recvDone
}

func TestSASLRoundTripMapsSessionClosedRequiresSASLAuth(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	conn := &Conn{
		conn:        client,
		closeChan:   make(chan struct{}),
		requests:    make(map[int32]*request),
		recvTimeout: time.Second,
		buf:         make([]byte, bufferSize),
		logger:      DefaultLogger,
	}

	recvDone := make(chan error, 1)
	go func() {
		defer close(conn.closeChan)
		recvDone <- conn.recvLoop(client)
	}()

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		header := readSASLRequestForTest(t, server, []byte("bad-token"))
		writeSASLErrorForTest(t, server, header.Xid, errSessionClosedRequiresSASLAuth)
	}()

	_, err := conn.saslRoundTrip(context.Background(), []byte("bad-token"), time.Second)
	if !errors.Is(err, ErrSASLAuthFailed) {
		t.Fatalf("error = %v, want %v", err, ErrSASLAuthFailed)
	}
	if got := err.Error(); got != "zk: SASL authentication failed: username or password is incorrect" {
		t.Fatalf("error string = %q", got)
	}

	client.Close()
	<-serverDone
	<-recvDone
}

func TestRunPreSendAuthRunsSASLBeforeDigestAuth(t *testing.T) {
	var calls []string
	conn := &Conn{
		saslConfig: &SASLConfig{
			Mechanism: SASLDigestMD5,
			Username:  "admin",
			Password:  "secret",
			Timeout:   time.Second,
		},
		authenticateSASLFn: func(ctx context.Context, c *Conn) error {
			calls = append(calls, "sasl")
			return nil
		},
		resendZkAuthFn: func(ctx context.Context, c *Conn) error {
			calls = append(calls, "digest")
			return nil
		},
	}

	if err := conn.runPreSendAuth(context.Background()); err != nil {
		t.Fatalf("runPreSendAuth returned error: %v", err)
	}
	if !reflect.DeepEqual(calls, []string{"sasl", "digest"}) {
		t.Fatalf("calls = %v, want [sasl digest]", calls)
	}
}

func TestSetStateErrIncludesEventError(t *testing.T) {
	conn := &Conn{eventChan: make(chan Event, 1)}
	conn.setStateErr(StateAuthFailed, ErrSASLAuthFailed)

	event := <-conn.eventChan
	if event.State != StateAuthFailed {
		t.Fatalf("State = %s, want %s", event.State, StateAuthFailed)
	}
	if !errors.Is(event.Err, ErrSASLAuthFailed) {
		t.Fatalf("Err = %v, want %v", event.Err, ErrSASLAuthFailed)
	}
}

func TestAuthenticateSASLProcessesDigestMD5FinalPacket(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	conn := &Conn{
		conn: client,
		saslConfig: &SASLConfig{
			Mechanism:       SASLDigestMD5,
			Username:        "chris",
			Password:        "secret",
			AuthorizationID: "",
			Protocol:        "imap",
			ServerName:      "elwood.innosoft.com",
			Timeout:         time.Second,
		},
		closeChan:   make(chan struct{}),
		requests:    make(map[int32]*request),
		recvTimeout: time.Second,
		buf:         make([]byte, bufferSize),
		logger:      DefaultLogger,
	}

	recvDone := make(chan error, 1)
	go func() {
		defer close(conn.closeChan)
		recvDone <- conn.recvLoop(client)
	}()

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		header := readSASLRequestForTest(t, server, []byte{})
		writeSASLResponseForTest(t, server, header.Xid, []byte(`realm="elwood.innosoft.com",nonce="OA6MG9tEQGm2hh",qop="auth",algorithm=md5-sess,charset=utf-8`))

		header = readSASLRequestForTest(t, server, nil)
		if header.Opcode != opSasl {
			t.Errorf("Opcode = %d, want %d", header.Opcode, opSasl)
			return
		}
		writeSASLResponseForTest(t, server, header.Xid, []byte{})
	}()

	if err := conn.authenticateSASL(context.Background()); err != nil {
		t.Fatalf("authenticateSASL returned error: %v", err)
	}
	if conn.SASLState() != SASLStateComplete {
		t.Fatalf("SASLState = %s, want COMPLETE", conn.SASLState())
	}

	client.Close()
	<-serverDone
	<-recvDone
}

func readSASLRequestForTest(t *testing.T, server net.Conn, wantToken []byte) *requestHeader {
	t.Helper()

	lengthBuf := make([]byte, 4)
	if _, err := io.ReadFull(server, lengthBuf); err != nil {
		t.Fatalf("read request length: %v", err)
	}
	blen := int(binary.BigEndian.Uint32(lengthBuf))
	packet := make([]byte, blen)
	if _, err := io.ReadFull(server, packet); err != nil {
		t.Fatalf("read request packet: %v", err)
	}
	header := &requestHeader{}
	n, err := decodePacket(packet, header)
	if err != nil {
		t.Fatalf("decode request header: %v", err)
	}
	req := &getSaslRequest{}
	if _, err := decodePacket(packet[n:], req); err != nil {
		t.Fatalf("decode SASL request: %v", err)
	}
	if wantToken != nil && !reflect.DeepEqual(req.Token, wantToken) {
		t.Fatalf("Token = %v, want %v", req.Token, wantToken)
	}
	return header
}

func writeSASLResponseForTest(t *testing.T, server net.Conn, xid int32, token []byte) {
	t.Helper()

	response := make([]byte, 1024)
	n, err := encodePacket(response[4:], &responseHeader{Xid: xid})
	if err != nil {
		t.Fatalf("encode response header: %v", err)
	}
	n2, err := encodePacket(response[4+n:], &setSaslResponse{Token: token})
	if err != nil {
		t.Fatalf("encode response body: %v", err)
	}
	n += n2
	binary.BigEndian.PutUint32(response[:4], uint32(n))
	if _, err := server.Write(response[:4+n]); err != nil {
		t.Fatalf("write response: %v", err)
	}
}

func writeSASLErrorForTest(t *testing.T, server net.Conn, xid int32, code ErrCode) {
	t.Helper()

	response := make([]byte, 32)
	n, err := encodePacket(response[4:], &responseHeader{Xid: xid, Err: code})
	if err != nil {
		t.Fatalf("encode error response header: %v", err)
	}
	binary.BigEndian.PutUint32(response[:4], uint32(n))
	if _, err := server.Write(response[:4+n]); err != nil {
		t.Fatalf("write error response: %v", err)
	}
}
