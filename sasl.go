package zk

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"
)

// SASLMechanism identifies a SASL authentication mechanism.
type SASLMechanism string

const (
	// SASLDigestMD5 is the DIGEST-MD5 SASL mechanism used by ZooKeeper.
	SASLDigestMD5 SASLMechanism = "DIGEST-MD5"

	defaultSASLProtocol   = "zookeeper"
	defaultSASLServerName = "zk-sasl-md5"
	defaultSASLTimeout    = 10 * time.Second
)

// SASLConfig configures SASL authentication for a connection.
type SASLConfig struct {
	Enabled    bool
	Mechanism  SASLMechanism
	Username   string
	Password   string
	Required   bool
	Protocol   string
	ServerName string
	Timeout    time.Duration
}

// SASLState describes the authentication state of the current socket.
type SASLState int32

const (
	SASLStateDisabled SASLState = iota
	SASLStateInitial
	SASLStateIntermediate
	SASLStateComplete
	SASLStateFailed
)

func (s SASLState) String() string {
	switch s {
	case SASLStateDisabled:
		return "DISABLED"
	case SASLStateInitial:
		return "INITIAL"
	case SASLStateIntermediate:
		return "INTERMEDIATE"
	case SASLStateComplete:
		return "COMPLETE"
	case SASLStateFailed:
		return "FAILED"
	default:
		return "UNKNOWN"
	}
}

// WithSASL enables SASL authentication and applies ZooKeeper DIGEST-MD5
// defaults to fields that are not explicitly configured.
func WithSASL(config SASLConfig) connOption {
	return func(c *Conn) {
		config.Enabled = true
		if config.Mechanism == "" {
			config.Mechanism = SASLDigestMD5
		}
		if config.Protocol == "" {
			config.Protocol = defaultSASLProtocol
		}
		if config.ServerName == "" {
			config.ServerName = defaultSASLServerName
		}
		if config.Timeout <= 0 {
			config.Timeout = defaultSASLTimeout
		}
		c.saslConfig = &config
		c.setSASLState(SASLStateInitial)
	}
}

// WithSASLDigest enables required ZooKeeper SASL DIGEST-MD5 authentication.
func WithSASLDigest(username, password string) connOption {
	return WithSASL(SASLConfig{
		Mechanism: SASLDigestMD5,
		Username:  username,
		Password:  password,
		Required:  true,
	})
}

func validateSASLConfig(config *SASLConfig) error {
	if config == nil || !config.Enabled {
		return nil
	}
	if config.Mechanism != SASLDigestMD5 {
		return fmt.Errorf("%w: %s", ErrUnsupportedSASLMechanism, config.Mechanism)
	}
	if config.Username == "" {
		return ErrMissingSASLUsername
	}
	if config.Password == "" {
		return ErrMissingSASLPassword
	}
	return nil
}

func (c *Conn) saslEnabled() bool {
	return c.saslConfig != nil && c.saslConfig.Enabled
}

func (c *Conn) setSASLState(state SASLState) {
	atomic.StoreInt32((*int32)(&c.saslState), int32(state))
}

// SASLState returns the authentication state of the current socket.
func (c *Conn) SASLState() SASLState {
	return SASLState(atomic.LoadInt32((*int32)(&c.saslState)))
}

type saslClient interface {
	HasInitialResponse() bool
	Start() ([]byte, error)
	Step([]byte) ([]byte, bool, error)
}

func (c *Conn) authenticateSASL() error {
	if !c.saslEnabled() {
		c.setSASLState(SASLStateDisabled)
		return nil
	}
	if err := validateSASLConfig(c.saslConfig); err != nil {
		c.setSASLState(SASLStateFailed)
		return err
	}

	client := saslClient(newDigestMD5Client(*c.saslConfig))
	c.setSASLState(SASLStateInitial)

	var token []byte
	if client.HasInitialResponse() {
		initialToken, err := client.Start()
		if err != nil {
			c.setSASLState(SASLStateFailed)
			return err
		}
		token = initialToken
	} else {
		token = []byte{}
	}

	deadline := time.Now().Add(c.saslConfig.Timeout)
	for {
		serverToken, err := c.saslRoundTrip(token, deadline)
		if err != nil {
			c.setSASLState(SASLStateFailed)
			return err
		}

		nextToken, complete, err := client.Step(serverToken)
		if err != nil {
			c.setSASLState(SASLStateFailed)
			return err
		}
		if complete {
			c.setSASLState(SASLStateComplete)
			return nil
		}

		c.setSASLState(SASLStateIntermediate)
		token = nextToken
	}
}

func (c *Conn) saslRoundTrip(token []byte, deadline time.Time) ([]byte, error) {
	xid := c.nextXid()
	header := &requestHeader{Xid: xid, Opcode: opSASL}
	request := &getSASLRequest{Token: token}
	buf := make([]byte, 4+8+4+len(token))

	n, err := encodePacket(buf[4:], header)
	if err != nil {
		return nil, err
	}
	n2, err := encodePacket(buf[4+n:], request)
	if err != nil {
		return nil, err
	}
	n += n2
	binary.BigEndian.PutUint32(buf[:4], uint32(n))

	if err := c.conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	defer c.conn.SetDeadline(time.Time{})

	if err := writeAll(c.conn, buf[:n+4]); err != nil {
		return nil, normalizeSASLNetworkError(err)
	}

	for {
		responseHeader, payload, err := c.readDirectResponse()
		if err != nil {
			return nil, normalizeSASLNetworkError(err)
		}

		switch responseHeader.Xid {
		case -1:
			event := &watcherEvent{}
			if _, err := decodePacket(payload, event); err != nil {
				return nil, err
			}
			evt := Event{Type: event.Type, State: event.State, Path: event.Path, Server: c.Server()}
			c.sendEvent(evt)
			c.notifyWatches(evt)
			if event.State == StateAuthFailed {
				return nil, ErrSASLAuthFailed
			}
			continue
		case -2:
			continue
		}

		if responseHeader.Xid != xid {
			return nil, fmt.Errorf("%w: unexpected xid %d, want %d", ErrInvalidSASLServerResponse, responseHeader.Xid, xid)
		}
		if responseHeader.Err != errOk {
			return nil, fmt.Errorf("%w: %v", ErrSASLAuthFailed, responseHeader.Err.toError())
		}

		response := &setSASLResponse{}
		if _, err := decodePacket(payload, response); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidSASLServerResponse, err)
		}
		return response.Token, nil
	}
}

func (c *Conn) readDirectResponse() (*responseHeader, []byte, error) {
	lengthBuf := make([]byte, 4)
	if _, err := io.ReadFull(c.conn, lengthBuf); err != nil {
		return nil, nil, err
	}
	length := int(binary.BigEndian.Uint32(lengthBuf))
	if length < 16 {
		return nil, nil, fmt.Errorf("%w: packet length %d", ErrInvalidSASLServerResponse, length)
	}
	if c.maxBufferSize > 0 && length > c.maxBufferSize {
		return nil, nil, fmt.Errorf("%w: packet length %d exceeds max buffer size %d", ErrInvalidSASLServerResponse, length, c.maxBufferSize)
	}

	packet := make([]byte, length)
	if _, err := io.ReadFull(c.conn, packet); err != nil {
		return nil, nil, err
	}
	header := &responseHeader{}
	if _, err := decodePacket(packet[:16], header); err != nil {
		return nil, nil, err
	}
	return header, packet[16:], nil
}

func writeAll(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := writer.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrUnexpectedEOF
		}
		data = data[n:]
	}
	return nil
}

func normalizeSASLNetworkError(err error) error {
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		return fmt.Errorf("%w: %v", ErrSASLTimeout, err)
	}
	return err
}
