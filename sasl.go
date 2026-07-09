package zk

import (
	"sync/atomic"
	"time"
)

const defaultSASLTimeout = 10 * time.Second

type SASLMechanism string

const (
	SASLDigestMD5 SASLMechanism = "DIGEST-MD5"
)

type SASLConfig struct {
	Mechanism       SASLMechanism
	Username        string
	Password        string
	AuthorizationID string
	Protocol        string
	ServerName      string
	Realm           string
	Timeout         time.Duration
}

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

func WithSASL(config SASLConfig) connOption {
	return func(c *Conn) {
		cfg, err := normalizeSASLConfig(config)
		if err != nil {
			c.saslConfigErr = err
			return
		}
		c.saslConfig = &cfg
	}
}

func WithSASLDigest(username, password string) connOption {
	return WithSASL(SASLConfig{
		Mechanism: SASLDigestMD5,
		Username:  username,
		Password:  password,
	})
}

func (c *Conn) SASLState() SASLState {
	return SASLState(atomic.LoadInt32(&c.saslState))
}

func (c *Conn) setSASLState(state SASLState) {
	atomic.StoreInt32(&c.saslState, int32(state))
}

func normalizeSASLConfig(config SASLConfig) (SASLConfig, error) {
	if config.Mechanism == "" {
		config.Mechanism = SASLDigestMD5
	}
	if config.Mechanism != SASLDigestMD5 {
		return config, ErrUnsupportedSASLMechanism
	}
	if config.Username == "" {
		return config, ErrMissingSASLUsername
	}
	if config.Password == "" {
		return config, ErrMissingSASLPassword
	}
	if config.Timeout < 0 {
		return config, ErrInvalidSASLConfig
	}
	if config.AuthorizationID == "" {
		config.AuthorizationID = config.Username
	}
	if config.Protocol == "" {
		config.Protocol = "zookeeper"
	}
	if config.ServerName == "" {
		config.ServerName = "zk-sasl-md5"
	}
	if config.Timeout == 0 {
		config.Timeout = defaultSASLTimeout
	}
	return config, nil
}
