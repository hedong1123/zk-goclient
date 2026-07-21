package zk

import "errors"

var (
	ErrUnsupportedSASLMechanism  = errors.New("zk: unsupported SASL mechanism")
	ErrMissingSASLUsername       = errors.New("zk: missing SASL username")
	ErrMissingSASLPassword       = errors.New("zk: missing SASL password")
	ErrInvalidSASLChallenge      = errors.New("zk: invalid SASL challenge")
	ErrUnsupportedSASLQop        = errors.New("zk: unsupported SASL qop")
	ErrUnsupportedSASLAlgorithm  = errors.New("zk: unsupported SASL algorithm")
	ErrUnsupportedSASLCharset    = errors.New("zk: unsupported SASL charset")
	ErrInvalidSASLServerResponse = errors.New("zk: invalid SASL server response")
	ErrSASLAuthFailed            = errors.New("zk: SASL authentication failed")
	ErrSASLTimeout               = errors.New("zk: SASL authentication timeout")
)
