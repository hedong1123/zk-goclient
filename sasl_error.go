package zk

import "errors"

var (
	ErrInvalidSASLConfig        = errors.New("zk: invalid SASL config")
	ErrUnsupportedSASLMechanism = errors.New("zk: unsupported SASL mechanism")
	ErrMissingSASLUsername      = errors.New("zk: missing SASL username")
	ErrMissingSASLPassword      = errors.New("zk: missing SASL password")
	ErrInvalidSASLChallenge     = errors.New("zk: invalid SASL challenge")
	ErrInvalidSASLToken         = errors.New("zk: invalid SASL token")
	ErrInvalidSASLFinalToken    = errors.New("zk: invalid SASL final token")
	ErrUnsupportedSASLQop       = errors.New("zk: unsupported SASL qop")
	ErrUnsupportedSASLAlgorithm = errors.New("zk: unsupported SASL algorithm")
	ErrUnsupportedSASLCharset   = errors.New("zk: unsupported SASL charset")
	ErrSASLAuthFailed           = errors.New("zk: SASL authentication failed: username or password is incorrect")
	ErrSASLTimeout              = errors.New("zk: SASL authentication timeout")
)
