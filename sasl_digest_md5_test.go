package zk

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestParseDigestChallenge(t *testing.T) {
	challenge, err := parseDigestChallenge(`realm="zk-sasl-md5",nonce="abc123",qop="auth,auth-int",charset=utf-8,algorithm=md5-sess`)
	if err != nil {
		t.Fatalf("parseDigestChallenge returned error: %v", err)
	}
	if challenge.Realm != "zk-sasl-md5" || challenge.Nonce != "abc123" {
		t.Fatalf("unexpected challenge: %+v", challenge)
	}
	if len(challenge.Qop) != 2 || challenge.Qop[0] != "auth" || challenge.Qop[1] != "auth-int" {
		t.Fatalf("unexpected qop list: %#v", challenge.Qop)
	}
	if challenge.Charset != "utf-8" || challenge.Algorithm != "md5-sess" {
		t.Fatalf("unexpected challenge options: %+v", challenge)
	}
}

func TestParseDigestChallengeEscapedValue(t *testing.T) {
	challenge, err := parseDigestChallenge(`realm="zk\"realm,one",nonce="abc\\123",qop="auth",algorithm=md5-sess`)
	if err != nil {
		t.Fatalf("parseDigestChallenge returned error: %v", err)
	}
	if challenge.Realm != `zk"realm,one` || challenge.Nonce != `abc\123` {
		t.Fatalf("quoted values were not decoded: %+v", challenge)
	}
}

func TestParseDigestChallengeValidation(t *testing.T) {
	tests := []struct {
		name      string
		challenge string
		want      error
	}{
		{name: "missing nonce", challenge: `realm="zk",qop="auth"`, want: ErrInvalidSASLChallenge},
		{name: "unsupported qop", challenge: `nonce="n",qop="auth-int"`, want: ErrUnsupportedSASLQop},
		{name: "unsupported algorithm", challenge: `nonce="n",qop="auth",algorithm=sha-256`, want: ErrUnsupportedSASLAlgorithm},
		{name: "unsupported charset", challenge: `nonce="n",qop="auth",charset=iso-8859-1`, want: ErrUnsupportedSASLCharset},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := parseDigestChallenge(test.challenge)
			if !errors.Is(err, test.want) {
				t.Fatalf("got error %v, want %v", err, test.want)
			}
		})
	}
}

func TestParseDigestChallengeDefaultsQopToAuth(t *testing.T) {
	challenge, err := parseDigestChallenge(`nonce="n",algorithm=md5-sess`)
	if err != nil {
		t.Fatal(err)
	}
	if len(challenge.Qop) != 1 || challenge.Qop[0] != "auth" {
		t.Fatalf("qop = %#v", challenge.Qop)
	}
}

func TestComputeDigestMD5RFC2831(t *testing.T) {
	response, rspauth := computeDigestMD5(
		"chris",
		"elwood.innosoft.com",
		"secret",
		"OA6MG9tEQGm2hh",
		"OA6MHXh6VqTrRk",
		"00000001",
		"auth",
		"imap/elwood.innosoft.com",
	)
	if response != "d388dad90d4bbd760a152321f2143af7" {
		t.Fatalf("response = %s", response)
	}
	if rspauth != "ea40f60335c427b5527b84dbabcdfffd" {
		t.Fatalf("rspauth = %s", rspauth)
	}
}

func TestDigestMD5ClientVerifiesRspauth(t *testing.T) {
	client := newDigestMD5Client(SASLConfig{
		Username:   "chris",
		Password:   "secret",
		Protocol:   "imap",
		ServerName: "elwood.innosoft.com",
	})
	client.cnonceGenerator = func() (string, error) { return "OA6MHXh6VqTrRk", nil }

	response, complete, err := client.Step([]byte(`realm="elwood.innosoft.com",nonce="OA6MG9tEQGm2hh",qop="auth",algorithm=md5-sess,charset=utf-8`))
	if err != nil || complete {
		t.Fatalf("first Step = complete %t, error %v", complete, err)
	}
	if !strings.Contains(string(response), "response=d388dad90d4bbd760a152321f2143af7") {
		t.Fatalf("unexpected response token: %s", response)
	}

	response, complete, err = client.Step([]byte("rspauth=ea40f60335c427b5527b84dbabcdfffd"))
	if err != nil || !complete || response != nil {
		t.Fatalf("final Step = token %q, complete %t, error %v", response, complete, err)
	}
}

func TestDigestMD5ClientRejectsInvalidRspauth(t *testing.T) {
	client := newDigestMD5Client(SASLConfig{
		Username:   "chris",
		Password:   "secret",
		Protocol:   "imap",
		ServerName: "elwood.innosoft.com",
	})
	client.cnonceGenerator = func() (string, error) { return "OA6MHXh6VqTrRk", nil }
	if _, _, err := client.Step([]byte(`realm="elwood.innosoft.com",nonce="OA6MG9tEQGm2hh",qop="auth",algorithm=md5-sess`)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := client.Step([]byte("rspauth=00000000000000000000000000000000")); !errors.Is(err, ErrInvalidSASLServerResponse) {
		t.Fatalf("got error %v", err)
	}
}

func TestSASLConfigDefaults(t *testing.T) {
	conn := &Conn{}
	WithSASL(SASLConfig{Username: "user", Password: "password"})(conn)
	if conn.saslConfig.Mechanism != SASLDigestMD5 {
		t.Fatalf("mechanism = %q", conn.saslConfig.Mechanism)
	}
	if conn.saslConfig.Protocol != defaultSASLProtocol || conn.saslConfig.ServerName != defaultSASLServerName {
		t.Fatalf("unexpected service defaults: %+v", conn.saslConfig)
	}
	if conn.saslConfig.Timeout != defaultSASLTimeout {
		t.Fatalf("timeout = %s", conn.saslConfig.Timeout)
	}
	if conn.SASLState() != SASLStateInitial {
		t.Fatalf("state = %s", conn.SASLState())
	}
}

func TestSASLConfigValidationBeforeConnect(t *testing.T) {
	tests := []struct {
		name   string
		config SASLConfig
		want   error
	}{
		{name: "username", config: SASLConfig{Password: "password"}, want: ErrMissingSASLUsername},
		{name: "password", config: SASLConfig{Username: "user"}, want: ErrMissingSASLPassword},
		{name: "mechanism", config: SASLConfig{Mechanism: "PLAIN", Username: "user", Password: "password"}, want: ErrUnsupportedSASLMechanism},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			conn, _, err := Connect([]string{"127.0.0.1:1"}, time.Second, WithSASL(test.config))
			if conn != nil {
				conn.Close()
			}
			if !errors.Is(err, test.want) {
				t.Fatalf("got error %v, want %v", err, test.want)
			}
		})
	}
}

func TestSASLStateString(t *testing.T) {
	tests := map[SASLState]string{
		SASLStateDisabled:     "DISABLED",
		SASLStateInitial:      "INITIAL",
		SASLStateIntermediate: "INTERMEDIATE",
		SASLStateComplete:     "COMPLETE",
		SASLStateFailed:       "FAILED",
		SASLState(99):         "UNKNOWN",
	}
	for state, want := range tests {
		if got := state.String(); got != want {
			t.Fatalf("state %d = %q, want %q", state, got, want)
		}
	}
}

func TestSessionClosedRequireSASLAuthError(t *testing.T) {
	if err := errSessionClosedRequireSASLAuth.toError(); !errors.Is(err, ErrSessionClosedRequireSASLAuth) {
		t.Fatalf("error = %v", err)
	}
}
