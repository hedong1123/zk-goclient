package zk

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSASLConfigDefaults(t *testing.T) {
	cfg, err := normalizeSASLConfig(SASLConfig{
		Username: "admin",
		Password: "secret",
	})
	if err != nil {
		t.Fatalf("normalizeSASLConfig returned error: %v", err)
	}
	if cfg.Mechanism != SASLDigestMD5 {
		t.Fatalf("Mechanism = %q, want %q", cfg.Mechanism, SASLDigestMD5)
	}
	if cfg.AuthorizationID != "admin" {
		t.Fatalf("AuthorizationID = %q, want admin", cfg.AuthorizationID)
	}
	if cfg.Protocol != "zookeeper" {
		t.Fatalf("Protocol = %q, want zookeeper", cfg.Protocol)
	}
	if cfg.ServerName != "zk-sasl-md5" {
		t.Fatalf("ServerName = %q, want zk-sasl-md5", cfg.ServerName)
	}
	if cfg.Timeout != 10*time.Second {
		t.Fatalf("Timeout = %s, want 10s", cfg.Timeout)
	}
}

func TestSASLConfigValidation(t *testing.T) {
	cases := []struct {
		name string
		cfg  SASLConfig
		want error
	}{
		{name: "unsupported mechanism", cfg: SASLConfig{Mechanism: "PLAIN", Username: "u", Password: "p"}, want: ErrUnsupportedSASLMechanism},
		{name: "missing username", cfg: SASLConfig{Password: "p"}, want: ErrMissingSASLUsername},
		{name: "missing password", cfg: SASLConfig{Username: "u"}, want: ErrMissingSASLPassword},
		{name: "negative timeout", cfg: SASLConfig{Username: "u", Password: "p", Timeout: -time.Second}, want: ErrInvalidSASLConfig},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			_, err := normalizeSASLConfig(tt.cfg)
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestSASLStateString(t *testing.T) {
	cases := map[SASLState]string{
		SASLStateDisabled:     "DISABLED",
		SASLStateInitial:      "INITIAL",
		SASLStateIntermediate: "INTERMEDIATE",
		SASLStateComplete:     "COMPLETE",
		SASLStateFailed:       "FAILED",
		SASLState(99):         "UNKNOWN",
	}
	for state, want := range cases {
		if got := state.String(); got != want {
			t.Fatalf("SASLState(%d).String() = %q, want %q", state, got, want)
		}
	}
}

func TestSASLProtocolStructsUseBytes(t *testing.T) {
	req := &getSaslRequest{Token: []byte{1, 2, 3}}
	res := &setSaslResponse{}
	buf := make([]byte, 32)
	n, err := encodePacket(buf, req)
	if err != nil {
		t.Fatalf("encodePacket(getSaslRequest) error: %v", err)
	}
	if _, err := decodePacket(buf[:n], res); err != nil {
		t.Fatalf("decodePacket(setSaslResponse) error: %v", err)
	}
	if string(res.Token) != string(req.Token) {
		t.Fatalf("decoded token = %v, want %v", res.Token, req.Token)
	}
}

func TestParseDigestChallenge(t *testing.T) {
	challenge := []byte(`realm="zk-sasl-md5",nonce="abc123",qop="auth,auth-int",charset=utf-8,algorithm=md5-sess`)
	ch, err := parseDigestChallenge(challenge)
	if err != nil {
		t.Fatalf("parseDigestChallenge returned error: %v", err)
	}
	if ch.Realm != "zk-sasl-md5" {
		t.Fatalf("Realm = %q, want zk-sasl-md5", ch.Realm)
	}
	if ch.Nonce != "abc123" {
		t.Fatalf("Nonce = %q, want abc123", ch.Nonce)
	}
	if len(ch.Qop) != 2 || ch.Qop[0] != "auth" || ch.Qop[1] != "auth-int" {
		t.Fatalf("Qop = %#v, want auth and auth-int", ch.Qop)
	}
	if ch.Charset != "utf-8" {
		t.Fatalf("Charset = %q, want utf-8", ch.Charset)
	}
	if ch.Algorithm != "md5-sess" {
		t.Fatalf("Algorithm = %q, want md5-sess", ch.Algorithm)
	}
}

func TestParseDigestChallengeQuotedComma(t *testing.T) {
	challenge := []byte(`realm="primary,realm",nonce="abc123",qop="auth"`)
	ch, err := parseDigestChallenge(challenge)
	if err != nil {
		t.Fatalf("parseDigestChallenge returned error: %v", err)
	}
	if ch.Realm != "primary,realm" {
		t.Fatalf("Realm = %q, want primary,realm", ch.Realm)
	}
}

func TestParseDigestChallengeEscapedQuote(t *testing.T) {
	challenge := []byte(`realm="zk\"realm",nonce="abc123",qop="auth"`)
	ch, err := parseDigestChallenge(challenge)
	if err != nil {
		t.Fatalf("parseDigestChallenge returned error: %v", err)
	}
	if ch.Realm != `zk"realm` {
		t.Fatalf("Realm = %q, want escaped quote", ch.Realm)
	}
}

func TestParseDigestChallengeMissingNonce(t *testing.T) {
	_, err := parseDigestChallenge([]byte(`realm="zk-sasl-md5",qop="auth"`))
	if !errors.Is(err, ErrInvalidSASLChallenge) {
		t.Fatalf("error = %v, want %v", err, ErrInvalidSASLChallenge)
	}
}

func TestParseDigestChallengeDefaultsMissingQopToAuth(t *testing.T) {
	ch, err := parseDigestChallenge([]byte(`realm="zk-sasl-md5",nonce="abc123",algorithm=md5-sess,charset=utf-8`))
	if err != nil {
		t.Fatalf("parseDigestChallenge returned error: %v", err)
	}
	if len(ch.Qop) != 1 || ch.Qop[0] != "auth" {
		t.Fatalf("Qop = %#v, want default auth", ch.Qop)
	}
}

func TestDigestMD5UnsupportedQop(t *testing.T) {
	_, err := parseDigestChallenge([]byte(`nonce="abc123",qop="auth-conf"`))
	if !errors.Is(err, ErrUnsupportedSASLQop) {
		t.Fatalf("error = %v, want %v", err, ErrUnsupportedSASLQop)
	}
}

func TestDigestMD5UnsupportedAlgorithm(t *testing.T) {
	_, err := parseDigestChallenge([]byte(`nonce="abc123",qop="auth",algorithm=md5`))
	if !errors.Is(err, ErrUnsupportedSASLAlgorithm) {
		t.Fatalf("error = %v, want %v", err, ErrUnsupportedSASLAlgorithm)
	}
}

func TestDigestMD5UnsupportedCharset(t *testing.T) {
	_, err := parseDigestChallenge([]byte(`nonce="abc123",qop="auth",charset=latin1`))
	if !errors.Is(err, ErrUnsupportedSASLCharset) {
		t.Fatalf("error = %v, want %v", err, ErrUnsupportedSASLCharset)
	}
}

func TestDigestMD5ResponseRFCVector(t *testing.T) {
	client := newDigestMD5Client(SASLConfig{
		Username:        "chris",
		Password:        "secret",
		AuthorizationID: "",
		Protocol:        "imap",
		ServerName:      "elwood.innosoft.com",
	})
	client.cnonce = func() (string, error) { return "OA6MHXh6VqTrRk", nil }

	response, complete, err := client.EvaluateChallenge([]byte(`realm="elwood.innosoft.com",nonce="OA6MG9tEQGm2hh",qop="auth",algorithm=md5-sess,charset=utf-8`))
	if err != nil {
		t.Fatalf("EvaluateChallenge returned error: %v", err)
	}
	if complete {
		t.Fatalf("complete = true, want false after DIGEST-MD5 challenge response")
	}
	msg := string(response)
	for _, want := range []string{
		`username="chris"`,
		`realm="elwood.innosoft.com"`,
		`nonce="OA6MG9tEQGm2hh"`,
		`cnonce="OA6MHXh6VqTrRk"`,
		`nc=00000001`,
		`qop=auth`,
		`digest-uri="imap/elwood.innosoft.com"`,
		`maxbuf=65536`,
		`response=d388dad90d4bbd760a152321f2143af7`,
		`charset=utf-8`,
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("response %q does not contain %q", msg, want)
		}
	}
}

func TestDigestMD5ResponseWithAuthzIDMatchesJDK(t *testing.T) {
	client := newDigestMD5Client(SASLConfig{
		Username:        "chris",
		Password:        "secret",
		AuthorizationID: "chris",
		Protocol:        "imap",
		ServerName:      "elwood.innosoft.com",
	})
	client.cnonce = func() (string, error) {
		return "T93HNQCTlWGL3LMZ0wHgZ1V8neS/P61dfzDI3A7n", nil
	}

	response, complete, err := client.EvaluateChallenge([]byte(`realm="elwood.innosoft.com",nonce="OA6MG9tEQGm2hh",qop="auth",algorithm=md5-sess,charset=utf-8`))
	if err != nil {
		t.Fatalf("EvaluateChallenge returned error: %v", err)
	}
	if complete {
		t.Fatalf("complete = false, want false after challenge response")
	}
	msg := string(response)
	for _, want := range []string{
		`authzid="chris"`,
		`maxbuf=65536`,
		`response=e66b8e46ce971d7dec2c8da412dc45f6`,
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("response %q does not contain %q", msg, want)
		}
	}
}

func TestDigestMD5VerifyRspauth(t *testing.T) {
	client := newDigestMD5Client(SASLConfig{
		Username:        "chris",
		Password:        "secret",
		AuthorizationID: "",
		Protocol:        "imap",
		ServerName:      "elwood.innosoft.com",
	})
	client.cnonce = func() (string, error) { return "OA6MHXh6VqTrRk", nil }
	if _, _, err := client.EvaluateChallenge([]byte(`realm="elwood.innosoft.com",nonce="OA6MG9tEQGm2hh",qop="auth",algorithm=md5-sess,charset=utf-8`)); err != nil {
		t.Fatalf("EvaluateChallenge challenge error: %v", err)
	}
	response, complete, err := client.EvaluateChallenge([]byte(`rspauth=ea40f60335c427b5527b84dbabcdfffd`))
	if err != nil {
		t.Fatalf("EvaluateChallenge final token returned error: %v", err)
	}
	if !complete {
		t.Fatalf("complete = false, want true after rspauth")
	}
	if response != nil {
		t.Fatalf("response = %q, want nil final response", response)
	}
}

func TestDigestMD5InvalidRspauth(t *testing.T) {
	client := newDigestMD5Client(SASLConfig{
		Username:        "chris",
		Password:        "secret",
		AuthorizationID: "",
		Protocol:        "imap",
		ServerName:      "elwood.innosoft.com",
	})
	client.cnonce = func() (string, error) { return "OA6MHXh6VqTrRk", nil }
	if _, _, err := client.EvaluateChallenge([]byte(`realm="elwood.innosoft.com",nonce="OA6MG9tEQGm2hh",qop="auth",algorithm=md5-sess,charset=utf-8`)); err != nil {
		t.Fatalf("EvaluateChallenge challenge error: %v", err)
	}
	_, _, err := client.EvaluateChallenge([]byte(`rspauth=bad`))
	if !errors.Is(err, ErrInvalidSASLFinalToken) {
		t.Fatalf("error = %v, want %v", err, ErrInvalidSASLFinalToken)
	}
}
