package zk

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"strings"
)

type digestChallenge struct {
	Realm     string
	Realms    []string
	Nonce     string
	Qop       []string
	Charset   string
	Algorithm string
}

type digestMD5Client struct {
	username        string
	password        string
	authorizationID string
	protocol        string
	serverName      string
	realm           string

	cnonce func() (string, error)

	step      int
	completed bool

	nonce     string
	cnonceVal string
	nc        string
	qop       string
	digestURI string
	ha1Hex    string
}

func newDigestMD5Client(config SASLConfig) *digestMD5Client {
	return &digestMD5Client{
		username:        config.Username,
		password:        config.Password,
		authorizationID: config.AuthorizationID,
		protocol:        config.Protocol,
		serverName:      config.ServerName,
		realm:           config.Realm,
		cnonce:          randomDigestCnonce,
	}
}

func (c *digestMD5Client) Mechanism() string {
	return string(SASLDigestMD5)
}

func (c *digestMD5Client) HasInitialResponse() bool {
	return false
}

func (c *digestMD5Client) InitialResponse() ([]byte, error) {
	return nil, nil
}

func (c *digestMD5Client) EvaluateChallenge(challenge []byte) ([]byte, bool, error) {
	if c.completed {
		return nil, true, nil
	}

	if c.step == 0 {
		ch, err := parseDigestChallenge(challenge)
		if err != nil {
			return nil, false, err
		}
		response, err := c.buildResponse(ch)
		if err != nil {
			return nil, false, err
		}
		c.step++
		return response, false, nil
	}

	if err := c.verifyFinalToken(challenge); err != nil {
		return nil, false, err
	}
	c.completed = true
	c.step++
	return nil, true, nil
}

func parseDigestChallenge(token []byte) (digestChallenge, error) {
	pairs, err := parseDigestPairs(string(token))
	if err != nil {
		return digestChallenge{}, err
	}

	ch := digestChallenge{}
	if realms := pairs["realm"]; len(realms) > 0 {
		ch.Realms = append(ch.Realms, realms...)
		ch.Realm = realms[0]
	}
	if nonce := firstDigestValue(pairs, "nonce"); nonce != "" {
		ch.Nonce = nonce
	}
	if qop := firstDigestValue(pairs, "qop"); qop != "" {
		parts := strings.Split(qop, ",")
		for _, part := range parts {
			if value := strings.TrimSpace(part); value != "" {
				ch.Qop = append(ch.Qop, value)
			}
		}
	} else {
		ch.Qop = []string{"auth"}
	}
	ch.Charset = strings.ToLower(firstDigestValue(pairs, "charset"))
	ch.Algorithm = strings.ToLower(firstDigestValue(pairs, "algorithm"))

	if ch.Nonce == "" {
		return digestChallenge{}, ErrInvalidSASLChallenge
	}
	if !digestContains(ch.Qop, "auth") {
		return digestChallenge{}, ErrUnsupportedSASLQop
	}
	if ch.Algorithm != "" && ch.Algorithm != "md5-sess" {
		return digestChallenge{}, ErrUnsupportedSASLAlgorithm
	}
	if ch.Charset != "" && ch.Charset != "utf-8" {
		return digestChallenge{}, ErrUnsupportedSASLCharset
	}

	return ch, nil
}

func (c *digestMD5Client) buildResponse(ch digestChallenge) ([]byte, error) {
	realm := c.selectRealm(ch)
	cnonce, err := c.cnonce()
	if err != nil {
		return nil, err
	}
	c.nonce = ch.Nonce
	c.cnonceVal = cnonce
	c.nc = "00000001"
	c.qop = "auth"
	c.digestURI = c.protocol + "/" + c.serverName

	c.ha1Hex = digestMD5HA1Hex(c.username, realm, c.password, c.nonce, c.cnonceVal, c.authorizationID)
	ha2Hex := md5HexString("AUTHENTICATE:" + c.digestURI)
	response := md5HexString(strings.Join([]string{
		c.ha1Hex,
		c.nonce,
		c.nc,
		c.cnonceVal,
		c.qop,
		ha2Hex,
	}, ":"))

	fields := []string{
		`username="` + digestQuote(c.username) + `"`,
		`realm="` + digestQuote(realm) + `"`,
		`nonce="` + digestQuote(c.nonce) + `"`,
		`cnonce="` + digestQuote(c.cnonceVal) + `"`,
		`nc=` + c.nc,
		`qop=` + c.qop,
		`digest-uri="` + digestQuote(c.digestURI) + `"`,
		`maxbuf=65536`,
		`response=` + response,
		`charset=utf-8`,
	}
	if c.authorizationID != "" {
		fields = append(fields, `authzid="`+digestQuote(c.authorizationID)+`"`)
	}
	return []byte(strings.Join(fields, ",")), nil
}

func (c *digestMD5Client) verifyFinalToken(token []byte) error {
	if len(strings.TrimSpace(string(token))) == 0 {
		return nil
	}

	pairs, err := parseDigestPairs(string(token))
	if err != nil {
		return err
	}
	rspauth := firstDigestValue(pairs, "rspauth")
	if rspauth == "" {
		return ErrInvalidSASLFinalToken
	}
	ha2Hex := md5HexString(":" + c.digestURI)
	expected := md5HexString(strings.Join([]string{
		c.ha1Hex,
		c.nonce,
		c.nc,
		c.cnonceVal,
		c.qop,
		ha2Hex,
	}, ":"))
	if subtle.ConstantTimeCompare([]byte(rspauth), []byte(expected)) != 1 {
		return ErrInvalidSASLFinalToken
	}
	return nil
}

func (c *digestMD5Client) selectRealm(ch digestChallenge) string {
	if c.realm != "" {
		for _, realm := range ch.Realms {
			if realm == c.realm {
				return realm
			}
		}
		return c.realm
	}
	if ch.Realm != "" {
		return ch.Realm
	}
	return c.serverName
}

func parseDigestPairs(s string) (map[string][]string, error) {
	fields := splitDigestFields(s)
	pairs := make(map[string][]string, len(fields))
	for _, field := range fields {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		idx := strings.Index(field, "=")
		if idx <= 0 {
			return nil, ErrInvalidSASLChallenge
		}
		key := strings.ToLower(strings.TrimSpace(field[:idx]))
		value, err := digestValue(field[idx+1:])
		if err != nil {
			return nil, err
		}
		pairs[key] = append(pairs[key], value)
	}
	return pairs, nil
}

func splitDigestFields(s string) []string {
	var fields []string
	start := 0
	inQuote := false
	escaped := false
	for i, r := range s {
		switch {
		case escaped:
			escaped = false
		case r == '\\' && inQuote:
			escaped = true
		case r == '"':
			inQuote = !inQuote
		case r == ',' && !inQuote:
			fields = append(fields, s[start:i])
			start = i + 1
		}
	}
	fields = append(fields, s[start:])
	return fields
}

func digestValue(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if s[0] != '"' {
		return s, nil
	}
	if len(s) < 2 || s[len(s)-1] != '"' {
		return "", ErrInvalidSASLChallenge
	}
	var b strings.Builder
	escaped := false
	for _, r := range s[1 : len(s)-1] {
		if escaped {
			b.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		b.WriteRune(r)
	}
	if escaped {
		return "", ErrInvalidSASLChallenge
	}
	return b.String(), nil
}

func firstDigestValue(pairs map[string][]string, key string) string {
	values := pairs[key]
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func digestContains(values []string, want string) bool {
	for _, value := range values {
		if strings.EqualFold(value, want) {
			return true
		}
	}
	return false
}

func digestMD5HA1Hex(username, realm, password, nonce, cnonce, authzid string) string {
	h := md5.Sum([]byte(username + ":" + realm + ":" + password))
	a1 := make([]byte, 0, len(h)+len(nonce)+len(cnonce)+len(authzid)+3)
	a1 = append(a1, h[:]...)
	a1 = append(a1, ':')
	a1 = append(a1, nonce...)
	a1 = append(a1, ':')
	a1 = append(a1, cnonce...)
	if authzid != "" {
		a1 = append(a1, ':')
		a1 = append(a1, authzid...)
	}
	sum := md5.Sum(a1)
	return hex.EncodeToString(sum[:])
}

func md5HexString(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func digestQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

func randomDigestCnonce() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
