package zk

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strings"
)

const digestNonceCount = "00000001"

type digestChallenge struct {
	Realm     string
	Nonce     string
	Qop       []string
	Charset   string
	Algorithm string
}

type digestMD5Client struct {
	username        string
	password        string
	protocol        string
	serverName      string
	step            int
	completed       bool
	expectedRspauth string
	cnonceGenerator func() (string, error)
}

func newDigestMD5Client(config SASLConfig) *digestMD5Client {
	return &digestMD5Client{
		username:        config.Username,
		password:        config.Password,
		protocol:        config.Protocol,
		serverName:      config.ServerName,
		cnonceGenerator: randomDigestCnonce,
	}
}

func (c *digestMD5Client) HasInitialResponse() bool {
	return false
}

func (c *digestMD5Client) Start() ([]byte, error) {
	return []byte{}, nil
}

func (c *digestMD5Client) Step(challenge []byte) ([]byte, bool, error) {
	if c.completed {
		return nil, true, nil
	}

	switch c.step {
	case 0:
		parsed, err := parseDigestChallenge(string(challenge))
		if err != nil {
			return nil, false, err
		}
		response, expectedRspauth, err := c.buildResponse(parsed)
		if err != nil {
			return nil, false, err
		}
		c.expectedRspauth = expectedRspauth
		c.step++
		return response, false, nil
	case 1:
		if err := verifyDigestRspauth(challenge, c.expectedRspauth); err != nil {
			return nil, false, err
		}
		c.completed = true
		c.step++
		return nil, true, nil
	default:
		return nil, false, ErrInvalidSASLServerResponse
	}
}

func parseDigestChallenge(raw string) (digestChallenge, error) {
	directives, err := parseDigestDirectives(raw)
	if err != nil {
		return digestChallenge{}, fmt.Errorf("%w: %v", ErrInvalidSASLChallenge, err)
	}

	challenge := digestChallenge{
		Realm:     firstDigestDirective(directives, "realm"),
		Nonce:     firstDigestDirective(directives, "nonce"),
		Charset:   strings.ToLower(firstDigestDirective(directives, "charset")),
		Algorithm: strings.ToLower(firstDigestDirective(directives, "algorithm")),
	}
	if challenge.Nonce == "" {
		return digestChallenge{}, ErrInvalidSASLChallenge
	}

	qopDirective := firstDigestDirective(directives, "qop")
	if qopDirective == "" {
		qopDirective = "auth"
	}
	for _, qop := range strings.Split(qopDirective, ",") {
		qop = strings.ToLower(strings.TrimSpace(qop))
		if qop != "" {
			challenge.Qop = append(challenge.Qop, qop)
		}
	}
	if !containsString(challenge.Qop, "auth") {
		return digestChallenge{}, ErrUnsupportedSASLQop
	}
	if challenge.Algorithm != "" && challenge.Algorithm != "md5-sess" {
		return digestChallenge{}, ErrUnsupportedSASLAlgorithm
	}
	if challenge.Charset != "" && challenge.Charset != "utf-8" {
		return digestChallenge{}, ErrUnsupportedSASLCharset
	}
	return challenge, nil
}

func (c *digestMD5Client) buildResponse(challenge digestChallenge) ([]byte, string, error) {
	realm := challenge.Realm
	if realm == "" {
		realm = c.serverName
	}
	cnonce, err := c.cnonceGenerator()
	if err != nil {
		return nil, "", err
	}
	digestURI := c.protocol + "/" + c.serverName

	response, rspauth := computeDigestMD5(
		c.username,
		realm,
		c.password,
		challenge.Nonce,
		cnonce,
		digestNonceCount,
		"auth",
		digestURI,
	)

	parts := make([]string, 0, 9)
	if challenge.Charset == "utf-8" {
		parts = append(parts, "charset=utf-8")
	}
	parts = append(parts,
		"username="+quoteDigestValue(c.username),
		"realm="+quoteDigestValue(realm),
		"nonce="+quoteDigestValue(challenge.Nonce),
		"nc="+digestNonceCount,
		"cnonce="+quoteDigestValue(cnonce),
		"digest-uri="+quoteDigestValue(digestURI),
		"response="+response,
		"qop=auth",
	)
	return []byte(strings.Join(parts, ",")), rspauth, nil
}

func computeDigestMD5(username, realm, password, nonce, cnonce, nonceCount, qop, digestURI string) (string, string) {
	userRealmPassword := md5.Sum([]byte(username + ":" + realm + ":" + password))
	a1 := make([]byte, 0, len(userRealmPassword)+len(nonce)+len(cnonce)+2)
	a1 = append(a1, userRealmPassword[:]...)
	a1 = append(a1, ':')
	a1 = append(a1, nonce...)
	a1 = append(a1, ':')
	a1 = append(a1, cnonce...)
	ha1 := md5Hex(a1)

	responseA2 := md5Hex([]byte("AUTHENTICATE:" + digestURI))
	rspauthA2 := md5Hex([]byte(":" + digestURI))
	prefix := ha1 + ":" + nonce + ":" + nonceCount + ":" + cnonce + ":" + qop + ":"
	return md5Hex([]byte(prefix + responseA2)), md5Hex([]byte(prefix + rspauthA2))
}

func verifyDigestRspauth(token []byte, expected string) error {
	directives, err := parseDigestDirectives(string(token))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSASLServerResponse, err)
	}
	actual := firstDigestDirective(directives, "rspauth")
	actualBytes, actualErr := hex.DecodeString(actual)
	expectedBytes, expectedErr := hex.DecodeString(expected)
	if actualErr != nil || expectedErr != nil || len(actualBytes) != md5.Size || len(expectedBytes) != md5.Size || subtle.ConstantTimeCompare(actualBytes, expectedBytes) != 1 {
		return ErrInvalidSASLServerResponse
	}
	return nil
}

func parseDigestDirectives(raw string) (map[string][]string, error) {
	directives := make(map[string][]string)
	for index := 0; index < len(raw); {
		for index < len(raw) && (raw[index] == ' ' || raw[index] == '\t' || raw[index] == ',') {
			index++
		}
		if index == len(raw) {
			break
		}

		keyStart := index
		for index < len(raw) && raw[index] != '=' && raw[index] != ' ' && raw[index] != '\t' {
			index++
		}
		key := strings.ToLower(strings.TrimSpace(raw[keyStart:index]))
		for index < len(raw) && (raw[index] == ' ' || raw[index] == '\t') {
			index++
		}
		if key == "" || index >= len(raw) || raw[index] != '=' {
			return nil, fmt.Errorf("malformed directive near byte %d", keyStart)
		}
		index++
		for index < len(raw) && (raw[index] == ' ' || raw[index] == '\t') {
			index++
		}

		var value strings.Builder
		if index < len(raw) && raw[index] == '"' {
			index++
			closed := false
			for index < len(raw) {
				switch raw[index] {
				case '\\':
					index++
					if index >= len(raw) {
						return nil, fmt.Errorf("unterminated escape in %s", key)
					}
					value.WriteByte(raw[index])
					index++
				case '"':
					index++
					closed = true
				default:
					value.WriteByte(raw[index])
					index++
				}
				if closed {
					break
				}
			}
			if !closed {
				return nil, fmt.Errorf("unterminated quoted value for %s", key)
			}
			for index < len(raw) && (raw[index] == ' ' || raw[index] == '\t') {
				index++
			}
			if index < len(raw) && raw[index] != ',' {
				return nil, fmt.Errorf("unexpected data after %s", key)
			}
		} else {
			valueStart := index
			for index < len(raw) && raw[index] != ',' {
				index++
			}
			value.WriteString(strings.TrimSpace(raw[valueStart:index]))
		}

		directives[key] = append(directives[key], value.String())
		if index < len(raw) && raw[index] == ',' {
			index++
		}
	}
	if len(directives) == 0 {
		return nil, fmt.Errorf("empty directive list")
	}
	return directives, nil
}

func firstDigestDirective(directives map[string][]string, key string) string {
	values := directives[key]
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func quoteDigestValue(value string) string {
	value = strings.ReplaceAll(value, "\\", "\\\\")
	value = strings.ReplaceAll(value, "\"", "\\\"")
	return "\"" + value + "\""
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func md5Hex(data []byte) string {
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}

func randomDigestCnonce() (string, error) {
	data := make([]byte, 16)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return hex.EncodeToString(data), nil
}
