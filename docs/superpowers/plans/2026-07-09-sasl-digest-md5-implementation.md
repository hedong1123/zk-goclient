# SASL DIGEST-MD5 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add ZooKeeper SASL DIGEST-MD5 authentication to this `go-zookeeper/zk` fork while preserving existing no-auth and `AddAuth("digest", ...)` behavior.

**Architecture:** Implement SASL as a pre-send authentication phase after ZooKeeper session establishment and before `sendLoop` starts. Reuse the existing `sendRequest` plus `recvLoop` response dispatch path for `opSasl`, and keep DIGEST-MD5 parsing/calculation isolated in `sasl_digest_md5.go`.

**Tech Stack:** Go 1.13-compatible code, standard library crypto packages, existing reflection packet encoder/decoder, existing `Conn` goroutine model.

## Global Constraints

- Keep `Connect` asynchronous; remote SASL failures surface through events, state, and request errors.
- Do not change no-SASL event order.
- Do not log passwords, SASL tokens, digest response, cnonce, or session password.
- First version supports only `DIGEST-MD5`, `qop=auth`, and no security layer.
- Local config errors are returned by `Connect`; remote auth errors happen in the connection loop.
- Preserve `AddAuth("digest", ...)` behavior and replay it after SASL on reconnect.
- Test-first implementation: every production behavior added below starts with a failing test.

---

## File Structure

- Modify `constants.go`: add `opSasl`, op name, and SASL error vars if not split.
- Modify `structs.go`: change SASL token structs to `[]byte`, add request struct mapping.
- Modify `conn.go`: add SASL config/state fields, option validation, pre-send auth phase, and SASL round trips.
- Create `sasl.go`: public SASL config, state, options, defaults, validation.
- Create `sasl_error.go`: public SASL errors.
- Create `sasl_digest_md5.go`: challenge parser, response builder, `rspauth` verification, DIGEST-MD5 client state machine.
- Create `sasl_digest_md5_test.go`: unit tests for defaults, parser, digest vectors, and final token validation.
- Create `sasl_conn_test.go`: focused connection-state tests using `net.Pipe`.
- Create `sasl_local_integration_test.go`: optional local test against `ZK_SASL_TEST_ADDR`, `ZK_SASL_TEST_USER`, and `ZK_SASL_TEST_PASSWORD`.

## Task 1: Protocol Types and Public SASL API

**Files:**
- Modify: `constants.go`
- Modify: `structs.go`
- Modify: `conn.go`
- Create: `sasl.go`
- Create: `sasl_error.go`
- Test: `sasl_digest_md5_test.go`

**Interfaces:**
- Produces: `type SASLMechanism string`
- Produces: `const SASLDigestMD5 SASLMechanism = "DIGEST-MD5"`
- Produces: `type SASLConfig struct`
- Produces: `type SASLState int32`
- Produces: `func WithSASL(config SASLConfig) connOption`
- Produces: `func WithSASLDigest(username, password string) connOption`
- Produces: `func (c *Conn) SASLState() SASLState`
- Produces: `func normalizeSASLConfig(config SASLConfig) (SASLConfig, error)`
- Produces: `opSasl = 102`
- Produces: `getSaslRequest.Token []byte`, `setSaslRequest.Token []byte`, `setSaslResponse.Token []byte`

- [ ] **Step 1: Write failing API/default tests**

Add to `sasl_digest_md5_test.go`:

```go
package zk

import (
    "errors"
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
```

- [ ] **Step 2: Run tests and verify they fail**

Run:

```powershell
go test ./... -run "TestSASLConfig|TestSASLStateString|TestSASLProtocolStructsUseBytes"
```

Expected: FAIL because `SASLConfig`, `normalizeSASLConfig`, `SASLState`, and error variables do not exist, and `setSaslResponse.Token` is currently `string`.

- [ ] **Step 3: Implement minimal API and protocol changes**

Create `sasl_error.go`:

```go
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
    ErrSASLAuthFailed           = errors.New("zk: SASL authentication failed")
    ErrSASLTimeout              = errors.New("zk: SASL authentication timeout")
)
```

Create `sasl.go` with config defaults, validation, options, and state helpers. Add `saslConfig *SASLConfig` and `saslState int32` to `Conn`, initialize `saslState` to disabled, and have `Connect` return config validation errors before starting `conn.loop`.

Modify `constants.go` to add `opSasl = 102` and `opSasl: "sasl"`.

Modify `structs.go` so `setSaslRequest.Token` and `setSaslResponse.Token` are `[]byte`, and add `case opSasl: return &getSaslRequest{}`.

- [ ] **Step 4: Run tests and verify they pass**

Run:

```powershell
go test ./... -run "TestSASLConfig|TestSASLStateString|TestSASLProtocolStructsUseBytes"
```

Expected: PASS.

## Task 2: DIGEST-MD5 Challenge and Response

**Files:**
- Create: `sasl_digest_md5.go`
- Modify: `sasl_digest_md5_test.go`

**Interfaces:**
- Consumes: `SASLConfig`, `SASLDigestMD5`, SASL errors from Task 1.
- Produces: `func newDigestMD5Client(config SASLConfig) *digestMD5Client`
- Produces: `func parseDigestChallenge(token []byte) (digestChallenge, error)`
- Produces: `func (c *digestMD5Client) EvaluateChallenge(challenge []byte) ([]byte, bool, error)`

- [ ] **Step 1: Write failing parser and digest tests**

Add tests for quoted commas, unsupported qop, RFC 2831 response vector, valid `rspauth`, and invalid `rspauth`.

- [ ] **Step 2: Run tests and verify they fail**

Run:

```powershell
go test ./... -run "TestParseDigestChallenge|TestDigestMD5"
```

Expected: FAIL because parser and digest client do not exist.

- [ ] **Step 3: Implement DIGEST-MD5**

Implement a small parser that splits on commas outside quotes, unescapes quoted values, and supports repeated `realm` fields. Implement MD5 response per RFC 2831 with `authzid` included when non-empty. Generate `cnonce` with `crypto/rand`. Validate server final token by checking `rspauth`.

- [ ] **Step 4: Run tests and verify they pass**

Run:

```powershell
go test ./... -run "TestParseDigestChallenge|TestDigestMD5"
```

Expected: PASS.

## Task 3: SASL Round Trip and Connection State Gate

**Files:**
- Modify: `conn.go`
- Create: `sasl_conn_test.go`

**Interfaces:**
- Consumes: `newDigestMD5Client`, `getSaslRequest`, `setSaslResponse`, `opSasl`.
- Produces: `func (c *Conn) authenticateSASL(ctx context.Context) error`
- Produces: `func (c *Conn) saslRoundTrip(ctx context.Context, token []byte, timeout time.Duration) ([]byte, error)`
- Produces: pre-send auth flow in `loop(ctx)`.

- [ ] **Step 1: Write failing connection tests**

Use `net.Pipe` to verify `saslRoundTrip` sends `opSasl` with byte token and receives byte token through `recvLoop`. Add a loop-level test or focused helper test showing queued business requests are not sent until the pre-send auth phase completes.

- [ ] **Step 2: Run tests and verify they fail**

Run:

```powershell
go test ./... -run "TestSASLRoundTrip|TestSASLPreSend"
```

Expected: FAIL because `saslRoundTrip` and pre-send auth flow do not exist.

- [ ] **Step 3: Implement round trip and pre-send flow**

Add `authenticateSASL`, `saslRoundTrip`, a `runPreSendAuth` helper, and update `loop(ctx)` so it starts `recvLoop` before pre-send auth and starts `sendLoop` only after SASL plus `resendZkAuthFn` succeeds. On fatal SASL errors, set `SASLStateFailed`, send `StateAuthFailed`, close the socket, flush pending requests with the SASL error, and stop reconnecting for that connection.

- [ ] **Step 4: Run tests and verify they pass**

Run:

```powershell
go test ./... -run "TestSASLRoundTrip|TestSASLPreSend"
```

Expected: PASS.

## Task 4: Local SASL Integration Test

**Files:**
- Create: `sasl_local_integration_test.go`

**Interfaces:**
- Consumes: public `Connect`, `WithSASLDigest`, `StateSaslAuthenticated`, `StateAuthFailed`.
- Produces: opt-in test guarded by env vars.

- [ ] **Step 1: Write failing opt-in integration test**

Create a test that skips unless `ZK_SASL_TEST_ADDR`, `ZK_SASL_TEST_USER`, and `ZK_SASL_TEST_PASSWORD` are set. It connects, waits for `StateSaslAuthenticated`, then performs `Exists("/")`.

- [ ] **Step 2: Run against local server and verify failure before full connection implementation**

Run:

```powershell
$env:ZK_SASL_TEST_ADDR="127.0.0.1:2181"; $env:ZK_SASL_TEST_USER="admin"; $env:ZK_SASL_TEST_PASSWORD="<password>"; go test ./... -run TestLocalSASLDigestMD5 -count=1
```

Expected before Task 3 is complete: FAIL or timeout because SASL is not yet wired.

- [ ] **Step 3: Keep test opt-in and make it pass after Task 3**

Ensure test only runs when env vars are set and uses condition polling on events instead of sleeps.

- [ ] **Step 4: Run local integration**

Run:

```powershell
$env:ZK_SASL_TEST_ADDR="127.0.0.1:2181"; $env:ZK_SASL_TEST_USER="admin"; $env:ZK_SASL_TEST_PASSWORD="<password>"; go test ./... -run TestLocalSASLDigestMD5 -count=1
```

Expected: PASS against the provided local SASL-enabled server.

## Task 5: Final Verification and Commit

**Files:**
- Modify as needed based on formatting and test feedback.

**Interfaces:**
- Consumes: all previous tasks.
- Produces: formatted, verified, committed implementation.

- [ ] **Step 1: Format changed Go files**

Run:

```powershell
gofmt -w sasl.go sasl_error.go sasl_digest_md5.go sasl_digest_md5_test.go sasl_conn_test.go sasl_local_integration_test.go conn.go constants.go structs.go
```

- [ ] **Step 2: Run focused unit tests**

Run:

```powershell
go test ./... -run "TestSASL|TestParseDigestChallenge|TestDigestMD5" -count=1
```

Expected: PASS.

- [ ] **Step 3: Run local SASL integration**

Run:

```powershell
$env:ZK_SASL_TEST_ADDR="127.0.0.1:2181"; $env:ZK_SASL_TEST_USER="admin"; $env:ZK_SASL_TEST_PASSWORD="<password>"; go test ./... -run TestLocalSASLDigestMD5 -count=1
```

Expected: PASS if local service is reachable and credentials match.

- [ ] **Step 4: Run full test suite and record known environment result**

Run:

```powershell
go test ./...
```

Expected in this workspace: existing integration tests may fail if `zookeeper/bin` is absent. Record the exact result in the final message.

- [ ] **Step 5: Commit only this turn's files**

Run:

```powershell
git status --short
git add constants.go structs.go conn.go sasl.go sasl_error.go sasl_digest_md5.go sasl_digest_md5_test.go sasl_conn_test.go sasl_local_integration_test.go docs/superpowers/plans/2026-07-09-sasl-digest-md5-implementation.md
git commit -m "实现 SASL DIGEST-MD5 认证"
```

---

## Self-Review

- Spec coverage: API, protocol structs, DIGEST-MD5, connection gate, reconnect, tests, and local integration are covered by Tasks 1-4.
- Scope: one feature in one Go module; no unrelated refactor.
- Type consistency: all task interfaces use `[]byte` token structs, `SASLConfig`, `SASLState`, `authenticateSASL`, and `saslRoundTrip`.
- Known environment gap: full `go test ./...` requires `zookeeper/bin` for existing integration tests; local SASL verification uses the user-provided `127.0.0.1:2181` service instead.
