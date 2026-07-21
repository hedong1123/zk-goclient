Native Go Zookeeper Client Library
===================================

[![GoDoc](https://godoc.org/github.com/go-zookeeper/zk?status.svg)](https://godoc.org/github.com/go-zookeeper/zk)
[![unittest](https://github.com/go-zookeeper/zk/actions/workflows/unittest.yaml/badge.svg?branch=master&event=push)](https://github.com/go-zookeeper/zk/actions/workflows/unittest.yaml)
[![Coverage Status](https://img.shields.io/codecov/c/github/go-zookeeper/zk/master)](https://codecov.io/gh/go-zookeeper/zk/branch/master)

License
-------

3-clause BSD. See [LICENSE](LICENSE) file.

SASL DIGEST-MD5
---------------

This fork can authenticate a ZooKeeper/TongZK connection with SASL
DIGEST-MD5 before ordinary requests, pings, or watch restoration are sent:

```go
conn, events, err := zk.Connect(
	[]string{"127.0.0.1:2181"},
	30*time.Second,
	zk.WithSASLDigest("admin", "password"),
)
if err != nil {
	return err
}
defer conn.Close()

_ = events
if conn.SASLState() != zk.SASLStateComplete {
	// Connect starts the connection loop asynchronously. Wait for the
	// StateHasSession event before issuing this check in real applications.
}
```

Use `WithSASL(SASLConfig{...})` to override the default service protocol,
server name, timeout, or required/optional behavior. `WithSASLDigest` uses
`zookeeper/zk-sasl-md5`, a 10-second authentication timeout, and required
authentication. Every new TCP connection, including a recovered ZooKeeper
session, performs SASL authentication again.

Run the opt-in integration test against a SASL-enabled server with:

```powershell
$env:ZK_SASL_TEST = '1'
$env:ZK_SASL_SERVER = '127.0.0.1:2181'
$env:ZK_SASL_USERNAME = 'admin'
$env:ZK_SASL_PASSWORD = '<password>'
go test -run '^TestIntegration_SASLDigestMD5$' -count=1 -v
```
