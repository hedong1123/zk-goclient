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

### SASLConfig 详细配置

`WithSASLDigest(username, password)` 是强制 SASL 的快捷方式，等价于使用默认值
调用 `WithSASL`。需要显式指定协议名称、服务端名称或超时时间时，使用完整配置：

```go
conn, events, err := zk.Connect(
	[]string{"127.0.0.1:2181"},
	30*time.Second,
	zk.WithSASL(zk.SASLConfig{
		Mechanism:  zk.SASLDigestMD5,
		Username:   "admin",
		Password:   "<password>",
		Required:   true,
		Protocol:   "zookeeper",
		ServerName: "zk-sasl-md5",
		Timeout:    10 * time.Second,
	}),
)
if err != nil {
	return err
}
defer conn.Close()

_ = events
```

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `Enabled` | `true` | 调用 `WithSASL` 时自动设为 `true`，无需由调用方设置。 |
| `Mechanism` | `SASLDigestMD5` | 当前仅支持 `DIGEST-MD5`；其他值会使 `Connect` 立即返回 `ErrUnsupportedSASLMechanism`。 |
| `Username` | 无 | SASL 用户名，不能为空。 |
| `Password` | 无 | SASL 密码，不能为空；请从环境变量或密钥管理服务注入，不要写入源码或日志。 |
| `Required` | `false` | `true` 表示 SASL 失败后拒绝连接、发送 `StateAuthFailed` 并使待发送请求返回认证错误；生产环境建议设为 `true`。`false` 仅适用于服务端允许认证失败客户端继续连接的兼容场景。 |
| `Protocol` | `zookeeper` | DIGEST-MD5 的协议名称，参与 `digest-uri` 计算。TongZK/ZooKeeper 的常用值为 `zookeeper`。 |
| `ServerName` | `zk-sasl-md5` | DIGEST-MD5 服务端名称，参与 `digest-uri` 计算，默认组合为 `zookeeper/zk-sasl-md5`。必须与服务端 SASL/JAAS 约定一致。 |
| `Timeout` | `10s` | 每次底层 socket SASL 握手的总超时；小于等于零时使用默认值。 |

`Connect` 会异步建立连接：静态配置错误（用户名、密码、机制）会直接由 `Connect`
返回；网络或服务端认证错误通过事件流报告。对 `Required=true` 的连接，只有
`conn.SASLState() == zk.SASLStateComplete` 后才会发出 `StateHasSession`，此时才应发送
业务请求。收到 `StateAuthFailed` 或 `SASLStateFailed` 时，应停止业务操作并检查凭据、
`Protocol`、`ServerName` 与服务端 SASL 配置。

```go
for event := range events {
	switch event.State {
	case zk.StateHasSession:
		if conn.SASLState() == zk.SASLStateComplete {
			// SASL 已完成，可以开始 get/create/set/delete 等业务操作。
		}
	case zk.StateAuthFailed:
		// SASL 失败；不要继续发送业务请求。
	}
}
```

每次 TCP 重连（即使 ZooKeeper session 已恢复）都会重新完成 SASL DIGEST-MD5 握手，随后
才重放普通 `AddAuth` 凭据和恢复 watches。

完整的连接和增删查改示例见
[`_examples/sasl_digest_md5`](./_examples/sasl_digest_md5/README.md)。

Run the opt-in integration test against a SASL-enabled server with:

```powershell
$env:ZK_SASL_TEST = '1'
$env:ZK_SASL_SERVER = '127.0.0.1:2181'
$env:ZK_SASL_USERNAME = 'admin'
$env:ZK_SASL_PASSWORD = '<password>'
go test -run '^TestIntegration_SASLDigestMD5$' -count=1 -v
```
