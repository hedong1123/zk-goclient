# go-zookeeper/zk fork 支持 SASL DIGEST-MD5 设计修订稿

日期：2026-07-09

## 1. 结论

在当前 fork 中增加 ZooKeeper 客户端侧 SASL DIGEST-MD5 是可行的，推荐做成内部 fork 的小步增强，而不是直接依赖上游未合并 PR。

推荐方案是：

1. 保持现有 `Connect`、无认证连接、`AddAuth("digest", ...)` 行为不变。
2. 新增 `WithSASLDigest` / `WithSASL` 连接选项。
3. 增加 `opSasl = 102`，修正现有 SASL token 结构为 `[]byte`。
4. 在 ZooKeeper session 建立后、`sendLoop` 放行业务请求前完成 SASL 握手。
5. 每次 TCP 重连后重新执行 SASL，再重放原有 `AddAuth` 凭据和 watches。
6. SASL 认证失败不降级为无认证连接，明确进入 `StateAuthFailed`，并让排队请求收到认证失败错误。

风险等级：中等。协议本身清晰，当前代码也有合适接入点；主要风险在 DIGEST-MD5 细节、异步连接语义、重连错误传播和真实 ZooKeeper/TongZK 兼容性测试。

## 2. 依据和当前状态

### 2.1 外部协议依据

Apache ZooKeeper 协议定义了独立的 SASL opcode：`ZooDefs.OpCode.sasl = 102`。它不同于普通 ACL 认证使用的 `auth = 100`。

Apache ZooKeeper jute 协议中 `GetSASLRequest`、`SetSASLRequest`、`SetSASLResponse` 的 `token` 都是 `buffer`，也就是 Go 侧应建模为 `[]byte`，不是 `string`。

Apache Java 客户端通过 `ZooKeeperSaslClient` 管理 SASL 握手，使用 `GetSASLRequest` / `SetSASLResponse` 和 `ZooDefs.OpCode.sasl` 交换 token。Java 侧 DIGEST-MD5 默认使用 `protocol="zookeeper"`、`serverName="zk-sasl-md5"` 创建 SASL client。

截至 2026-07-09，上游 `go-zookeeper/zk` 仍有 SASL 相关 Issue 和 PR 未合并：Issue #40、Issue #158、PR #152 都显示为 Open。因此内部 fork 自行实现是合理路径，但可以参考上游讨论，不能直接把未合并 PR 当作稳定生产依赖。

### 2.2 本仓库代码现状

当前仓库的连接状态机集中在 `conn.go`：

- `Connect` 只做参数和 host provider 初始化，然后启动后台 `conn.loop(ctx)`，不会等待真实网络连接完成。
- `connect()` 建立 TCP 连接并发送 `StateConnecting`、`StateConnected`。
- `authenticate()` 发送 ZooKeeper `ConnectRequest`，收到 `ConnectResponse` 后设置 session 信息并发送 `StateHasSession`。
- `sendLoop()` 从 `sendChan` 取普通请求并写入 socket，也负责 ping。
- `recvLoop()` 负责读取响应，根据 xid 回填 `requests` 中的 pending request。
- `sendRequest()` 会直接写 socket，并依赖 `recvLoop()` 收响应；当前 `resendZkAuth()` 已经用它在重连后重放 `AddAuth` 凭据。

这说明 SASL 不需要重写整套收发模型。最稳的接入点是：session 建立后先启动 `recvLoop()`，然后在 `sendLoop()` 启动前用 `sendRequest(opSasl, ...)` 完成 SASL 握手。

`constants.go` 里已经有 `StateSaslAuthenticated` 和 `StateAuthFailed`。第一期不需要新增公开连接状态枚举，只需要真正使用这些状态。

`structs.go` 里已经存在：

```go
type getSaslRequest struct {
    Token []byte
}

type setSaslRequest struct {
    Token string
}

type setSaslResponse struct {
    Token string
}
```

这里不是“完全没有 SASL 结构”，而是结构不完整：`setSaslRequest` 和 `setSaslResponse` 的 `Token` 应改为 `[]byte`。

## 3. 参考方案需要优化的地方

| 原方案点 | 问题 | 修订建议 |
| --- | --- | --- |
| 认为需要新增全部 SASL request/response 结构 | 本仓库已有部分结构，但 response token 类型错误 | 保留命名风格，修正为 `[]byte`，补 `opSasl` 和 op name |
| 设计 `Required` / `Enabled` 字段 | `WithSASL` 本身已表达 enabled；`Required=false` 容易产生静默降级 | 第一期只支持显式必需 SASL，不提供可选降级 |
| 暗示 SASL 失败可以从 `Connect` 返回 | 当前 `Connect` 是异步语义，真实连接在 goroutine 中发生 | 本地参数错误可从 `Connect` 返回；远端认证失败通过事件、状态和请求错误暴露 |
| 建议写 `writeRequestDirect` / `readResponseDirect` | 直接读 socket 会绕开 `recvLoop`，还要处理 watcher event、ping、xid 分发 | 使用现有 `sendRequest` + `recvLoop`，减少并发和协议风险 |
| 成功事件推荐不新增 | 本仓库已有 `StateSaslAuthenticated` | SASL 成功时发送该事件；无 SASL 场景事件序列不变 |
| DIGEST-MD5 final token 简化为直接完成 | 服务端可能返回 `rspauth`，不校验会削弱互认证语义 | 若 final token 包含 `rspauth`，必须校验；空 final token 可兼容接受 |
| 默认只给 `ServerName=zk-sasl-md5` | 这是 Java ZooKeeper DIGEST-MD5 默认值，但仍应允许配置 | 默认 `Protocol=zookeeper`、`ServerName=zk-sasl-md5`，允许覆盖 |

## 4. 推荐公共 API

新增 `sasl.go`：

```go
package zk

import "time"

type SASLMechanism string

const (
    SASLDigestMD5 SASLMechanism = "DIGEST-MD5"
)

type SASLConfig struct {
    Mechanism SASLMechanism
    Username  string
    Password  string

    // AuthorizationID 默认等于 Username，用于贴近 Java ZooKeeper 客户端行为。
    AuthorizationID string

    // Protocol 默认 zookeeper。
    Protocol string

    // ServerName 默认 zk-sasl-md5。
    ServerName string

    // Realm 可选。为空时使用服务端 challenge 中的 realm；若 challenge 也为空，则使用 ServerName。
    Realm string

    // Timeout 默认 10s，仅限制 SASL 握手等待。
    Timeout time.Duration
}

func WithSASL(config SASLConfig) connOption
func WithSASLDigest(username, password string) connOption
func (c *Conn) SASLState() SASLState
```

不建议加入 `Enabled`。`Conn.saslConfig != nil` 就代表启用。

不建议第一期加入 `Required`。调用方显式传入 `WithSASL` 后，认证失败必须失败，不能降级为无认证连接。后续如果确有兼容老集群的需求，应单独设计 `WithOptionalSASL`，让安全语义从 API 名称上可见。

参数校验分两层：

- `Connect` 返回前可校验：不支持的 mechanism、空 username、空 password、非法 timeout。
- 远端认证失败、challenge 不合法、qop 不支持、`rspauth` 不匹配等发生在后台连接流程中，通过事件和请求错误暴露。

## 5. 协议和结构修改

### 5.1 constants.go

新增：

```go
const (
    opSasl = 102
)
```

并加入：

```go
opSasl: "sasl",
```

### 5.2 structs.go

修正或补齐：

```go
type getSaslRequest struct {
    Token []byte
}

type setSaslRequest struct {
    Token []byte
}

type setSaslResponse struct {
    Token []byte
}
```

`requestStructForOp` 增加：

```go
case opSasl:
    return &getSaslRequest{}
```

`setSaslRequest` 对客户端实现不是必须，但 jute 协议中存在，保留并修正类型可以避免后续维护歧义。

## 6. Conn 状态和字段

新增字段：

```go
type Conn struct {
    // existing fields ...
    saslConfig *SASLConfig
    saslState  SASLState // 用 atomic int32 方式读写
}
```

新增状态：

```go
type SASLState int32

const (
    SASLStateDisabled SASLState = iota
    SASLStateInitial
    SASLStateIntermediate
    SASLStateComplete
    SASLStateFailed
)
```

`SASLState()` 使用 atomic 读取，避免额外锁；实现风格可参考现有 `Conn.State()`。

事件语义：

- 未配置 SASL：保持现有事件序列不变。
- 配置 SASL 且成功：`StateHasSession` 之后发送 `StateSaslAuthenticated`。
- 配置 SASL 且认证失败：发送 `StateAuthFailed`，关闭当前连接；致命认证失败时停止重连并关闭 `eventChan`。

注意：由于当前 `authenticate()` 已经在 session 成功后发送 `StateHasSession`，SASL 场景下 `StateHasSession` 只表示 ZooKeeper session 建立，不表示 SASL 完成。业务请求仍会被 `sendLoop` 前置闸门阻止，直到 `StateSaslAuthenticated` 后才写入 socket。

## 7. 连接状态机设计

推荐将当前 loop 从“认证后同时启动 send/recv 两个 goroutine”调整为：

```text
connect TCP
  -> authenticate ZooKeeper session
  -> create closeChan
  -> start recvLoop
  -> run pre-send authentication synchronously
       -> if saslConfig != nil: authenticateSASL
       -> resendZkAuth
  -> if pre-send authentication succeeds:
       -> hostProvider.Connected()
       -> start sendLoop
       -> sendSetWatches()
       -> wait send/recv loops
  -> if pre-send authentication fails:
       -> classify fatal vs transient
       -> close socket
       -> flush queued requests with the classified error
```

这样做有几个好处：

- `recvLoop` 已启动，SASL request 可以走现有 `sendRequest()`，不用自己直接读 socket。
- `sendLoop` 未启动，普通业务请求、ping、watch 恢复请求都不会提前发送。
- `resendZkAuth()` 与 SASL 处于同一个 pre-send 阶段，语义清楚：先连接级 SASL，再重放普通 ACL auth。
- pre-send 错误可以直接传回 loop，避免现在 goroutine 内日志打印后外层只能用 `ErrConnectionClosed` flush 的问题。

推荐顺序：

1. `authenticateSASL(ctx, c)`。
2. `resendZkAuthFn(ctx, c)`。
3. `hostProvider.Connected()`。
4. `sendLoop()`。
5. `sendSetWatches()`。

原因是 SASL 是连接认证，`AddAuth("digest")` 是 ACL 身份认证。服务端强制 SASL 时，普通 `opSetAuth` 也不应早于 SASL。

`sendSetWatches()` 保持现有“排队恢复 watch”的模式即可；它必须在 pre-send authentication 成功之后才被调用，并依赖已经启动的 `sendLoop` 实际写出请求。

## 8. SASL 握手设计

新增内部接口：

```go
type saslClient interface {
    Mechanism() string
    HasInitialResponse() bool
    InitialResponse() ([]byte, error)
    EvaluateChallenge(challenge []byte) (response []byte, complete bool, err error)
}
```

`authenticateSASL` 伪代码：

```go
func (c *Conn) authenticateSASL(ctx context.Context) error {
    cfg := c.saslConfig
    if cfg == nil {
        c.setSASLState(SASLStateDisabled)
        return nil
    }

    client, err := newSASLClient(*cfg)
    if err != nil {
        c.setSASLState(SASLStateFailed)
        return err
    }

    c.setSASLState(SASLStateInitial)

    token := []byte{}
    if client.HasInitialResponse() {
        token, err = client.InitialResponse()
        if err != nil {
            c.setSASLState(SASLStateFailed)
            return err
        }
    }

    for {
        serverToken, err := c.saslRoundTrip(ctx, token, cfg.Timeout)
        if err != nil {
            c.setSASLState(SASLStateFailed)
            return err
        }

        token, complete, err = client.EvaluateChallenge(serverToken)
        if err != nil {
            c.setSASLState(SASLStateFailed)
            return err
        }

        if complete {
            c.setSASLState(SASLStateComplete)
            c.setState(StateSaslAuthenticated)
            return nil
        }

        c.setSASLState(SASLStateIntermediate)
        if token == nil {
            c.setSASLState(SASLStateFailed)
            return ErrInvalidSASLToken
        }
    }
}
```

`saslRoundTrip` 使用现有请求路径：

```go
func (c *Conn) saslRoundTrip(ctx context.Context, token []byte, timeout time.Duration) ([]byte, error) {
    res := &setSaslResponse{}
    resChan, err := c.sendRequest(opSasl, &getSaslRequest{Token: token}, res, nil)
    if err != nil {
        return nil, err
    }

    timer := time.NewTimer(timeout)
    defer timer.Stop()

    select {
    case r := <-resChan:
        if r.err != nil {
            return nil, r.err
        }
        return res.Token, nil
    case <-timer.C:
        _ = c.conn.Close()
        return nil, ErrSASLTimeout
    case <-c.closeChan:
        return nil, ErrConnectionClosed
    case <-c.shouldQuit:
        return nil, ErrClosing
    case <-ctx.Done():
        return nil, ctx.Err()
    }
}
```

## 9. DIGEST-MD5 设计

第一期只支持：

- mechanism：`DIGEST-MD5`
- qop：`auth`
- algorithm：`md5-sess` 或服务端省略 algorithm
- charset：`utf-8` 或服务端省略 charset 且输入为 ASCII 兼容

第一期不支持：

- `GSSAPI` / Kerberos
- `PLAIN`
- `auth-int`
- `auth-conf`
- security layer 后续加密或完整性保护
- FIPS 环境下的 MD5 替代实现

### 9.1 默认值

```go
Mechanism:       SASLDigestMD5
AuthorizationID: Username
Protocol:        "zookeeper"
ServerName:      "zk-sasl-md5"
Timeout:         10 * time.Second
```

这些默认值贴近 Apache ZooKeeper Java 客户端的 DIGEST-MD5 行为。

### 9.2 Challenge 解析

必须支持：

- quoted string
- 逗号在引号内不分隔字段
- `\"` 和 `\\` 转义
- `qop="auth,auth-int"` 这类列表
- 多个 `realm` 候选，优先匹配 `SASLConfig.Realm`，否则取第一个

必须校验：

```go
nonce != ""
qop includes "auth"
algorithm == "" || algorithm == "md5-sess"
charset == "" || strings.EqualFold(charset, "utf-8")
```

### 9.3 Response 计算

关键字段：

- `username`
- `realm`
- `nonce`
- `cnonce`
- `nc = "00000001"`
- `qop = "auth"`
- `digest-uri = Protocol + "/" + ServerName`
- `response`
- `charset = "utf-8"`
- `authzid`，当 `AuthorizationID` 非空时携带

计算时需要注意 raw bytes 和 hex string 的区别：

```text
HA1 = MD5(username ":" realm ":" password)
A1  = HA1(raw bytes) ":" nonce ":" cnonce [ ":" authzid ]
HA2 = MD5("AUTHENTICATE:" digest-uri)

response = HEX(MD5(
    HEX(MD5(A1)) ":" nonce ":" nc ":" cnonce ":" qop ":" HEX(HA2)
))
```

服务端 final token 如果包含 `rspauth`，需要使用：

```text
HA2-rspauth = MD5(":" digest-uri)
rspauth = HEX(MD5(
    HEX(MD5(A1)) ":" nonce ":" nc ":" cnonce ":" qop ":" HEX(HA2-rspauth)
))
```

若服务端返回空 final token，可以兼容接受；若返回非空 token 但没有可识别的 `rspauth`，应返回 `ErrInvalidSASLFinalToken`。

`cnonce` 必须使用 `crypto/rand` 生成，不使用 `math/rand`。

## 10. 错误设计

新增错误：

```go
var (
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

错误分类：

- 本地配置错误：`Connect` 直接返回。
- 认证语义错误：设置 `SASLStateFailed`、发送 `StateAuthFailed`、flush pending request、停止重连。
- 网络错误或临时断连：沿用当前重连逻辑。

认证语义错误包括：

- server 返回 `ErrAuthFailed`
- challenge 无效
- qop/algorithm/charset 不支持
- `rspauth` 不匹配
- 服务端不支持 `opSasl` 且客户端显式配置了 SASL

## 11. 日志和安全要求

允许日志：

- mechanism
- username
- server address
- SASL state
- 错误类别

禁止日志：

- password
- 原始 challenge token
- 原始 response token
- response digest
- cnonce
- session passwd

示例：

```text
zk: SASL DIGEST-MD5 authentication started username=console server=127.0.0.1:2181
zk: SASL DIGEST-MD5 authentication completed username=console server=127.0.0.1:2181
zk: SASL DIGEST-MD5 authentication failed username=console server=127.0.0.1:2181 err=zk: client authentication failed
```

DIGEST-MD5 使用 MD5，不能提供传输层加密。若部署环境允许，建议 SASL 与 TLS 一起使用。第一期实现不改变当前 fork 的 TLS 能力范围。

## 12. 与 AddAuth 的关系

`AddAuth("digest", ...)` 继续表示普通 ZooKeeper ACL 认证，走 `opSetAuth = 100`。

SASL DIGEST-MD5 是连接级 SASL 握手，走 `opSasl = 102`。

两者可以并存，但顺序必须是：

```text
ConnectRequest / ConnectResponse
  -> SASL DIGEST-MD5
  -> replay AddAuth credentials
  -> send watches
  -> send business requests
```

如果 SASL 成功后创建 SASL ACL，调用方可使用：

```go
acl := []zk.ACL{
    {Perms: zk.PermAll, Scheme: "sasl", ID: "console"},
}
```

如果还需要 digest ACL 身份，可继续：

```go
err := conn.AddAuth("digest", []byte("admin:admin-password"))
```

## 13. 使用示例

简化写法：

```go
conn, events, err := zk.Connect(
    servers,
    30*time.Second,
    zk.WithSASLDigest("console", "console-password"),
)
if err != nil {
    return err
}
defer conn.Close()

go func() {
    for event := range events {
        if event.Type == zk.EventSession && event.State == zk.StateAuthFailed {
            // 认证失败，记录并停止后续业务。
        }
        if event.Type == zk.EventSession && event.State == zk.StateSaslAuthenticated {
            // SASL 已完成。
        }
    }
}()
```

完整写法：

```go
conn, events, err := zk.Connect(
    servers,
    30*time.Second,
    zk.WithSASL(zk.SASLConfig{
        Mechanism: zk.SASLDigestMD5,
        Username:  username,
        Password:  password,
        Protocol:  "zookeeper",
        ServerName: "zk-sasl-md5",
        Timeout:   10 * time.Second,
    }),
)
```

注意：远端密码错误不会稳定地从 `Connect` 返回，因为 `Connect` 保持当前库的异步连接语义。测试连接类业务应等待 `StateSaslAuthenticated` 或 `StateAuthFailed`。

## 14. 测试设计

### 14.1 单元测试

新增 `sasl_digest_md5_test.go`：

- `TestSASLConfigDefaults`
- `TestSASLConfigValidation`
- `TestSASLStateString`
- `TestParseDigestChallenge`
- `TestParseDigestChallengeQuotedComma`
- `TestParseDigestChallengeEscapedQuote`
- `TestParseDigestChallengeMultipleRealms`
- `TestParseDigestChallengeMissingNonce`
- `TestDigestMD5ResponseRFCVector`
- `TestDigestMD5ResponseWithAuthzID`
- `TestDigestMD5UnsupportedQop`
- `TestDigestMD5UnsupportedAlgorithm`
- `TestDigestMD5UnsupportedCharset`
- `TestDigestMD5VerifyRspauth`
- `TestDigestMD5InvalidRspauth`
- `TestSASLRedactedLogs`

### 14.2 连接状态机测试

使用 fake net.Conn 或测试 server 验证：

- SASL 完成前，普通请求进入 `sendChan` 但不会写 socket。
- SASL 成功后，`sendLoop` 才发送排队请求。
- SASL 成功后重放 `AddAuth`。
- SASL 失败后 pending request 收到认证失败错误。
- SASL timeout 会关闭当前 socket。
- 普通网络断开仍按现有逻辑重连。

### 14.3 集成测试

复用 `server_java_test.go` 的真实 ZooKeeper 启动能力，扩展配置：

- 临时生成 `jaas.conf`：

```text
Server {
  org.apache.zookeeper.server.auth.DigestLoginModule required
  user_console="console-password";
};
```

- `zoo.cfg` 增加：

```text
authProvider.1=org.apache.zookeeper.server.auth.SASLAuthenticationProvider
requireClientAuthScheme=sasl
sessionRequireClientSASLAuth=true
```

不同 ZooKeeper 版本对强制 SASL 的配置支持存在差异，集成测试需要按服务端版本做 skip 或兼容分支。

测试矩阵：

| 服务端 | 客户端 | 预期 |
| --- | --- | --- |
| 无 SASL | 无 SASL | 成功，事件序列不变 |
| 强制 SASL | 无 SASL | 业务请求失败，不误判可用 |
| 强制 SASL | 正确用户名密码 | `StateSaslAuthenticated`，业务成功 |
| 强制 SASL | 错误密码 | `StateAuthFailed`，pending request 失败 |
| 强制 SASL | 缺 username/password | `Connect` 返回本地参数错误 |
| 强制 SASL | `sasl:console` ACL 有权限 | 操作成功 |
| 强制 SASL | `sasl:console` ACL 无权限 | 返回 `ErrNoAuth` |
| 强制 SASL | 服务端重启或连接断开 | 重连后重新 SASL，业务恢复 |
| 强制 SASL + digest ACL | SASL 后 AddAuth digest | 两类身份均可用 |

## 15. 实施顺序

1. 新增 API 和错误类型：`sasl.go`、`sasl_error.go`。
2. 增加 `SASLState`、配置默认值、配置校验。
3. 增加 `opSasl`，修正 `structs.go` 中 SASL token 类型。
4. 实现 DIGEST-MD5 parser、response、rspauth 校验和单元测试。
5. 调整 `conn.loop`，引入 pre-send authentication 阶段。
6. 接入 `authenticateSASL` 和 `saslRoundTrip`。
7. 修正认证失败的错误传播和 flush 行为。
8. 增加连接状态机测试。
9. 增加真实 ZooKeeper/TongZK 集成测试。
10. 控制台接入 `WithSASLDigest` 并联调。

## 16. 验收标准

功能验收：

- 无认证连接行为不变。
- `AddAuth("digest", ...)` 行为不变。
- 正确 SASL DIGEST-MD5 用户名密码可以连接并访问授权节点。
- 错误密码会进入 `StateAuthFailed`，不会静默降级。
- SASL 完成前不会发送普通业务请求、ping 或 watch 恢复请求。
- TCP 重连或服务端切换后会重新执行 SASL。
- SASL 成功后再重放 `AddAuth` 凭据。

代码验收：

- DIGEST-MD5 细节集中在 `sasl*.go`。
- `conn.go` 只保留状态机接入和 round trip 调用。
- 不打印密码和 token。
- 单元测试覆盖 challenge 解析、response 计算、rspauth 校验。
- 集成测试覆盖成功、失败、重连、ACL。

兼容性验收：

- 现有 no-SASL 测试不需要修改预期事件序列。
- 未配置 SASL 时不产生 `StateSaslAuthenticated`。
- `Connect` 保持异步连接语义。
- Go module import path 保持 `github.com/go-zookeeper/zk`，控制台可通过 `replace` 接入内部 fork。

## 17. 参考资料

- 本仓库参考文档：`Go Zookeeper SASL DIGEST-MD5 Design Proposal.docx`
- Apache ZooKeeper `ZooDefs.OpCode.sasl = 102`：https://github.com/apache/zookeeper/blob/master/zookeeper-server/src/main/java/org/apache/zookeeper/ZooDefs.java
- Apache ZooKeeper jute 协议 `GetSASLRequest` / `SetSASLResponse`：https://raw.githubusercontent.com/apache/zookeeper/master/zookeeper-jute/src/main/resources/zookeeper.jute
- Apache ZooKeeper Java SASL 客户端： https://github.com/apache/zookeeper/blob/master/zookeeper-server/src/main/java/org/apache/zookeeper/client/ZooKeeperSaslClient.java
- Apache ZooKeeper `SecurityUtils.createSaslClient` DIGEST-MD5 默认值： https://github.com/apache/zookeeper/blob/master/zookeeper-server/src/main/java/org/apache/zookeeper/util/SecurityUtils.java
- go-zookeeper/zk Issue #40： https://github.com/go-zookeeper/zk/issues/40
- go-zookeeper/zk Issue #158： https://github.com/go-zookeeper/zk/issues/158
- go-zookeeper/zk PR #152： https://github.com/go-zookeeper/zk/pull/152
- RFC 2831 DIGEST-MD5： https://datatracker.ietf.org/doc/html/rfc2831
