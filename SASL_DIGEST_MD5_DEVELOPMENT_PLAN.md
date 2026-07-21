# SASL DIGEST-MD5 开发计划与落地记录

## 1. 设计评审结论

原设计的总体方向正确：ZooKeeper SASL 必须使用 `OpCode.sasl = 102` 和
`GetSASLRequest` / `SetSASLResponse` token 交换，不能等价替换为
`AddAuth("sasl", ...)`。结合当前工程的单体 `conn.go` 状态机，落地时做了以下修订：

1. 当前 `Connect` 是异步建连 API。用户名、密码、机制等静态参数在
   `Connect` 返回前校验；网络握手失败通过 `StateAuthFailed`、
   `SASLStateFailed` 及等待中业务请求的 `ErrSASLAuthFailed` 返回，不能保证由
   `Connect` 同步返回运行期认证错误。
2. SASL 使用独占 socket 的同步握手，位置在 `ConnectResponse` 之后、
   send/recv loop 之前。这样无需在公共请求队列中增加复杂的认证屏障，业务请求、
   ping、`SetWatches` 均不会在认证完成前发出。
3. RFC 2831 中 `qop` 缺省值为 `auth`。本地 TongZK challenge 实际省略了该字段，
   因此不能按原设计要求强制 challenge 显式携带 `qop=auth`；但显式只提供
   `auth-int` / `auth-conf` 时仍会拒绝。
4. DIGEST-MD5 第二个服务端 token 中的 `rspauth` 必须按 RFC 2831 校验。
   原设计直接把第二个 token 视为成功会跳过服务端摘要校验。
5. 协议 token 使用 `[]byte`，与 ZooKeeper Jute 的 `buffer` 类型一致；不使用
   自定义字符串解码器。
6. 第一阶段不新增 SASL 成功事件，成功后仍发出 `StateHasSession`；调用方可使用
   `Conn.SASLState()` 查询细分状态。已有的 `StateSaslAuthenticated` 常量为兼容性保留，
   当前实现不主动发出该事件。
7. ZooKeeper/TongZK 返回的 `-124 SESSIONCLOSEDREQUIRESASLAUTH` 映射为
   `ErrSessionClosedRequireSASLAuth`，避免错误密码只显示为 unknown error。

## 2. 实施阶段

| 阶段 | 工作项 | 验收方式 | 状态 |
| --- | --- | --- | --- |
| API | `SASLConfig`、`WithSASL`、`WithSASLDigest`、`SASLState` | 配置默认值与同步参数校验测试 | 已完成 |
| 协议 | `opSASL`、SASL request/response、直接 packet round trip | Jute 编解码与真实服务端握手 | 已完成 |
| 算法 | challenge 解析、DIGEST-MD5 response、`rspauth` 校验 | RFC 2831 标准向量 | 已完成 |
| 状态机 | 首次连接和每次重连前完成 SASL，失败关闭 socket | 本地强制断连重连测试 | 已完成 |
| 兼容 | 无 SASL 路径与 `AddAuth` 路径保持不变 | 原单元测试编译和非集成测试 | 已完成 |
| 集成 | 成功、错误密码、SASL ACL、session 恢复 | `TestIntegration_SASLDigestMD5` | 已完成 |
| 后续 | 多节点 Leader 切换、长稳、故障注入、控制台接入 | 目标环境专项测试 | 待控制台/集群环境执行 |

## 3. 关键运行时流程

```text
TCP/TLS connect
  -> ConnectRequest / ConnectResponse
  -> SASL empty token
  -> server challenge
  -> DIGEST-MD5 client response
  -> server rspauth verification
  -> StateHasSession
  -> resend AddAuth credentials
  -> restore watches
  -> ordinary requests and pings
```

每次 socket 重建都重复上述 SASL 阶段，即使 ZooKeeper session ID 和 password 已恢复。

## 4. 测试计划

### 自动化单元测试

- challenge 引号、转义字符及带逗号的 `qop` 解析；
- `qop` 缺省为 `auth`；
- 缺少 nonce、仅支持 `auth-int`、不支持算法和字符集的错误分支；
- RFC 2831 response / rspauth 标准向量；
- 错误 rspauth 拒绝；
- 配置默认值、缺少凭据和不支持机制的同步校验；
- SASL 状态字符串和 `-124` 错误码映射。

### TongZK 集成测试

集成测试通过环境变量提供连接信息，不在仓库中保存凭据：

```powershell
$env:ZK_SASL_TEST = '1'
$env:ZK_SASL_SERVER = '127.0.0.1:2181'
$env:ZK_SASL_USERNAME = '<username>'
$env:ZK_SASL_PASSWORD = '<password>'
go test -run '^TestIntegration_SASLDigestMD5$' -count=1 -v
```

测试会验证：

1. 正确凭据完成 SASL 并执行根节点查询；
2. 使用 `sasl:<username>` ACL 创建、读取和删除临时测试节点；
3. 主动断开当前 socket 后恢复原 session、重新完成 SASL，并再次读取 ACL 节点；
4. 错误密码进入 `SASLStateFailed` / `StateAuthFailed`。

## 5. 控制台接入建议

```go
conn, events, err := zk.Connect(
	servers,
	30*time.Second,
	zk.WithSASLDigest(username, password),
)
```

控制台应消费 `events`，以 `StateHasSession` 作为可用连接信号；如果收到
`StateAuthFailed`，展示认证失败而不是普通网络故障。不得记录密码、challenge、
response 或 rspauth token。

## 6. 发布前剩余验证

1. 在至少三节点 TongZK 集群执行 Leader 切换和逐节点重启；
2. 运行 `go test -race`，并进行连接抖动、认证服务异常和超时故障注入；
3. 验证控制台连接池不会在 `StateHasSession` 前发业务请求；
4. 验证 SASL ACL、原 digest ACL、watch 恢复及 ephemeral node session 语义；
5. 确认目标 TongZK 版本的服务端认证参数与 `digest-uri` 约定仍为
   `zookeeper/zk-sasl-md5`。
