# SASL DIGEST-MD5 连接示例

该示例使用完整的 `zk.WithSASL(zk.SASLConfig{...})` 配置，显式指定：

- 认证机制：`DIGEST-MD5`
- SASL 协议名称：`zookeeper`
- SASL 服务端名称：`zk-sasl-md5`
- SASL 必须成功：`Required=true`

程序等待 `StateHasSession` 并确认 `SASLStateComplete`，随后使用
`sasl:<username>` ACL 创建唯一测试节点，依次完成创建、读取、修改、再次读取、删除和
删除确认。测试节点名称包含 session ID 和时间戳，不会覆盖已有节点；发生中途错误时也会
尝试清理本次创建的节点。

PowerShell：

```powershell
$env:ZK_SERVERS = '127.0.0.1:2181'
$env:ZK_SASL_USERNAME = 'admin'
$env:ZK_SASL_PASSWORD = '<password>'
$env:ZK_SASL_PROTOCOL = 'zookeeper'
$env:ZK_SASL_SERVER_NAME = 'zk-sasl-md5'
go run ./_examples/sasl_digest_md5
```

Bash：

```bash
ZK_SERVERS='127.0.0.1:2181' \
ZK_SASL_USERNAME='admin' \
ZK_SASL_PASSWORD='<password>' \
ZK_SASL_PROTOCOL='zookeeper' \
ZK_SASL_SERVER_NAME='zk-sasl-md5' \
go run ./_examples/sasl_digest_md5
```

`ZK_SERVERS` 支持逗号分隔的多个地址。其默认值为 `127.0.0.1:2181`；
`ZK_SASL_USERNAME` 默认值为 `admin`；`ZK_SASL_PROTOCOL` 默认值为
`zookeeper`；`ZK_SASL_SERVER_NAME` 默认值为 `zk-sasl-md5`；
`ZK_SASL_PASSWORD` 必须显式提供。
