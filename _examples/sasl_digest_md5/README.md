# SASL DIGEST-MD5 连接示例

该示例等待 `StateHasSession`，确认 `SASLStateComplete` 后读取根节点的子节点。

PowerShell：

```powershell
$env:ZK_SERVERS = '127.0.0.1:2181'
$env:ZK_SASL_USERNAME = 'admin'
$env:ZK_SASL_PASSWORD = '<password>'
go run ./_examples/sasl_digest_md5
```

Bash：

```bash
ZK_SERVERS='127.0.0.1:2181' \
ZK_SASL_USERNAME='admin' \
ZK_SASL_PASSWORD='<password>' \
go run ./_examples/sasl_digest_md5
```

`ZK_SERVERS` 支持逗号分隔的多个地址。其默认值为 `127.0.0.1:2181`；
`ZK_SASL_USERNAME` 默认值为 `admin`；`ZK_SASL_PASSWORD` 必须显式提供。
