# 贡献指南

## 环境

- Go 1.26 或更新的受支持版本
- 用于集成测试的 slapd / SSSD 环境（Rocky 或 RHEL 9 最接近生产）

## 构建与测试

```bash
make build      # 静态二进制
make test       # go test ./...
make vet
make fmt
make lint       # 需要 golangci-lint
```

集成测试需要一个真实目录服务器，默认会跳过：

```bash
LDAPCTL_TEST_URI=ldaps://127.0.0.1 \
LDAPCTL_TEST_BIND_DN=cn=admin,dc=example,dc=local \
LDAPCTL_TEST_BIND_PASS='<口令>' \
LDAPCTL_TEST_CA=/etc/openldap/certs/ca.crt \
go test ./internal/account/ -run Integration -v
```

## 提交

- 提交信息用中文主题行，例如 `修复: 限制 --remove-home 只删除标准家目录`。
- 一个提交只做一件事；不要夹带无关格式改动。
- 提交前确认 `gofmt -l .` 为空、`go vet ./...` 和 `go test -race ./...` 通过。
- 不要在提交里放口令、私钥、`ldap-init.txt` 或真实主机名；测试用 `example.local` 之类的保留值。

## 拉取请求

- 说明动机、行为和复现/验证方式。
- 改到 CLI 行为时同步更新 README、`docs/deploy.md` 和 CHANGELOG。
- 涉及安全边界的改动（DN 拼接、文件权限、以 root 执行的路径操作）请附测试。
- 漏洞请走私下报告渠道，见 [SECURITY.md](SECURITY.md)。
