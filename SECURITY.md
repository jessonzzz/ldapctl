# 安全说明

## 支持的版本

安全修复只进入最新的 0.1.x 发布版本。旧版本请先升级。

## 私下报告漏洞

请使用 GitHub 的私有漏洞报告（仓库 Security 页面 → Report a vulnerability），不要开公开 issue。报告中请写清版本、命令、可复现步骤和影响；如果可以，附上最小的 LDIF/JSON 输入。

## 部署前提

- ldapctl 需要 root 才能创建家目录、写 `/etc/openldap`、`/etc/sssd` 和 `/etc/ldapctl.conf`。
- 所有 CLI 参数都视为管理员输入。不要把工单、CSV、共享目录里的 JSON 不经检查直接传给 `--home`、`--base-dn` 或 `import`。
- `import` 只处理你信任的 JSON 导出；`--create-homes` 会在配置的家目录根下创建目录。

## 明文凭据落盘位置

以下文件含明文口令，权限应为 0600、属主 root：

- `/etc/ldapctl.conf`：管理账号 bind 口令。
- `/etc/sssd/sssd.conf`：只读 bind 账号口令（SSSD 的要求）。
- `/root/ldap-init.txt`：rootdn、写账号、读账号口令。

初始化后建议把口令转入密码库并删除记录文件。`cn=ldapadmin` 能写全部用户和组，等价于所有客户端的 root 权限。

## 已知的安全权衡

- 口令哈希使用 OpenLDAP 兼容的 `{SSHA}`（SHA-1 + 4 字节盐），强度有限；目标环境支持时可改用更强的 scheme。
- 允许 `ldap://`（明文）连接并会给出警告；远程使用时优先 `ldaps://` 或 `ldapi://`。
- 默认只监听 ldapi 与 ldaps；`server init --allow-plaintext` 才会保留明文 389 并放行该端口。
- 服务证书有效期 10 年，没有内置轮换流程。
- 跨主机的并发 UID/GID 分配依赖各节点使用不同的号段（见 `examples/ldapctl.conf`）；同一主机由本地锁串行化。

## 不在范围内

- 已被攻陷的 slapd 或 root 账号。
- OpenLDAP、SSSD、PAM/NSS 本身的漏洞。
- 管理员主动把秘密写到共享目录。
