# 变更记录

格式参照 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循[语义化版本](https://semver.org/lang/zh-CN/)。

## [0.1.0] - 2026-12-17

### 新增

- `server init`：一条幂等命令完成 slapd 的初始化——suffix、rootdn、schema、TLS 证书、base 树、服务账号与 ACL，并顺带写 `/etc/ldapctl.conf`、安装配置本机 SSSD。
- `client join`：把其他节点接入目录——装 SSSD、写 `sssd.conf`、切 `authselect`、启动服务。
- `user add|list|show|modify|delete`、`group add|list|show|delete|addusers|delusers|rename`、`export`、`import`。
- 支持 `ldapi://`：通过本机 unix socket 连接 slapd，不需要证书与网络。
- 静态构建（`CGO_ENABLED=0`），目标机不需要 Python、编译器或 OpenLDAP 头文件。
- SSHA 口令、私有组与家目录属主在一条 `user add` 内完成。
- `uid_range` / `gid_range` 配置项，避免多台管理员并发分配到同一个数字 id。
- `user delete` 的 `--remove-home` 与 `--remove-private-group`。
- 带口令脱敏的审计日志。
- 支持指定 CA 的 TLS 校验，包含 IP SAN 证书。
- Rocky/RHEL 8 与 9 的部署手册（`docs/deploy.md`）。

### 安全

- 组名严格校验并按 RFC 4514 转义；修改、删除、成员操作使用搜索到的真实 DN，而不是从输入重建。
- `user delete` 只删除名称和 GID 都匹配的私有组；`--remove-home` 只删除标准家目录 `<home>/<uid>`，拒绝跨用户路径、符号链接和属主不符的目录。
- 家目录创建和 `import --create-homes` 都限制在配置的家目录根下，不跟随符号链接组件。
- 审计日志对 `--flag=value`、`-fvalue`、`-f=value` 等写法同样脱敏。
- 含口令的文件（初始化记录、`ldapctl.conf`、`sssd.conf`、备份、导出、审计日志）统一以 0600 安全写入：拒绝符号链接、FIFO 和他人属主的文件，已存在文件也会收紧权限。
- `server init` 在已有 suffix 与 `--base-dn` 不一致时拒绝执行，需显式 `--reconfigure-suffix`。
- 仅在显式 `--rotate-service-passwords` 时轮换服务账号口令；`--config-out -` 不再隐式轮换。
- ACL 在服务账号创建之前生效，避免初始化窗口内匿名读取口令哈希。
- CA 私钥保持 `root:root 0400`；证书文件部分缺失时用现有 CA 重签，不再重建 CA。
- 配置文件中的 `#`、`;` 不再截断口令。
- SSSD 配置和 `--server` 拒绝换行/控制字符，避免配置注入。
- 并发创建用户或组时在同一主机上加锁，并在写入后复查重复 ID。
- 默认只监听 ldapi 与 ldaps；`--allow-plaintext` 才保留明文 389 并放行该端口，远程明文连接会给出警告。
- 监听地址通过 `slapd.service` 的 drop-in 生效，不再假设 RPM 单元会读取 `/etc/sysconfig/slapd`。
- 初始化时把 mdb 上限从默认 10 MiB 提高到 4 GiB（`--db-max-size` 可调），并设置搜索的 sizelimit/timelimit。
- `slapd.service` 增加 `Restart=on-failure`；审计日志加入 logrotate。

### 修复

- `user delete` 默认不再删除私有组，需要 `--remove-private-group`。
- `import` 会合并已存在组的成员，并校验成员存在；导入的 `home` 必须位于家目录根下。
- `--json` 输出保留生成的用户口令；`user modify` 支持 `--json`。
- `export -f` 文件使用 0600。
- 服务证书部分缺失时不再覆盖已有 CA。
- 口令哈希拒绝格式错误的 `{SSHA}` 透传值。

### 变更

- 要求 Go 1.26+，依赖升级；CI 覆盖 Go 1.26/1.27，并增加 `govulncheck`。

[0.1.0]: https://github.com/jessonzzz/ldapctl/releases/tag/v0.1.0
