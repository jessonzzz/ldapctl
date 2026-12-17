# ldapctl

在 Rocky / RHEL 8 与 9 上管理 OpenLDAP 的 posixAccount、posixGroup、家目录和 SSSD 接入。

## 安装

```bash
dnf install -y openldap-servers openldap-clients
systemctl enable --now slapd

tar xf ldapctl_*_linux_amd64.tar.gz
install -m 0700 ldapctl_*_linux_amd64/ldapctl /usr/local/sbin/ldapctl
ldapctl --version
```

也可以从源码构建（Go 1.26+）：

```bash
git clone https://github.com/jessonzzz/ldapctl.git && cd ldapctl
make build
```

## 初始化ldap

```bash
# 默认
LDAPCTL_ADMIN_PASSWORD='rootdnpasswd' ldapctl server init --base-dn dc=example,dc=local --org Example

# 默认家目录根/home，需要自定义home路径加 --home /path/to/dir
LDAPCTL_ADMIN_PASSWORD='rootdnpasswd' ldapctl server init --base-dn dc=example,dc=local --org Example --home /path/to/dir
```

- `--base-dn`：目录根，按域名写，**定了就不能改**，改了用户 DN 全变
- `--org`：根条目的组织名，随便写，不影响功能

初始化完成后会生成 `/root/ldap-init.txt`（权限 0600，含明文口令，请妥善保管或转移到密码库）。

- `ldap-init.txt` —— 口令、base-dn、CA 与配置文件路径的汇总

## 建用户

初始化后直接可用，不需要再写配置文件：

```bash
ldapctl user add alice --cn "Alice" --generate-password
id alice
```

## 其他机器接入

```bash
mkdir -p /etc/openldap/certs
scp root@<目录服务器>:/etc/openldap/certs/ca.crt /etc/openldap/certs/

LDAPCTL_BIND_PASSWORD='ldap-bind passwd' \
  ldapctl client join --server <目录服务器> --base-dn dc=example,dc=local
```

## 常用命令

| 命令                                                            | 作用              |
| ------------------------------------------------------------- | --------------- |
| `ldapctl user add/list/show/modify/delete`                    | 用户管理            |
| `ldapctl group add/list/show/delete/addusers/delusers/rename` | 组管理             |
| `ldapctl server init`                                         | 初始化目录服务器        |
| `ldapctl client join`                                         | 把本机接入已有目录       |
| `ldapctl export` / `import`                                   | 导出/导入用户与组（JSON） |

配置文件默认 `/etc/ldapctl.conf`

环境变量：`LDAPCTL_CONFIG`、`LDAPCTL_LOG`、`LDAPCTL_ADMIN_PASSWORD`、`LDAPCTL_BIND_PASSWORD`。

默认只监听 ldapi 与 ldaps；确实需要明文 389 时用 `server init --allow-plaintext`。

## 安全说明

ldapctl 以 root 运行，并写 `/etc/ldapctl.conf`、`/etc/sssd/sssd.conf`、`/root/ldap-init.txt` 等含明文口令的文件。不要通过命令行参数传口令（会出现在 `ps` 和 history 里），优先用环境变量或 0600 配置文件。漏洞请按 [SECURITY.md](SECURITY.md) 私下报告。

## 许可

MIT，见 [LICENSE](LICENSE)。
