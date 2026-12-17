# 部署 LDAP + ldapctl（Rocky / RHEL 8 与 9）

三台机器的最小形态：一台跑目录服务，另外两台作为客户端。

```
ldap01.example.com   slapd + 家目录 + ldapctl
node01               NFS 挂 /data + SSSD + ldapctl
node02               NFS 挂 /data + SSSD + ldapctl
```

数据只有一份，任意一台建用户，三台立即可用。下面的命令全部用 root 执行。

## 快速路径（推荐）

机器上只需要装包并启动服务：

```bash
dnf install -y openldap-servers openldap-clients firewalld
systemctl enable --now slapd
```

剩下的由一条命令完成：

```bash
LDAPCTL_ADMIN_PASSWORD='<rootdn 口令>' \
  ldapctl server init --base-dn dc=example,dc=local --org Example --home /data
```

rootdn 口令用环境变量传入，避免出现在 `ps` 和 shell history 里。

家目录根默认是 `/home`，这里用 `--home` 指向 NFS 导出的 `/data`；换成别的路径同理。

它会配置 suffix 与 rootdn、载入 schema、生成带 IP SAN 的证书、建立 base 树与
`ou=People`/`ou=Groups`、创建 `cn=ldapadmin`（写）和 `cn=ldap-bind`（只读）、
下发 ACL、打开 636、写 `/etc/ldapctl.conf`，并安装配置本机 SSSD。
命令结束即可建用户，本机也能立即用 LDAP 账号登录。

重复执行是安全的：已存在的条目、证书和 `ldapctl.conf` 都不会被改动，
`sssd.conf` 覆盖前会备份为 `.bak`。

其他节点接入：

```bash
scp root@ldap01.example.com:/etc/openldap/certs/ca.crt /etc/openldap/certs/
LDAPCTL_BIND_PASSWORD='<cn=ldap-bind 口令>' \
  ldapctl client join --server ldap01.example.com --base-dn dc=example,dc=local
```

下面的「一、」是同一套步骤的手工版本，用于排查问题或者需要特殊定制（比如换
证书签发方式、复用已有 CA）时参考。

## 0. 公共变量

每台机器执行前先 export，后面的命令都引用这些变量。

```bash
export SRV=ldap01.example.com
export ORG=Example
export DOMAIN=example
export BASE="dc=$DOMAIN,dc=local"
export LDAPHOST=ldap01.example.com
export HOMEBASE=/data

export ADMINPW='<rootdn 口令>'
export LDAPADMINPW='<ldapctl 用的写账号口令>'
export BINDPW='<SSSD 用的只读账号口令>'
```

`ADMINPW` 是 rootdn，绕过所有 ACL，只应出现在 `.100` 上。

## 一、ldap01.example.com —— 目录服务

### 1.1 装包

```bash
dnf install -y openldap-servers openldap-clients openssl firewalld
systemctl enable --now slapd
```

### 1.2 证书

```bash
mkdir -p /etc/openldap/certs && cd /etc/openldap/certs

openssl req -x509 -newkey rsa:4096 -nodes -days 3650 \
  -keyout ca.key -out ca.crt -subj "/CN=$ORG-LDAP-CA"

cat > /tmp/ldap-san.cnf <<EOF
[req]
distinguished_name = dn
req_extensions = v3
prompt = no
[dn]
CN = $LDAPHOST
[v3]
subjectAltName = @alt
[alt]
DNS.1 = $LDAPHOST
EOF

openssl req -newkey rsa:2048 -nodes -keyout server.key -out /tmp/server.csr -config /tmp/ldap-san.cnf
openssl x509 -req -in /tmp/server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 3650 -out server.crt -extfile /tmp/ldap-san.cnf -extensions v3

chown root:root ca.key
chown ldap:ldap ca.crt server.crt server.key
chmod 0444 ca.crt
chmod 0400 server.key ca.key
```

证书必须带 SAN：按主机名连接写 DNS，按 IP 连接才需要 IP SAN，否则 SSSD 的 `reqcert=demand` 会直接拒绝。

`.100` 自己也要信任这张 CA（用 `ldaps://` 连自己时校验）：

```bash
cat > /etc/openldap/ldap.conf <<'EOF'
TLS_CACERT /etc/openldap/certs/ca.crt
TLS_REQCERT demand
EOF
```

### 1.3 配置 slapd

```bash
DB=$(ldapsearch -Y EXTERNAL -H ldapi:/// -b 'cn=config' '(olcSuffix=*)' dn 2>/dev/null \
     | awk '/^dn: olcDatabase=/{print $2}' | grep -v 'olcDatabase={0}config' | head -1)
ROOTPW=$(slappasswd -s "$ADMINPW")

cat > /tmp/01-db.ldif <<EOF
dn: $DB
changetype: modify
replace: olcSuffix
olcSuffix: $BASE
-
replace: olcRootDN
olcRootDN: cn=admin,$BASE
-
replace: olcRootPW
olcRootPW: $ROOTPW
EOF
ldapmodify -Y EXTERNAL -H ldapi:/// -f /tmp/01-db.ldif

cat > /tmp/02-tls.ldif <<'EOF'
dn: cn=config
changetype: modify
add: olcTLSCACertificateFile
olcTLSCACertificateFile: /etc/openldap/certs/ca.crt
-
add: olcTLSCertificateFile
olcTLSCertificateFile: /etc/openldap/certs/server.crt
-
add: olcTLSCertificateKeyFile
olcTLSCertificateKeyFile: /etc/openldap/certs/server.key
EOF
ldapmodify -Y EXTERNAL -H ldapi:/// -f /tmp/02-tls.ldif

[ -f /etc/sysconfig/slapd ] || echo 'SLAPD_URLS="ldapi:/// ldaps:///"' > /etc/sysconfig/slapd
sed -i 's|^SLAPD_URLS=.*|SLAPD_URLS="ldapi:/// ldaps:///"|' /etc/sysconfig/slapd
# Rocky/RHEL 9 的 slapd.service 不读 sysconfig，监听地址写在 ExecStart 里，用 drop-in 覆盖。
# 确实需要明文 389 时在 -h 里加 ldap:///，并注意口令会明文传输。
mkdir -p /etc/systemd/system/slapd.service.d
cat > /etc/systemd/system/slapd.service.d/10-ldapctl-listen.conf <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/sbin/slapd -u ldap -h "ldapi:/// ldaps:///"
EOF
systemctl daemon-reload
systemctl restart slapd
ss -lntp | grep -E ':(389|636)\b'
```

TLS 段重复执行报 `already exists` 时，把 `add` 改成 `replace`。

### 1.4 载入 schema

```bash
for s in cosine inetorgperson nis; do
  ldapsearch -Y EXTERNAL -H ldapi:/// -b "cn=$s,cn=schema,cn=config" cn 2>/dev/null | grep -q '^cn:' \
    || ldapadd -Y EXTERNAL -H ldapi:/// -f /etc/openldap/schema/$s.ldif
done
```

### 1.5 基础树

```bash
cat > /tmp/03-tree.ldif <<EOF
dn: $BASE
objectClass: top
objectClass: dcObject
objectClass: organization
o: $ORG
dc: $DOMAIN

dn: ou=People,$BASE
objectClass: organizationalUnit
ou: People

dn: ou=Groups,$BASE
objectClass: organizationalUnit
ou: Groups
EOF

ldapadd -x -H ldapi:/// -D "cn=admin,$BASE" -w "$ADMINPW" -f /tmp/03-tree.ldif
```

### 1.6 服务账号

```bash
cat > /tmp/04-accounts.ldif <<EOF
dn: cn=ldapadmin,$BASE
objectClass: simpleSecurityObject
objectClass: organizationalRole
cn: ldapadmin
userPassword: $LDAPADMINPW

dn: cn=ldap-bind,$BASE
objectClass: simpleSecurityObject
objectClass: organizationalRole
cn: ldap-bind
userPassword: $BINDPW
EOF

ldapadd -x -H ldapi:/// -D "cn=admin,$BASE" -w "$ADMINPW" -f /tmp/04-accounts.ldif
```

### 1.7 ACL

```bash
cat > /tmp/05-acl-del.ldif <<EOF
dn: $DB
changetype: modify
delete: olcAccess
EOF
# 没有默认 ACL 时会报 no such attribute，忽略即可
ldapmodify -Y EXTERNAL -H ldapi:/// -f /tmp/05-acl-del.ldif

cat > /tmp/06-acl.ldif <<EOF
dn: $DB
changetype: modify
add: olcAccess
olcAccess: {0}to attrs=userPassword by self write by dn.exact="cn=ldapadmin,$BASE" write by anonymous auth by * none
-
add: olcAccess
olcAccess: {1}to dn.sub="ou=People,$BASE" by dn.exact="cn=ldapadmin,$BASE" write by dn.exact="cn=ldap-bind,$BASE" read by * none
-
add: olcAccess
olcAccess: {2}to dn.sub="ou=Groups,$BASE" by dn.exact="cn=ldapadmin,$BASE" write by dn.exact="cn=ldap-bind,$BASE" read by * none
-
add: olcAccess
olcAccess: {3}to dn.exact="$BASE" by dn.exact="cn=ldapadmin,$BASE" read by dn.exact="cn=ldap-bind,$BASE" read by * none
-
add: olcAccess
olcAccess: {4}to * by dn.exact="cn=ldapadmin,$BASE" read by dn.exact="cn=ldap-bind,$BASE" read by * none
EOF
ldapmodify -Y EXTERNAL -H ldapi:/// -f /tmp/06-acl.ldif
```

`{0}` 必须给 `cn=ldapadmin` 写 `userPassword` 的权限，否则改口令和
`user add -p` 都会被拒（`self` 指的是用户本人，不是管理账号）。

### 1.8 防火墙

```bash
firewall-cmd --permanent --add-port=636/tcp
# 只有需要明文 389 时才开
# firewall-cmd --permanent --add-port=389/tcp
firewall-cmd --reload
```

### 1.9 安装 ldapctl

只在 `.100` 上放一份二进制，三台共用（放在隐藏目录，避免被误删）：

```bash
mkdir -p /data/.ldapctl/bin
VERSION=$(curl -s https://api.github.com/repos/jessonzzz/ldapctl/releases/latest \
  | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p' | head -1)
curl -LO "https://github.com/jessonzzz/ldapctl/releases/download/v${VERSION}/ldapctl_${VERSION}_linux_amd64.tar.gz"
tar xf "ldapctl_${VERSION}_linux_amd64.tar.gz" -C /data/.ldapctl/bin/ --strip-components=1 "ldapctl_${VERSION}_linux_amd64/ldapctl"
chmod 0700 /data/.ldapctl/bin/ldapctl

cat > /data/.ldapctl/ldapctl.conf <<EOF
[ldap]
uri = ldaps://$SRV
bind_dn = cn=ldapadmin,$BASE
bind_pass = $LDAPADMINPW
base_dn = $BASE
tls_ca = /etc/openldap/certs/ca.crt

[users]
home = $HOMEBASE
shell = /bin/bash
uid_range = 10000-19999
gid_range = 10000-19999
EOF
chmod 600 /data/.ldapctl/ldapctl.conf

/data/.ldapctl/bin/ldapctl --config /data/.ldapctl/ldapctl.conf user list
```

期望输出 `No results`。如果 `/data` 挂载带 `noexec`，把二进制放到本地
`/usr/local/sbin/`，配置仍可留在共享目录。

> 需要 root 执行：创建家目录要 `chown`，审计日志写在 `/var/log/ldapctl.log`。
> 共享目录上的配置是 `0600 root`，因此 `.1/.2` 的导出需要 `no_root_squash`。

## 二、node01 和 node02 —— 客户端

### 2.1 信任 CA

```bash
mkdir -p /etc/openldap/certs
scp root@$SRV:/etc/openldap/certs/ca.crt /etc/openldap/certs/

cat > /etc/openldap/ldap.conf <<'EOF'
TLS_CACERT /etc/openldap/certs/ca.crt
TLS_REQCERT demand
EOF
```

### 2.2 使用共享的 ldapctl

不需要安装任何东西，二进制和配置都在共享目录里：

```bash
ln -sf /data/.ldapctl/bin/ldapctl /usr/local/sbin/ldapctl
ldapctl --config /data/.ldapctl/ldapctl.conf user list
```

或者不加软链，直接用全路径。

## 三、SSSD（三台都装）

```bash
dnf install -y sssd oddjob oddjob-mkhomedir

cat > /etc/sssd/sssd.conf <<EOF
[sssd]
config_file_version = 2
services = nss, pam
domains = $DOMAIN

[nss]
filter_users = root
entry_negative_timeout = 5

[domain/$DOMAIN]
id_provider = ldap
auth_provider = ldap
access_provider = ldap
chpass_provider = ldap
ldap_uri = ldaps://$SRV
ldap_schema = rfc2307
ldap_search_base = $BASE
ldap_default_bind_dn = cn=ldap-bind,$BASE
ldap_default_authtok_type = password
ldap_default_authtok = $BINDPW
ldap_tls_cacert = /etc/openldap/certs/ca.crt
ldap_tls_reqcert = demand
ldap_access_filter = (objectClass=posixAccount)
cache_credentials = true
enumerate = true
ldap_account_expire_policy = shadow
EOF

chmod 600 /etc/sssd/sssd.conf
authselect select sssd with-mkhomedir --force
systemctl enable --now oddjobd sssd
```

`ldap_schema` 必须是 `rfc2307`，不是 `rfc2307bis`：`ldapctl` 的组成员用
`memberUid`，bis 模式下 NSS 解析不到组。

## 四、验收

```bash
# 任意一台
ldapctl --config /data/.ldapctl/ldapctl.conf user add zhangsan --cn "张三" --sn Zhang -p '<强口令>'

# 另一台
ldapctl user show zhangsan
getent passwd zhangsan
id zhangsan
ssh zhangsan@node02
ls -ld /data/zhangsan
```

`getent` 说没有但 LDAP 里有时，`systemctl restart sssd`（negative cache）。

## 五、排错

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| 636 不监听 | `/etc/sysconfig/slapd` 不存在或没设 `SLAPD_URLS` | 按 1.3 创建该文件后重启 |
| 证书校验失败 | 服务端证书没有 IP SAN | 重签证书 |
| `connect ... certificate signed by unknown authority` | 客户端没有 `tls_ca` | 拷贝 `ca.crt` 并在配置里指向它 |
| 建用户报权限错 | NFS `root_squash`，chown 家目录失败 | 导出加 `no_root_squash` |
| 能登录但写不了家目录 | SELinux 挡 NFS 家目录 | `setsebool -P use_nfs_home_dirs on` |
| `id` 看不到组 | `ldap_schema` 用了 rfc2307bis | 改成 `rfc2307` |
| 改口令被拒 | ACL `{0}` 没给 `cn=ldapadmin` 写 userPassword | 按 1.7 补 |
| 一台建的用户另一台查不到 | 两台连的不是同一个 slapd | 检查配置的 `uri` |

## 六、Rocky 8 与 9 的差异

| 位置 | Rocky 8 | Rocky 9 |
| --- | --- | --- |
| 数据目录 DN | `{2}mdb`，个别系统是 `{2}hdb` | `{2}mdb` |
| `/etc/sysconfig/slapd` | 默认不存在，需要创建 | 已存在，改 `SLAPD_URLS` 即可 |
| 二进制 | 同一个静态包 | 同一个静态包 |

`ldapctl` 本身是静态二进制，两个版本用同一个文件，不需要分别编译。
