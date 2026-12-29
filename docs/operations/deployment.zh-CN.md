# 部署指南

默认原生可执行文件使用 PostgreSQL。需要单进程本地持久数据库时，可从源码构建
带 [RocksDB 适配器](rocksdb.md) 的 `nazoauth`，并遵循其数据库目录独占及备份恢复流程。

NazoAuth 原生宿主提供两条部署契约：源码开发使用 Compose；独立 Linux 生产部署
使用经过签名验证的 `nazoauthctl`，支持 Podman、Docker 和宿主机 systemd。

[Cloudflare Workers 适配器](cloudflare-workers.md) 提供使用主 D1 数据库的独立 WASM
宿主。该指南说明预配置、支持的能力、可信入口配置及平台限制。

## 默认 UI 与自定义 UI

后端首次使用时自动安装官方 NazoAuthWeb，通过 `/ui/` 提供访问。资源位于
`${DATA_DIR}/ui/current`（Compose 中为 `ui_data` 卷）。替换这些文件即可更新前端，
无需后端重新构建或重启；后端升级会保留已有 UI 文件。前端需兼容所调用的 API。
使用 `UI_STATIC_DIR` 指向已有的自定义 UI，或通过 `UI_ENABLED=false` 关闭托管，
由独立 Web 服务器提供 UI 或仅运行 API。

## 源码树开发沙箱

只需要：

- Docker Engine，或兼容 Compose 的容器运行时；
- Docker Compose v2。

已有 PostgreSQL 18 卷请在启动新版本前先[离线升级](#postgresql-18-到-19)。
新建单机部署默认使用 PostgreSQL 19 和嵌入式 Nazo-State。已有 Valkey 部署请保留原
Compose 项目名和凭据，按下文的 Valkey 方式启动。在仓库根目录执行：

```sh
export NAZOAUTH_POSTGRES_PASSWORD='请替换为唯一的runtime密码'
export NAZOAUTH_POSTGRES_LIFECYCLE_PASSWORD='请替换为不同的lifecycle密码'
export NAZOAUTH_SIGNING_KEY_ENCRYPTION_KEY_ID='deployment-signing-root'
export NAZOAUTH_SIGNING_KEY_ENCRYPTION_KEY="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')"
export NAZOAUTH_VALKEY_STATE_EPOCH='请替换为新生成的UUIDv7'
docker compose up -d --build
docker compose ps
```

签名密钥包装根和状态 epoch 只生成一次，随数据库保存，正常重启和重建容器时保持不变。
`nazo_state` 卷挂载到 `/var/lib/nazo_oauth/state`，保存 WAL 和检查点。`instance_data`
卷保存部署 ID。两个卷都要保留，每个嵌入式目录只允许一个服务进程使用。自行使用 Docker
部署时，请持久化整个 `DATA_DIR` 或分别挂载各数据子目录。如果自定义 `file:` 地址位于
`DATA_DIR` 之外，还要给该路径单独挂载可写卷。状态目录属主为 `10001:10001`，权限为 `0700`。

**Valkey 部署**沿用原来的 PostgreSQL 配置、签名密钥包装根和状态 epoch。设置原有密码，
每次执行 Compose 命令时同时指定两个文件：

```sh
export NAZOAUTH_VALKEY_PASSWORD='请替换为Valkey密码'
docker compose -f compose.yml -f compose.valkey.yml up -d --build
```

此配置启动 Valkey 并复用原有的 `valkey_data` 卷。如果设置了密码却未加载覆盖文件，
初始化会停止，避免误用空库。切换后端不会迁移会话、计数器和防重放记录。多实例应用
必须共用同一套 [RESP 服务](configuration.md#transient-state)。

启动前必须替换全部占位值。密码会嵌入连接 URL，因此只能使用 RFC 3986
unreserved 字符（`A-Z`、`a-z`、`0-9`、`-`、`.`、`_`、`~`）。lifecycle
密码必须与 runtime 密码不同：lifecycle role 负责迁移，服务端只使用非超级用户
runtime role。Compose 直接向 NazoAuth 传入 `DATABASE_URL` 和 `VALKEY_URL`，不会生成
应用专用的 URL 文件或密码文件。PostgreSQL 只会在首次初始化新的 `postgres_data`
卷时创建 runtime role，因此修改这些环境变量不会自动轮换已有数据库的凭据。

需要改变宿主机端口和浏览器看到的公开 origin 时，保留上述变量并执行：

```sh
NAZOAUTH_PORT=443 \
NAZOAUTH_BIND_ADDRESS=0.0.0.0 \
NAZOAUTH_PUBLIC_BASE_URL=https://auth.example.com \
NAZOAUTH_TRANSPORT_MODE=trusted-proxy \
NAZOAUTH_TRUSTED_PROXY_CIDRS=<NazoAuth实际看到的入口代理CIDR> \
NAZOAUTH_MTLS_CERTIFICATE_SOURCE=disabled \
docker compose up -d --build
```

这仍是源码开发沙箱，不是经过签名 attestation 验证的正式 Release 安装。

当容器化 WebIDE 或平台端口映射通过非 loopback 接口访问宿主机发布端口时，必须设置
`NAZOAUTH_BIND_ADDRESS=0.0.0.0`。如果由同一宿主机上的反向代理终止 TLS，则保留默认的
`127.0.0.1`。只有平台或防火墙能够限制明文端口的直接访问时，才能绑定所有接口。

Compose 会把宿主机上的 `${NAZOAUTH_BIND_ADDRESS}:${NAZOAUTH_PORT}` 映射到容器内服务的
`8000` 端口。例如，`NAZOAUTH_BIND_ADDRESS=0.0.0.0 NAZOAUTH_PORT=6987` 表示宿主机
`6987` 映射到容器 `8000`。上述示例中的宿主机 `443` 只是端口映射：当使用
`TRANSPORT_MODE=trusted-proxy` 时，TLS 仍由反向代理终止，不由 NazoAuth 终止。长期运行的
Compose server 使用非特权容器用户 `10001:10001`；root `runtime-init` 服务只负责准备卷的
所有权，不得用作 server 进程。

必须把 `<NazoAuth实际看到的入口代理CIDR>` 替换为 TLS 终止入口的精确地址。Compose
路径属于 trusted-proxy 部署，不会挂载 Direct TLS 所需的服务端证书和客户端 CA 文件。

Compose 先准备数据卷并启动 PostgreSQL，通过 lifecycle role 执行迁移，再使用独立的
runtime role 启动服务。加载 Valkey 覆盖文件后，只有服务端需要等待 Valkey 就绪。
保留默认 loopback origin 与端口时，可打开：

- `http://127.0.0.1:8000/health`：依赖就绪探针
- `http://127.0.0.1:8000/live`：进程存活探针
- `http://127.0.0.1:8000/.well-known/openid-configuration`

包括探针在内的所有路由都通过 Host 解析活动目录 binding。issuer 使用
`auth.example.com` 时，明文后端探针也必须保留该 Host，例如：

```sh
curl --fail --header 'Host: auth.example.com' http://127.0.0.1:8000/health
```

请将后端端口替换为实际发布端口。对绑定域名的部署只发送 IP Host 会得到 `404`，
不会回退到默认租户。Direct TLS 应在 URL 中保留 issuer 域名，使 SNI 与 Host 一致；
可用 `curl --resolve auth.example.com:8443:127.0.0.1 https://auth.example.com:8443/health`
检查本地 listener，并保留证书验证。

首次源码构建需要联网下载 Rust 依赖；后续构建会复用本地容器缓存。

默认配置只用于 loopback 本地体验。PostgreSQL、短期协议状态和应用状态（包括签名密钥、头像、
生成的应用秘密、管理员创建 receipt 及 UI release 缓存）均使用命名卷，执行
`docker compose down` 后仍会保留。除非明确要删除全部本地数据，不要执行
`docker compose down -v`。

新数据库没有管理员时，正式受管流程通过 `nazoauthctl admin create` 调用目标 runtime
内的 `nazoauth admin-provision` 一次性命令。凭据只通过 controller 的受保护凭据路径交付；
授权服务器不提供 HTTP 初始化路由，也不提供后端内嵌初始化页面。

### PostgreSQL 18 到 19

PostgreSQL 19 镜像发现默认卷中的 18 集群时会拒绝初始化。对于标准 Compose 数据库及
两个预设角色，使用新卷迁移。保留项目名、凭据、签名密钥包装根、状态 epoch 和原有
短期状态存储。停止其他写入方，验证期间保持流量关闭。

在旧版源码目录中保持 PostgreSQL 18 运行，备份目录应位于构建上下文之外，仅限本人访问。
保留旧版源码以便回滚。以下命令在同一 POSIX shell 中执行，任一步骤失败立即停止。
将 `COMPOSE_FILE` 设为当前部署使用的文件列表，按原顺序用冒号分隔。

```sh
set -eu
umask 077
export COMPOSE_FILE="${COMPOSE_FILE:-compose.yml}"
backup=$(mktemp -d "$HOME/nazo-pg18.XXXXXXXX")
check_data() {
  docker compose exec -T postgres psql -XAt -v ON_ERROR_STOP=1 -U nazoauth_lifecycle -d oauth \
    -c 'SELECT version FROM __diesel_schema_migrations ORDER BY version;
        SELECT id, slug, status FROM tenants ORDER BY id;
        SELECT count(*) FROM users;'
}
docker compose stop server
check_data >"$backup/before"
docker compose exec -T postgres pg_dump -Fc -U nazoauth_lifecycle -d oauth >"$backup/oauth.dump"
docker compose down
```

切换到新版源码，仅启动 PostgreSQL，先初始化两个预设角色，避免应用迁移与恢复同时进行。
已有 Valkey 部署请在这一步前设置 `COMPOSE_FILE=compose.yml:compose.valkey.yml`。

```sh
export NAZOAUTH_POSTGRES_VOLUME="nazo-pg19-$(openssl rand -hex 12)"
docker volume create "$NAZOAUTH_POSTGRES_VOLUME"
export COMPOSE_FILE="$COMPOSE_FILE:compose.postgres-volume.yml"
docker compose up -d --build --wait postgres
docker compose exec -T postgres pg_restore --single-transaction -U nazoauth_lifecycle -d oauth <"$backup/oauth.dump"
check_data >"$backup/after"
cmp "$backup/before" "$backup/after"
```

另外核对项目关键记录。将 `NAZOAUTH_POSTGRES_VOLUME` 和 `COMPOSE_FILE` 的实际值保存到
原部署配置，后续每次调用都要沿用。显式指定 `-f` 时，最后加上
`-f compose.postgres-volume.yml`。外部卷必须已存在。执行
`docker compose up -d --build` 并验证 `/health` 后再恢复流量。按数据库数据的保护要求保管备份。

在产生新写入前回滚，先执行 `docker compose down`，再切回旧版源码及原 Compose 环境和文件，
执行 `docker compose up -d --build` 重新使用保留的 18 卷并核对数据。恢复写入后直接切回
会丢失新变更，应按[协调恢复流程](ha-operations.md#state-epoch-and-restore-boundary)操作。

## 独立 Direct TLS

不使用反向代理的独立部署，应将以下内容写入 server 工作目录中的 `.env.yaml`，并以专用的
非特权 service account 运行 `nazoauth server`。请替换数据库和 Valkey 占位值，以及示例中的
UUIDv7。证书必须覆盖 `auth.example.com`；私钥必须让 service account 可读，使用仅属主可读写
的权限，或 root 所有、属组为服务有效组的 `0640`。父目录必须允许该组穿越。

```yaml
BIND: "0.0.0.0:8443"
TLS_BIND: "0.0.0.0:9443"
PUBLIC_BASE_URL: "https://auth.example.com:8443"
MTLS_ENDPOINT_BASE_URL: "https://auth.example.com:9443"
TRANSPORT_MODE: "direct-tls"
MTLS_CERTIFICATE_SOURCE: "direct-tls"
TLS_CERTIFICATE_FILE: "/etc/nazoauth/tls/server-chain.pem"
TLS_PRIVATE_KEY_FILE: "/etc/nazoauth/tls/server-key.pem"
TLS_CLIENT_CA_FILE: "/etc/nazoauth/tls/client-ca.pem"
TLS_RELOAD_INTERVAL_SECONDS: 5
DATABASE_URL: "postgresql://nazo_runtime:<password>@db.internal:5432/oauth"
VALKEY_URL: "redis://default:<password>@valkey.internal:6379/0"
VALKEY_STATE_EPOCH: "019c8ca2-30a6-7000-8000-00000000e102"
SIGNING_KEY_ENCRYPTION_KEY_ID: "deployment-signing-root"
SIGNING_KEY_ENCRYPTION_KEY_FILE: "/run/secrets/signing-key-encryption-key"
DATA_DIR: "/var/lib/nazoauth"
RUST_LOG: "info"
```

引用的包装根文件需预先写入一个以无填充 base64url 编码的 32 字节密钥，只生成一次，
并与对应数据库备份配套保存。启动 runtime role 前，通过签名受管生命周期初始化 schema
和租户状态；这里的 listener 示例不替代安装或迁移流程。

`BIND` 和 `TLS_BIND` 使用大于 1024 的端口，因此长期运行的进程不需要 root 或
`CAP_NET_BIND_SERVICE`；root 只用于准备文件和目录。如果客户端必须通过公开的 443 端口
访问 Direct TLS，应使用外部端口转发到这些高位端口，或改用 trusted-proxy 部署。不要为了
绑定特权端口而以 root 运行 server。`direct-tls` 下由 NazoAuth 终止两个 HTTPS listener，
mTLS 身份直接来自 TLS session；`trusted-proxy` 下由代理终止公网 TLS，NazoAuth 只在内部
HTTP hop 接收经过清洗且已认证的证书证据；两种模式互斥。

## 公开部署

已发布的生产安装使用受支持的生命周期入口：

```sh
nazoauthctl host add production-host --ssh production --privilege sudo
nazoauthctl install \
  --host production-host --name production \
  --runtime podman --public-url https://auth.example.com \
  --database-host db.internal --database-port 5432 \
  --database-name oauth \
  --database-runtime-user nazo_runtime \
  --database-runtime-password-file ./database-runtime-password \
  --database-lifecycle-user nazo_lifecycle \
  --database-lifecycle-password-file ./database-lifecycle-password \
  --valkey-host valkey.internal --valkey-port 6379 \
  --valkey-password-file ./valkey-password
nazoauthctl admin create --instance production
```

runtime 必须明确选择 `podman`、`docker` 或 `host`。两套 PostgreSQL role 与
Valkey 凭据必须已经存在；NazoAuthCtl 不会为外部服务创建凭据。管理员创建、控制端
绑定与备份流程见[一键安装与升级](one-click-update.zh-CN.md)。

`nazoauthctl` 生成私有服务配置、deployment identity、签名 identity、应用 secret
和恢复状态，并只把 NazoAuth 发布到选定的宿主机 loopback 端口。可使用任意符合要求
的 TLS 反向代理，把公开 HTTPS 流量转发到该部署的 loopback 地址。通过
`nazoauthctl --json status --instance production` 的 `runtime.loopback_port`
读取实际宿主端口；容器内的 8000 端口不是宿主发布端口。
`TRUSTED_PROXY_CIDRS` 只能包含受控代理地址；在代理正确清洗 forwarded headers
之前，保持 `CLIENT_IP_HEADER_MODE=none`。

`NAZOAUTH_PORT` 只属于源码 Compose 示例；托管安装器自行派生并记录 loopback
端口。`PUBLIC_BASE_URL` 仍必须等于客户端看到的公开 HTTPS 地址。

### 反向代理与 mTLS

启用 RFC 8705 客户端认证时，TLS 终止代理必须请求客户端证书，并通过
RFC 9440 `Client-Cert` header 转交。NazoAuth 再根据客户端注册信息认证该证书；
代理不得接受公网客户端自行提交的 `Client-Cert` 或 `Client-Cert-Chain`。服务配置
使用 `MTLS_CERTIFICATE_SOURCE=rfc9440`，`TRUSTED_PROXY_CIDRS` 只填写 NazoAuth
实际看到的精确代理地址。一个宿主地址足够时，不得信任整个容器网段。

直接使用经过审查的
[`deploy/proxy/haproxy-rfc9440.cfg`](../../deploy/proxy/haproxy-rfc9440.cfg)：它把
普通 HTTPS 与 `verify required` 的独立 mTLS listener 分开，清除所有入站 forwarding
和证书 header，并且只写入从已验证 TLS peer 得到的单例 RFC 9440 `Client-Cert`。

叶证书的 subject DN 必须与 CA 的 subject DN 不同，其 issuer DN 则必须匹配该 CA。
预检必须执行 `openssl verify -CAfile run-ca.pem client.pem`；否则，不同密钥却复用同一
subject/issuer DN 的叶证书可能被 OpenSSL/HAProxy 判为自签证书并拒绝握手。

客户端证书必须能链接到当前 active bundle。NazoAuth 仍会验证注册的 subject/SAN
和可选证书摘要。同时还必须满足：

- HAProxy 先删除公网请求中的证书 header，再写入自己从 TLS 连接取得的证书；
- 明文 upstream 只绑定 loopback，或以其他方式确保公网客户端无法直连；
- NazoAuth 只信任精确代理地址，并按已注册证书身份验证收到的叶证书；
- TLS 1.2 与 TLS 1.3 分别限制为批准的 AES-GCM cipher suite。

普通生产客户端若由固定 CA 签发，应把该 CA 安装进 HAProxy，并在独立 mTLS listener
使用 `verify required`。严禁使用 `ca-ignore-err all` 或 `crt-ignore-err all` 绕过证书链验证。

重载前必须使用相同 HAProxy 镜像或二进制执行
`haproxy -c -f /path/to/candidate.cfg`，并保存 root-only 的旧配置。重载后验证
`/health`、Discovery、mTLS listener 匿名请求被拒绝、AES-GCM 握手成功，以及 CBC 与 CHACHA20
被拒绝。任一检查失败都应立即恢复旧配置并再次重载。

## 验证

满足以下条件后才算启用：

1. `nazoauthctl status --instance production` 报告签名 Release 和内容寻址 target；
2. `nazoauthctl doctor --instance production` 报告目标当前状态与诊断观察；数据库权限和审计健康仍需执行各自的检查；
3. `/health` 返回 HTTP 200；
4. `/.well-known/openid-configuration` 返回配置的 issuer；
5. 反向代理通过公开 HTTPS origin 提供相同接口；
6. 服务重启后仍可访问加密签名 keyset、独立包装根及配置的头像存储。

查看脱敏后的部署与审计状态：

```sh
nazoauthctl status --instance production
nazoauthctl operation --instance production --limit 20
```

## 升级和回滚

正式发布的独立安装使用同一个生命周期入口：

```sh
nazoauthctl update --instance production
```

该命令校验标签级 Sigstore 身份和不可变制品摘要，在同一签名事务中执行迁移与
激活，再检查 readiness 与公网 Discovery。需要备份硬闸门时显式配置：

```sh
nazoauthctl policy backup-before-update require --instance production \
  --max-age-seconds 86400
```

缺少精确、未过期且通过 restore-test 的 snapshot 时，更新会被拒绝。不可逆迁移
一旦应用，制品回滚会被拒绝，writer 保持停止，直至 `nazoauthctl recover` 从已验证
snapshot 恢复。完整边界见[一键安装与升级](one-click-update.zh-CN.md)。

源码 Compose 仍可用于开发，但不是生产升级路径。数据库恢复保持独立，因为迁移
可能是单向的。

## 生产边界

仓库内置的是单节点拓扑。用于生产前还需要：

- 备份 PostgreSQL、短期协议状态、部署身份和生成的应用秘密；
- 在适当的秘密管理系统中保存 PostgreSQL 凭据以及启用 Valkey 时使用的凭据；
- 建立可验证的备份和恢复流程；
- 监控 PostgreSQL、当前短期状态后端、磁盘空间和 `/health`；仅用 `/live` 判断是否应重启进程；
- 将加密 keyset 放在持久存储上，独立保护包装根，并保留配置的头像对象；
- 需要 HA 时改用外部 PostgreSQL/Valkey 或编排平台；
- 对精确提交执行
  [release-security.md](release-security.md) 中的安全与一致性闸门。

有意替换为空的数据面属于新的受管 deployment，不能在原 deployment identity 或
state epoch 上直接重置。请使用[一键安装与升级](one-click-update.zh-CN.md)中的已签名
install/recovery 生命周期。高级配置见 [configuration.md](configuration.md)。
