# Release 平台支持

## 正式制品矩阵

每个 tagged Release 都为以下 Rust target 生成并在同操作系统、同 CPU 架构的
原生 runner 上执行 `nazoauth`：

- Linux GNU：`x86_64-unknown-linux-gnu`、`aarch64-unknown-linux-gnu`
- Linux musl：`x86_64-unknown-linux-musl`、`aarch64-unknown-linux-musl`
- Windows MSVC：`x86_64-pc-windows-msvc`、`aarch64-pc-windows-msvc`
- macOS：`x86_64-apple-darwin`、`aarch64-apple-darwin`

GitHub Release 包含 12 项制品，包括上述 8 个平台的服务端可执行文件、同版本的
`nazo-operator-protocol-<version>.crate` 与 `nazo-crypto-<version>.crate`，以及
该标签下的 `LICENSE` 和 `NOTICE`。两个 crate 均在发布前完成包验证。
NazoAuthCtl 在独立仓库构建、签名和发布。
OCI Release 是一个只包含 `linux/amd64` 与 `linux/arm64` 的 index；签名 Release
同时绑定 index digest 和两个 platform manifest digest。

## 安装与升级边界

托管生命周期按目标 helper 宣告的运行时能力选择。当前 clean install 接受 Linux
和 Windows 路径模型；Podman/Docker 需要可用引擎，`host` 是 Linux systemd 后端。
Direct TLS clean install 当前只接受 Linux Podman/Docker；macOS 不是可安装目标。
安装、权限、挂载和恢复需在目标平台验证；支持范围由独立控制器仓库维护。

宿主机模式要求 root 与 systemd，并根据当前架构选择对应 GNU 或 musl Release
二进制；systemd unit 和部署目录本身不包含架构假设。Podman/Docker 模式在 x86-64
主机绑定 `linux/amd64` platform manifest digest，在 Arm64 主机绑定
`linux/arm64` platform manifest digest。最终状态、operator task 和审计收据绑定的
是实际平台 manifest 或宿主机二进制 digest，而不是笼统的 OCI index。

NazoAuth 提供 API 和可选的静态 UI 托管。首次使用时自动把官方 NazoAuthWeb 最新
正式 Release 安装到 `${DATA_DIR}/ui/current`，通过 `/ui/` 提供访问。已有文件直接复用，
不锁定前端版本；运行期间可以替换文件，更新后端或 ctl 不覆盖它们。
`UI_STATIC_DIR` 可以指定其他目录；外部托管或不需要 UI 时设置 `UI_ENABLED=false`。
