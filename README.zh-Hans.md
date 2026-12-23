# looptier-core

[English](README.md) | 简体中文 | [繁體中文](README.zh-Hant.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

跨平台、去中心化的设备连接与远程控制工具。

LoopTier 让同一用户的设备之间可以访问终端、文件、剪贴板和智能体。
传输层让设备能够相互访问。LoopTier 在应用层管理设备身份、信任、授权和端到端加密。

## 状态

LoopTier 正在开发中。`lptr` 命令可在 Linux 和 macOS 上运行。
当前发布版本是预发布版 `v0.1.0-rc.6`。它为下列各平台提供归档包：

| 系统 | 处理器 | 要求 |
| --- | --- | --- |
| Linux | x86_64、aarch64、armv7 | glibc 2.35 或更高版本 |
| macOS | Apple silicon、Intel | macOS 13 或更高版本 |

## 安装

以下命令安装预发布版 `v0.1.0-rc.6`：

```
curl -fsSL https://github.com/LoopTier/looptier-core/releases/download/v0.1.0-rc.6/install.sh | sh
```

以下命令安装最新稳定版。首个稳定版发布后，此命令才可用，因为预发布版不会成为最新发布版：

```
curl -fsSL https://github.com/LoopTier/looptier-core/releases/latest/download/install.sh | sh
```

脚本会下载适合你所用平台的归档包，并将其 SHA-256 值与发布版的 `SHA256SUMS` 文件进行比较。
如果值不同，脚本不会安装任何内容。
脚本将 `lptr` 放入 `~/.local/bin`，并将补全脚本和手册页放在你的主文件夹下。
它不需要 root 权限，也不会编辑任何 shell 配置文件。
如果安装文件夹不在 `PATH` 中，脚本会输出需要添加的一行文本。
最后，脚本运行 `lptr service upgrade`。该命令将已安装的服务切换到新构建。

脚本读取以下变量：

- `LPTR_INSTALL_DIR`：安装文件夹。
- `LPTR_VERSION`：要安装的版本，例如 `0.1.0-rc.6`。

在管道符后面为 `sh` 设置变量：

```
curl -fsSL https://github.com/LoopTier/looptier-core/releases/download/v0.1.0-rc.6/install.sh | LPTR_INSTALL_DIR="$HOME/bin" sh
```

### Homebrew

仓库 `LoopTier/homebrew-tap` 提供 `lptr` 的 Homebrew 配方。
该配方支持表中除 armv7 以外的各平台。预发布版的配方位于 `prerelease` 分支。
默认分支接收各稳定版的配方。Homebrew 不会启动服务，也不会将服务切换到新构建。
首次安装后，请执行下方的初始步骤。每次升级后，请运行 `lptr service upgrade`。

### 初始步骤

1. 显示构建的版本和提交：

   ```
   lptr --version
   ```

2. 安装并启动服务。在 Linux 上，服务由 systemd 用户管理器运行。在 macOS 上，服务由 launchd 运行。

   ```
   lptr service install
   ```

3. 显示服务的状态：

   ```
   lptr service status
   ```

4. 显示此设备的节点 ID：

   ```
   lptr point self
   ```

在 macOS 上，已安装服务的内嵌网络受到限制。
请阅读 [macOS 本地网络权限](#macos-本地网络权限)。

## 用法

节点是用户的一台设备。一个节点要控制另一个节点，必须先链接这两个节点。
在以下步骤中，控制方是获得控制权的节点。目标是另一个节点。两个节点都必须运行服务。

1. 在控制方上运行 `lptr point discover`。它会发现本地网络中的节点。
   在 Linux 上，本地发现需要两个节点都运行 Avahi 守护进程。
2. 在控制方上运行 `lptr control request k7qm`。将 `k7qm` 替换为目标的节点 ID 的前四个或更多字符。
3. 在目标上运行 `lptr grant requests`。它会列出请求及其 ID。
4. 在目标上运行 `lptr grant allow 3fa9c01b`。将 `3fa9c01b` 替换为请求 ID。
5. 控制方会显示一行符号。在目标上选择具有相同符号的卡片。

下表为各命令组提供一个示例。`k7qm` 表示已链接的节点：

| 示例 | 结果 |
| --- | --- |
| `lptr service logs` | 读取服务的日志。 |
| `lptr point ping k7qm` | 通过安全通道向节点发送 ping 探测。 |
| `lptr control list` | 列出此节点控制的节点。 |
| `lptr grant list` | 列出控制此节点的节点。 |
| `lptr network list` | 列出网络配置。 |
| `lptr process list` | 列出此节点为控制方运行的进程。 |
| `lptr status` | 显示状态概览。 |
| `lptr terminal exec k7qm -- uname -a` | 在节点上运行一条命令并输出其结果。 |
| `lptr clipboard set k7qm hello` | 将节点的剪贴板设为一段文本。 |
| `lptr file ls k7qm:~` | 列出节点用户的主文件夹内容。 |
| `lptr agent list k7qm` | 列出节点上的编码智能体。 |
| `lptr holder restart --dry-run` | 运行会话持有进程的重新启动检查，不做任何更改。 |
| `lptr completions bash` | 输出 bash 的补全脚本。 |

`lptr <group> --help` 列出命令组的命令或选项。
`lptr <group> <command> --help` 显示一条命令的说明。手册页 `lptr.1` 列出各命令组。

## 从源码构建和测试

构建需要以下工具：

- Rust 1.95 或更高版本。发布构建使用 Rust 1.99.0。
- `PATH` 中的 Go。内嵌 Tailscale 节点的版本是 Tailscale v1.106.3，构建需要 Go 1.27.4。
  如果你的 Go 版本不同，构建过程会下载 Go 1.27.4。
  `lptr` 支持的最低 macOS 版本是 macOS 13，这是 Go 1.27 的最低要求。
- C 编译器。安全通道的 `aws-lc-rs` 加密提供程序需要它。
  该提供程序不需要 cmake 或 bindgen。
- libclang。EasyTier 网络的构建使用 bindgen，而 bindgen 需要 libclang。
- `protoc`。发布构建使用版本 28.3。将变量 `PROTOC` 设为该程序的路径。
- Git 子模块 `third_party/libtailscale`。

获取源码并构建 `lptr`：

```
git clone --recurse-submodules https://github.com/LoopTier/looptier-core
cd looptier-core
cargo build --locked --release --package lptr
```

程序位于 `target/release/lptr`。

发布的构建均不使用 `--all-features`。`lptr-transport` 的三个特性仅供测试使用：
`tsnet-test-hooks`、`close-test-hooks` 和 `easytier-test-hooks`。
其他 crate 包含名为 `test-hooks` 和 `test-util` 的测试特性。
Cargo 没有提供从 `--all-features` 中排除特性的方法。因此，该选项会将测试钩子加入二进制文件。
请使用默认特性构建发布产物。证据运行使用默认特性组合，以及关闭特性的组合。

构建工作区并运行测试。测试需要 `cargo-nextest`：

```
cargo build --workspace
cargo nextest run
```

集成测试需要 headscale 测试夹具。测试先读取 `HEADSCALE_PATH` 环境变量。
随后，测试查找 `~/.cache/looptier-test/net-env/headscale`。
缺少夹具会导致测试套件失败。这种明确失败是有意设计的，因为跳过测试会掩盖故障主机上的覆盖网络测试。

## 版本

0.x 发布版不保证通信协议版本兼容。使用不同 0.x 发布版的两台设备可能无法连接。
请在各设备上使用同一发布版。`CHANGELOG.md` 列出各发布版的变更。

## 安全通道

每次连接都以 8 字节的明文前导开始。前导包含魔数 `LPTR`、协议版本 5 和一个拨号意图字节。
该意图表示链接拨号或已链接拨号。监听方先读取前导并选择策略，然后才读取 TLS 字节。

前导之后是 TLS 1.3 握手。两端均提供裸公钥（RFC 7250），而不是 X.509 证书。
应用协议名称为 `lptr/2`，两端均要求使用它。签名方案为 `ecdsa_secp256r1_sha256`。
密钥交换提供 X25519。如果提供程序包含后量子混合组，则优先选择该组。

内部协议的帧在 TLS 字节流上传输。TLS 记录层负责加密、重放保护和密钥更新。

## 设备身份

设备密钥是 P-256 签名密钥。节点 ID 是公钥文档的 SHA-256 哈希值的 base32 形式。
私钥保留在签名器接口之后。该接口提供公钥、签名和密钥的位置。它不返回私钥字节。

身份文件位于数据目录的 `identity/identity.toml`。
它包含模式版本 2 和签名器名称，也包含公钥、显示名称和创建时间。
软件签名器将其私钥存储在该文件中。其他签名器自行持有密钥，不会将密钥写入该文件。

## 数据目录

LoopTier 将设备身份存储在 Linux 的 `$XDG_DATA_HOME/looptier/identity/` 下，
以及 macOS 的 `~/Library/Application Support/LoopTier/identity/` 下。

在 Linux 上，请将 `looptier/identity/` 目录排除在系统备份之外。
该目录包含不得复制的私钥材料。在 macOS 上，服务会自动设置 Time Machine 排除属性。

## 内嵌网络的状态和日志

各内嵌网络在数据目录下保留各自的状态目录。内嵌 Tailscale 节点将自己的目录设为私有。
权限模式为 0700。只有运行服务的用户可以读取该目录。

节点将自己的日志环形缓冲区写入该目录。该缓冲区保存有限的文本，并保留在设备上。
LoopTier 关闭日志上传，因此节点不会向 Tailscale 的日志服务发送日志。

节点也会将每行日志发送给服务。服务会从日志行中移除身份验证密钥和加入密钥。
它将最后几行保留在内存中，并以 debug 级别将日志行写入自己的 tracing。
它不会另行写入节点日志文件。

服务上的 `TS_DEBUG_*` 环境变量会增加节点日志的详细程度。这是操作人员的调试选择。
额外细节会写入状态目录中的本地环形缓冲区。调试会话结束后，请移除该变量。

## macOS 本地网络权限

内嵌网络在本地网络上发送单播流量。macOS 要求获得“本地网络”权限才能发送该流量。
macOS 将权限授予应用程序。服务二进制文件没有自己的应用包身份。
因此，它在启动它的应用程序的权限下运行。

请通过以下两种方式之一启动服务：

1. 在 Terminal.app 中运行 `lptr service run`。Terminal.app 持有授权。服务在该授权下工作。
2. 将二进制文件放入应用程序包中分发。应用包在其 `Info.plist` 中声明 `NSLocalNetworkUsageDescription`。
   macOS 随后向用户请求权限。

ssh 会话和启动代理不持有授权。在这种情况下，macOS 不会显示提示。
它会静默丢弃服务的 LAN 单播流量。因此，内嵌网络无法访问本地网络上的控制服务器。
加入操作会报告连接失败。

## 安全

如需报告漏洞，请阅读 [SECURITY.md](SECURITY.md)。

## 许可证

LoopTier 使用 [Apache 许可证 2.0 版](LICENSE-APACHE)。
