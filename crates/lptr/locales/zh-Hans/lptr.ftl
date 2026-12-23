# Simplified Chinese catalog for LoopTier CLI. Mirrors en/lptr.ftl key for key.

# -- Field labels --
label-point-id = 节点 ID
label-name = 名称
label-public-key = 公钥
label-key-residency = 密钥常驻类型
label-can-control = 可控制
label-can-be-controlled = 可被控制
label-capabilities = 功能
bool-yes = 是
bool-no = 否
capabilities-none = 无
residency-software = 软件
residency-secure-enclave = 安全隔区

# -- Error prefix --
error-prefix = 错误

# -- Daemon and identity errors --
error-trust-store = 信任存储库错误: { $detail }
error-lock-held = 此数据目录中已有另一个服务实例正在运行
error-io = { $context }: { $detail }
error-corrupt-identity = 身份文件已损坏: { $path }: { $detail }
error-missing-key-with-trust = 找不到密钥文件: { $path }。信任文件已存在，因此服务不会创建新的身份。请恢复密钥文件，或删除信任文件以重新开始。
error-loose-permissions = 密钥文件 { $path } 的权限模式为 { $mode }；必须移除群组与其他用户的访问权限。请执行: chmod go= { $path }
error-loose-dir-permissions = 身份目录 { $path } 的权限模式为 { $mode }；必须移除群组与其他用户的访问权限。请执行: chmod go= { $path }
error-identity-exists = 身份文件已存在: { $path }
error-identity-v1 = 该身份采用已停用的版本 1 格式。请将以下三项移走，然后重新启动服务：{ $identity }、{ $trust }、{ $paths }。网络配置会保留。移走后，请重新链接设备。
error-identity-signer-unavailable = 身份文件 { $path } 指定的签名器是 "{ $signer }"。此身份需要创建它的程序才能使用。服务不会创建新的身份。

# -- Informational messages --
error-no-data-dir = 无法确定数据目录
error-unexpected-reply = 意外的响应

# -- Discovery output --
header-point = 节点
header-address = 地址
header-port = 端口
msg-no-points-found = 未找到任何节点

# -- Ping output --
msg-ping-reply = 响应
msg-ping-timeout = 超时
msg-ping-summary = 已发送 { $sent } 个探测，已收到 { $received } 个
msg-ping-rtt-label = rtt
msg-ping-no-answer = 对方未响应

# -- Paths output --
header-network = 网络
header-latency = 延迟
msg-no-paths = 没有路径

# -- IPC errors --
error-no-link = 与目标节点不存在链接。请先执行 `lptr control request <point>`。
error-prefix-empty = 节点参数为空
error-prefix-too-long = 节点参数过长（{ $len } 个字符，上限为 { $max }）
error-prefix-too-short = 节点前缀过短（{ $len } 个字符，下限为 { $min }）
error-prefix-not-base32 = 节点参数包含 base32 字母表以外的字符
error-already-pending = 已有一个链接请求待处理
error-link-exists = 与目标已存在链接
error-peer-link-exists = { $peer } 报告已有链接。请在该节点上执行 `lptr grant revoke`，然后重新发送请求。
error-cooldown-active = 冷却时间仍在进行: 距离下次尝试还剩 { $remaining } 秒
error-request-not-found = 找不到请求: { $id }
error-wrong-state = 请求 { $id } 当前状态为 { $state }，预期状态为 { $expected }
error-wrong-pick = 验证时选择错误。链接未完成。
error-verification-timeout = 验证时间已过期
error-peer-binding-mismatch = 对方的身份与目标不符
error-target-not-found = 在发现结果中找不到符合“{ $prefix }”的目标
error-version-mismatch = 版本不匹配: 客户端 v{ $client_v }，服务器 v{ $server_v }。请在升级后重新启动服务。
error-unknown-command = 未知命令“{ $cmd }”。服务可能是较旧的版本。请在升级后重新启动它。

# -- Transport errors --
error-transport = 传输错误: { $detail }
error-transport-daemon-unavailable = DNS-SD 服务不可用: { $detail }
error-transport-registration-failed = DNS-SD 注册失败: { $detail }
error-transport-browse-failed = DNS-SD 浏览失败: { $detail }
error-transport-all-unreachable = 对方的所有地址均无法访问
error-transport-bind-failed = 绑定到端口 { $port } 失败: { $detail }
error-transport-bind-failed-no-port = 绑定失败: { $detail }
error-transport-unknown-network = 未知网络“{ $detail }”；目前仅支持“local”

# -- Link messages --
msg-overlay-peer-id = 对方: { $peer }
msg-verification-emoji = { $emoji } - { $secs } 秒
header-status = 状态
header-last-seen = 最后上线
msg-no-control-links = 没有控制链接
msg-no-grants = 没有授权
msg-no-grant-requests = 没有待处理的请求
status-online = 在线
status-offline = 离线
msg-link-complete = 已与 { $peer } 建立链接
msg-link-failed = 链接失败: { $detail }
msg-point-removed = 节点已移除
msg-point-removed-hint = 要重新链接该节点，请执行 `lptr control request <point>` 或 `lptr grant add <point>`
msg-pick-prompt = 请选择 1、2 或 3:
msg-link-denied-or-failed = 目标拒绝了请求，或验证失败
error-ping-connection-failed = 连接到对方失败

# -- Internal error codes --
error-internal = 内部错误: { $detail }
error-handshake = 握手错误: { $detail }
error-invalid-params = 命令参数无效
error-invalid-params-detail = 命令参数无效: { $detail }

# -- Network output --
header-type = 类型
header-state = 状态
header-peer-name = 名称
header-presence = 在线状态
label-state = 状态
label-type = 类型
label-interface-type = 接口类型
label-interface-name = 接口名称
label-local-ip = 本地 IP
label-discovery = 发现
label-permission = 权限
label-settings-path = 设置
label-ips = IP 地址
label-tailnet = Tailnet
label-auth-state = 身份验证状态
label-virtual-ip = 虚拟 IP
label-hostname = 主机名
label-network-name = 网络名称
label-version = 版本
msg-network-peers-title = 网络对方
msg-no-network-peers = 没有网络对方
msg-network-added = 已添加“{ $name }”（{ $state }）
error-unknown-network-name = 未知网络“{ $name }”；已知配置：{ $known }
error-peers-local = `network peers` 不适用于本地网络。请改用 `point discover`。
error-secret-empty = 密钥为空；请通过标准输入传入
error-duplicate-name = 名为“{ $name }”的配置已存在
error-join-failed = 加入失败：{ $detail }

# -- SAS emoji names (64 entries, protocol v1) --
emoji-00 = 狗
emoji-01 = 猫
emoji-02 = 狮子
emoji-03 = 马
emoji-04 = 独角兽
emoji-05 = 猪
emoji-06 = 大象
emoji-07 = 兔子
emoji-08 = 熊猫
emoji-09 = 公鸡
emoji-10 = 企鹅
emoji-11 = 乌龟
emoji-12 = 鱼
emoji-13 = 章鱼
emoji-14 = 蝴蝶
emoji-15 = 花
emoji-16 = 树
emoji-17 = 仙人掌
emoji-18 = 蘑菇
emoji-19 = 地球
emoji-20 = 月亮
emoji-21 = 云
emoji-22 = 火
emoji-23 = 香蕉
emoji-24 = 苹果
emoji-25 = 草莓
emoji-26 = 玉米
emoji-27 = 披萨
emoji-28 = 蛋糕
emoji-29 = 心
emoji-30 = 笑脸
emoji-31 = 机器人
emoji-32 = 帽子
emoji-33 = 眼镜
emoji-34 = 扳手
emoji-35 = 圣诞老人
emoji-36 = 赞
emoji-37 = 伞
emoji-38 = 沙漏
emoji-39 = 时钟
emoji-40 = 礼物
emoji-41 = 灯泡
emoji-42 = 书
emoji-43 = 铅笔
emoji-44 = 回形针
emoji-45 = 剪刀
emoji-46 = 锁
emoji-47 = 钥匙
emoji-48 = 锤子
emoji-49 = 电话
emoji-50 = 旗帜
emoji-51 = 火车
emoji-52 = 自行车
emoji-53 = 飞机
emoji-54 = 火箭
emoji-55 = 奖杯
emoji-56 = 球
emoji-57 = 吉他
emoji-58 = 喇叭
emoji-59 = 铃铛
emoji-60 = 锚
emoji-61 = 耳机
emoji-62 = 文件夹
emoji-63 = 图钉

# -- Status screen --
status-service-line = 服务: { $state }（v{ $version }，运行时间 { $uptime } 秒）
status-links-line = 链接: 控制 { $control }，授权 { $grant }，在线 { $online }
status-discovery-line = 发现: 正在广播 { $adv }
service-status-stopped = 服务: 已停止。请执行: lptr service run
service-status-not-responding = 服务: 无响应
msg-wrong-pick = 选择错误: 链接未完成
msg-request-ended = 请求 { $id } { $state }

# -- Client connector errors --
error-no-service = 没有服务正在运行。请执行: lptr service run
error-service-no-reply = 服务在 { $secs } 秒内没有响应。请重新执行: lptr service run
error-lost-connection = 与服务的连接已断开
error-protocol = 协议错误: { $detail }
error-invalid-pick-number = 选择编号无效

error-wire-responder-exited = 链接响应方在交换完成前已退出
error-expected-input = 预期收到选择输入消息
msg-link-cancelled = 链接请求已取消
msg-link-cancelled-by-requester = 请求方取消了链接请求

error-peer-rejected = 对方拒绝了连接。对方可能已移除此设备。请执行 `lptr point remove <point>`，然后发送新的 `lptr control request`。
error-dial-failed = 连接失败: { $detail }
error-dial-walk-timeout = 没有候选地址在 { $secs } 秒内响应
error-peer-version =
    { $upgrade ->
        [self] 对方运行协议版本 { $theirs }，此节点运行协议版本 { $ours }。请升级此节点上的 lptr。
       *[peer] 对方运行协议版本 { $theirs }，此节点运行协议版本 { $ours }。请升级对方节点上的 lptr。
    }

# -- Link and grant output --
header-link = 链接
header-kind = 类型
header-request-id = 请求 ID
header-remaining = 剩余时间
header-since = 链接时间
header-granted = 授权时间
header-processes = 进程
link-none = -
link-control = 控制
link-grant = 授权
link-both = 两者
kind-control = 控制
kind-grant = 授权
error-no-grant = 该节点没有授权
error-no-provider = 目标节点未提供 { $capability } 功能
msg-grant-exists = { $peer } 已可控制此节点
msg-grant-complete = { $peer } 现在可以控制此节点
msg-grant-revoked = 已撤销 { $peer }（{ $name }）的授权
msg-grant-revoke-counts = 已关闭的会话: { $sessions }，已结束的进程: { $processes }
label-granted = 授权时间
label-status = 状态
label-address = 地址
label-network = 网络
label-processes = 进程
status-requests-line = 请求: { $pending } 个待处理
status-sessions-line = 会话: { $sessions }
status-processes-line = 进程: { $processes }

# -- Removed commands --
usage-removed-use-control = 此命令已移除。请改用 `control`。
usage-removed-use-grant = 此命令已移除。请改用 `grant`。
usage-point-list-removed = `point list` 已移除。请改用 `control list`、`grant list` 或 `point discover`。

msg-discovery-no-point = 附近没有节点
msg-discovery-points-nearby = 附近有 { $count } 个节点

# -- The terminal command --
error-cwd-missing = 工作目录在目标节点上不存在
error-cwd-unreadable = 目标节点无法读取该工作目录
error-spawn-failed = 目标节点无法启动该命令
error-session-lost = 与目标节点的连接已结束
error-exec-no-words = `--` 后面没有命令
error-service-stopped-mid-stream = 命令运行期间服务已停止
msg-exec-ended-by-signal = 命令因信号 { $number }（{ $name }）而结束
msg-exec-stopped = 命令已停止

# -- Terminal sessions --
header-shell = 命令解释器
header-directory = 目录
header-created = 创建时间
header-attached = 已连接
msg-terminal-list-empty = 目标节点上没有正在运行的终端会话
msg-terminal-holder-needs-restart = 目标节点的会话持有进程运行的是其他版本。请重新启动该进程，以使用其终端会话。
error-session-not-found = 目标节点上没有正在运行且具有该名称或 ID 的终端会话。对于 ID，请将 '$' 和 ID 写在命令解释器引号中，例如 '$3fa9c01b'。
error-result-not-found = 目标节点上没有等待该句柄的结果。每个结果只能读取一次，并随其终端会话一起结束。
error-result-restarted = 此结果读取已结束，因为目标节点的会话持有进程已重新启动。若要读取结果，请再次运行命令。
error-name-in-use = 目标节点上已有同名的终端会话正在运行
error-shell-invalid = 目标节点上不存在该命令解释器，或无法运行该命令解释器
error-pty-unavailable = 目标节点无法打开终端设备
error-resource-exhausted = 目标节点没有可供会话使用的空闲进程或文件描述符
error-size-too-large = 终端尺寸超出限制：行数和列数必须在 1 到 10000 之间，并且单元格最多占用 16 MiB
error-holder-version = 目标节点的会话持有进程运行的是其他版本。请重新启动该进程，以使用其终端会话。
error-holder-lost = 目标节点的会话持有进程已结束，其终端会话均已丢失
error-holder-lock = 节点的会话持有进程在停止 5 秒后仍持有其锁。其进程可能仍在运行；请稍后再次运行停止操作。
error-holder-unavailable = 目标节点的会话持有进程未启动。目标节点上的服务日志会说明原因。
error-control-client = 控制模式客户端不发送按键
error-not-a-terminal = 此命令的输入和输出都需要终端。要在没有终端的情况下启动终端会话，请使用 `terminal new -d`。
error-detach-keys-invalid = 断开连接按键序列 "{ $keys }" 无效。请使用逗号分隔的按键列表（如 ctrl-\,d）或值 none。
error-config-invalid = 配置文件 { $path } 中的 { $key } 值无效
msg-attach-hint = 已连接到终端会话 { $name }。按 { $keys } 可断开连接。
msg-attach-hint-off = 已连接到终端会话 { $name }。断开连接按键已关闭。
msg-detach-pending = 断开连接按键：完成 { $keys }，或按其他按键以同时发送这两个按键
msg-detached = 已与终端会话 { $name } 断开连接
msg-session-ended-code = 终端会话已结束：其命令解释器退出，退出代码为 { $code }
msg-session-ended-signal = 终端会话已结束：其命令解释器因信号 { $signal } 而结束
msg-session-stopped = 终端会话 { $name } 已停止
msg-session-ended-still-running = 终端会话已结束：其命令解释器仍作为进程 { $pid } 运行
label-session-id = 会话 ID
label-shell = 命令解释器
label-created = 创建时间
label-attached = 已连接
label-creator = 创建者
label-client = 客户端
kind-interactive = 交互式

# -- The process table --
header-id = ID
header-controller = 控制方
header-started = 启动时间
header-command = 命令
msg-no-processes = 没有进程
error-process-not-found = 此服务中没有该 ID 的进程
state-starting = 启动中
state-running = 运行中
state-ending = 结束中
kind-terminal = 终端
kind-agent = 智能体
label-process-id = 进程 ID
label-controller = 控制方
label-started = 启动时间
label-command = 命令
label-directory = 工作目录
label-pid = PID
msg-process-stopped = 进程 { $id } 因信号 { $number }（{ $name }）而结束
msg-process-exited = 进程 { $id } 自行结束，退出代码为 { $code }
msg-process-still-running = 终端会话 { $id } 已结束，其命令解释器仍作为进程 { $pid } 运行
label-session = 会话

## The default Point and the network flag (English until the translation lands)
error-config-read = 无法读取配置文件 { $path }：{ $detail }
error-config-syntax = 配置文件 { $path } 不是有效的 TOML 文档。请修正或移除该文件。
error-config-write = 无法写入配置文件 { $path }：{ $detail }
error-no-config-dir = 无法确定配置目录。请将 LPTR_CONFIG_DIR 设置为一个目录。
error-no-default-point = 未指定节点，LPTR_POINT 未设置，且未设置默认设备。请指定节点，或使用 `lptr point use <point>` 设置默认设备。
error-no-path-on-network = 网络 { $network } 上没有通往该节点的连接路径。有连接路径的网络：{ $available }
error-point-ambiguous = “{ $prefix }”与多个节点匹配：{ $matches }。请提供更多设备 ID 字符。
error-point-source-config = 此节点由 { $path } 中的默认设备指定。请执行 `lptr point use <point>` 设置其他默认设备，或执行 `lptr point use --clear`。
error-point-source-env = 节点“{ $value }”来自变量 LPTR_POINT。请更改或取消设置该变量。
error-point-unknown = 此节点控制的节点中，没有与“{ $prefix }”匹配的节点。请执行 `lptr control list` 查看这些节点。
error-session-on-other-network = 与该节点的会话通过网络 { $network } 运行，并且有一个打开的流。请先结束该流，或省略 --network。
header-active = 使用中
state-draining = 排空中
msg-default-point-cleared = 默认设备 { $name }（{ $short }）已移除。当前未设置默认设备。
msg-default-point-none = 未设置默认设备
msg-default-point-none-set = 之前未设置默认设备
msg-default-point-removed = 被移除的节点是默认设备。当前未设置默认设备。
msg-default-point-set = 默认设备现为 { $name }（{ $short }）
msg-default-point-show = 默认设备：{ $name }（{ $short }），来源：{ $source }
msg-default-point-show-env = 默认设备：{ $value }，来源：{ $source }
msg-point-from-config = 节点：{ $name }（{ $short }）
msg-point-from-env = 节点：{ $value }（LPTR_POINT）

# Remote files
error-file-exists = { $path } 已存在
error-file-hash-mismatch = { $path } 的 SHA-256 在两端不一致
error-file-io = 在 { $path } 处的文件操作失败（错误 { $errno }）
error-file-name-invalid = 该名称在目标节点上无效：{ $path }
error-file-no-space = 磁盘已满 (ENOSPC)：{ $path }
error-file-not-a-file = { $path } 不是文件
error-file-not-a-folder = { $path } 不是文件夹
error-file-not-empty = 文件夹 { $path } 不为空
error-file-not-found = { $path } 在目标节点上不存在
error-file-permission-denied = 权限被拒绝：{ $path }
error-file-protected-folder = macOS 保护 { $path }。请在目标节点上，于“系统设置 > 隐私与安全性 > 文件和文件夹”中允许 LoopTier
error-file-special = { $path } 是 FIFO、设备或套接字
error-file-target-silent = 目标节点 10 秒内没有发送任何内容，因此命令已停止
header-modified = 修改时间
header-size = 大小
kind-file = 文件
kind-folder = 文件夹
kind-link = 链接
kind-other = 其他
label-children = 项目
label-kind = 类型
label-mode = 模式
label-modified = 修改时间
label-path = 路径
label-size = 大小
label-target = 链接目标
msg-file-moved = 已将 { $from } 移动到 { $to }
msg-file-plan-more = 另有 { $count } 个路径
msg-file-plan-move = 将移动 { $path }
msg-file-plan-remove = 将删除 { $path }
msg-file-progress = { $bytes } 字节，{ $rate } 字节/秒，{ $secs } 秒
msg-file-removed = 已删除 { $path }：共 { $count } 个路径
msg-file-rm-stopped = 已停止删除 { $path }：已删除 { $count } 个路径，其余保留
msg-file-rm-stopped-no-count = 已停止删除。目标节点在 5 秒内没有发送数量。
msg-file-tree-skipped = { $status } { $rel }：{ $reason }
usage-file-json-stdout = 本地文件为 - 时不能使用 --json。请去掉 --json，或指定本地文件。
usage-file-mv-cross-point = file mv 在单个节点上工作。源和目标指向了两个节点。
usage-file-mv-empty-path = file mv 两侧都需要路径。空路径不指向任何文件。要指向主文件夹，请写 ~。
usage-file-recursive-stdin = - (stdin) 不能与 --recursive 一起使用。请指定本地文件夹。
usage-file-recursive-stdout = - (stdout) 不能与 --recursive 一起使用。请指定本地文件夹。
usage-file-rm-empty-path = file rm 需要路径。空路径不指向任何文件。要指向主文件夹，请写 ~。

# Clipboard
error-clipboard-busy = 节点的剪贴板正忙；请再次执行命令
error-clipboard-empty = 节点的剪贴板为空
error-clipboard-empty-text = 文本为空；清空剪贴板不是命令
error-clipboard-hash-mismatch = 剪贴板项目在传输途中发生变化，其哈希不匹配；请再次执行命令
error-clipboard-image-only = 节点的剪贴板中有图像而没有文本；请使用 --image <path> 保存图像
error-clipboard-image-stdout-json = --json 和 --image - 都写入标准输出；请为 --image 指定文件路径
error-clipboard-no-data-control = 节点的显示会话不允许服务访问剪贴板；GNOME 会话不提供 data-control 协议
error-clipboard-no-display = 节点没有显示会话，因此没有剪贴板；请登录节点上的桌面会话
error-clipboard-no-text = 请提供文本、--stdin 或 --file <path>
error-clipboard-not-png = 图像不是 PNG 文件；剪贴板只接受 PNG 图像
error-clipboard-not-text = 文本不是有效的 UTF-8；剪贴板只接受 UTF-8 文本
error-clipboard-pasteboard-denied = macOS 拒绝读取 pasteboard；请在“从其他App粘贴”设置中允许该服务
error-clipboard-text-and-input = 使用 --stdin 或 --file 时，只指定节点
error-clipboard-watch-image-folder = 使用 --watch 时，--image 接受文件夹，不接受 -
msg-clipboard-progress = { $bytes } 字节，{ $rate } 字节/秒，{ $secs } 秒
msg-clipboard-watch-busy = 已跳过一次变更：节点的剪贴板一直处于忙碌状态
msg-clipboard-watch-item = seq { $seq }，来自 { $origin }：{ $type }，{ $size } 字节
msg-clipboard-watch-mixed = seq { $seq }，来自 { $origin }：文本 { $text } 字节，以及图像 { $image } 字节
msg-clipboard-watch-skipped = seq { $seq }，来自 { $origin }：已跳过隐藏或临时项目；--include-concealed 会显示它

# The service commands and the watch form
error-service-older = 服务运行的版本比此命令行旧。升级后请重新启动服务。
header-change = 变更
kind-change-added = 新增
kind-change-updated = 更新
kind-change-removed = 移除
error-watch-lagged = 监听已落后于服务的变更。请重新启动监听以获取最新状态。
error-terminal-list-watch-point = terminal list --watch 仅跟踪此节点的终端会话。请在不指定节点且不使用 --network 的情况下运行。
msg-terminal-holder-running = 此节点的会话持有进程正在运行
msg-terminal-holder-absent = 此节点上没有正在运行的会话持有进程
msg-terminal-list-empty-here = 此节点上没有正在运行的终端会话
msg-terminal-holder-needs-restart-here = 此节点的会话持有进程运行的是其他版本。请重新启动该进程，以使用其终端会话。
msg-terminal-list-watch-help = 输出状态，然后逐项输出变更，直到您停止命令。监听仅跟踪此节点：LPTR_POINT 和默认设备不适用。

# -- The session holder --
msg-holder-help = 重新启动或停止节点的会话持有进程。
msg-holder-restart-help = 将节点的会话持有进程就地迁移到已安装的二进制文件。每个会话均保留其命令解释器、屏幕和回滚缓冲。
msg-holder-restart-force-help = 检查失败时，停止旧会话持有进程并结束其会话。下一个请求将启动新的会话持有进程。
msg-holder-restart-dry-run-help = 仅运行重新启动检查，不做任何更改。
msg-holder-stop-help = 停止节点的会话持有进程，并结束其所有终端会话和智能体会话。
msg-holder-stop-force-help = 结束打开的会话和会话持有进程。
msg-holder-stop-dry-run-help = 列出停止操作将结束的会话，但不停止任何内容。
msg-holder-restarted =
    { $count ->
        [one] 会话持有进程已从 { $before } 就地迁移到 { $after }，保留 { $count } 个会话，耗时 { $millis } 毫秒
       *[other] 会话持有进程已从 { $before } 就地迁移到 { $after }，保留 { $count } 个会话，耗时 { $millis } 毫秒
    }
msg-holder-restart-forced =
    { $count ->
        [one] 检查失败，因此旧会话持有进程已停止，且 { $count } 个会话已结束；新会话持有进程正在为节点服务
       *[other] 检查失败，因此旧会话持有进程已停止，且 { $count } 个会话已结束；新会话持有进程正在为节点服务
    }
msg-holder-none = 节点上没有正在运行的会话持有进程
msg-holder-stopped =
    { $count ->
        [one] 会话持有进程已停止，且 { $count } 个会话已结束
       *[other] 会话持有进程已停止，且 { $count } 个会话已结束
    }
msg-holder-stop-dry-run =
    { $count ->
        [0] 停止操作不会结束任何会话
        [one] 停止操作将结束 { $count } 个会话：
       *[other] 停止操作将结束 { $count } 个会话：
    }
msg-holder-session = { $name } (${ $id }), { $kind }
msg-holder-session-terminal = 终端会话
msg-holder-session-agent = 智能体会话
msg-holder-restart-dry-run =
    { $count ->
        [one] 检查通过：会话持有进程从 { $before } 迁移到 { $after } 时，将保留 { $count } 个会话
       *[other] 检查通过：会话持有进程从 { $before } 迁移到 { $after } 时，将保留 { $count } 个会话
    }
msg-holder-restart-dry-run-failed =
    { $count ->
        [0] 检查失败；holder restart --force 不会结束任何会话
        [one] 检查失败；holder restart --force 将结束 { $count } 个会话：
       *[other] 检查失败；holder restart --force 将结束 { $count } 个会话：
    }
msg-holder-old-runs = 旧会话持有进程仍与所有会话一起运行。若要结束会话并启动新的会话持有进程，请运行：lptr holder restart --force
warn-install-holder-socket-kept = 警告：会话持有进程正在运行，因此其套接字单元保留旧文本；会话将继续。新文本将在会话持有进程结束后的安装中生效。若要立即结束会话持有进程及其会话，请运行：lptr service install --force
warn-install-holder-check = 警告：会话持有进程的检查失败，因此该进程保留先前的构建；会话将继续。若要结束这些会话并启动新构建，请运行：lptr holder restart --force
error-restart-unsupported = 节点的会话持有进程运行的版本无法就地重新启动
error-state-version = 新二进制文件无法读取正在运行的会话持有进程的已保存状态
error-restart-failed = 会话持有进程在新二进制文件启动前重新启动失败。节点上的会话持有进程日志说明了失败步骤。
error-restart-running = 会话持有进程正在执行另一个重新启动操作。请在该操作结束后重试。
error-restart-input-stalled = 会话中的程序在 5 秒内未读取任何输入，因此会话持有进程未重新启动
error-sessions-open = 会话持有进程中有打开的会话，停止操作将结束这些会话。请使用 --dry-run 列出会话，或使用 --force 结束会话。
error-service-holder-lock = 服务停止 5 秒后，此节点的会话持有进程仍在运行。请结束会话持有进程，然后再次运行命令。
error-service-socket-path = 会话持有进程套接字路径 { $path } 超过 107 字节。请使用较短的数据目录。

# -- The agent commands --
msg-agent-help = 注册节点上的编码智能体，并读取其状态。
msg-agent-list-help = 列出节点上的智能体及其可用性。
msg-agent-show-help = 显示节点上的一个智能体、其字段和可用性。
msg-agent-add-help = 将智能体添加到节点的智能体注册表中。
msg-agent-set-help = 更改节点上一个智能体的字段。ID 和类型不可更改。
msg-agent-remove-help = 从节点的智能体注册表中移除一个智能体。
msg-agent-point-help = 节点（前缀或完整设备 ID）。如果未指定，命令会使用 LPTR_POINT、默认设备或此节点。
msg-agent-id-help = 智能体 ID：由 1 至 64 个小写字母、数字和连字符组成，开头和结尾不能是连字符。
msg-agent-type-help = 智能体类型：codex、claude、pi、opencode 或 custom。
msg-agent-name-help = 显示名称：1 至 64 个字符。同一节点上的两个智能体不能使用不区分大小写的相同名称。
msg-agent-exec-help = 可执行文件的绝对路径。custom 智能体需要此路径。
msg-agent-arg-help = 一个启动参数。请按顺序为每个参数重复使用此选项。
msg-agent-env-help = 一个启动环境变量，格式为 KEY=VALUE。请为每个变量重复使用此选项。
msg-agent-no-args-help = 移除所有启动参数。
msg-agent-no-env-help = 移除所有环境变量。
msg-agent-json-help = 以 JSON 格式输出。
msg-agent-network-help = 仅通过此网络打开会话：local 或网络配置名称。
msg-agent-codex-home-help = Codex 主文件夹（类型 codex）。
msg-agent-profile-help = Codex 配置（类型 codex）。
msg-agent-config-dir-help = Claude Code 配置文件夹（类型 claude）。
msg-agent-permission-mode-help = Claude Code 权限模式：default、acceptEdits、plan、auto 或 dontAsk（类型 claude）。
msg-agent-agent-dir-help = Pi 智能体文件夹（类型 pi）。
msg-agent-session-dir-help = Pi 会话文件夹（类型 pi）。
msg-agent-provider-help = Pi 提供商（类型 pi）。
msg-agent-pi-model-help = Pi 模型模式，最多 256 字节。提供商需要此项（类型 pi）。
msg-agent-thinking-help = Pi 思考级别：default、off、minimal、low、medium、high、xhigh 或 max（类型 pi）。
msg-agent-config-file-help = OpenCode 配置文件（类型 opencode）。
msg-agent-added = 已添加“{ $id }”（{ $type }，{ $state }）
msg-agent-changed = 已更改：{ $fields }
msg-agent-removed = 已移除“{ $id }”
msg-agent-none = 此节点上未注册任何智能体；请使用以下命令添加：lptr agent add
header-agent = 智能体
header-agent-name = 名称
header-availability = 可用性
header-version = 版本
label-agent-id = 智能体 ID
label-executable = 可执行文件
label-agent-codex-home = Codex 主目录
label-agent-profile = 配置
label-agent-config-dir = 配置文件夹
label-agent-permission-mode = 权限模式
label-agent-agent-dir = 智能体文件夹
label-agent-session-dir = 会话文件夹
label-agent-provider = 提供商
label-agent-pi-model = 模型
label-agent-thinking = 思考级别
label-agent-config-file = 配置文件
label-arguments = 参数
label-environment = 环境
label-availability = 可用性
error-agent-duplicate = 此节点上已存在 ID 为“{ $id }”的智能体
error-agent-duplicate-name = 此节点上已存在名为“{ $name }”的智能体；两个智能体不能使用不区分大小写的相同名称
error-agent-unknown = 没有 ID 为“{ $id }”的智能体；已知 ID：{ $known }
error-agent-busy = 智能体“{ $id }”有正在运行的智能体会话：{ $sessions }；请先停止这些会话
error-agent-unknown-type = 节点无法识别智能体类型“{ $type }”；请更新该节点上的 lptr
error-agent-invalid-params = 智能体参数违反规则：{ $detail }
error-agent-registry-invalid = 无法解析智能体注册表：{ $detail }；请修复该文件或将其移走
usage-agent-id = 智能体 ID“{ $id }”无效；请使用 1 至 64 个小写字母、数字和连字符，开头和结尾不能是连字符
usage-agent-custom-exec = custom 智能体需要 --exec <path>
usage-agent-exec-absolute = --exec 路径“{ $path }”不是绝对路径；请提供完整路径
usage-agent-foreign-field = 类型 { $type } 不接受 --{ $flag }；其字段为：{ $flags }
usage-agent-select = “{ $value }”不是 --{ $flag } 的值；请使用以下值之一：{ $values }
usage-agent-env-form = “{ $value }”的格式不是 KEY=VALUE；KEY 以字母或“_”开头，并且只能包含字母、数字和“_”
usage-agent-env-repeat = 环境变量键 { $key } 指定了两次
usage-agent-set-no-field = agent set 至少需要一个要更改的字段
usage-agent-pi-model-needed = Pi 提供商需要模型；请指定 --pi-model <pattern>
usage-agent-size = 智能体条目无法放入一个传输帧正文；请减少参数和环境变量值，或缩短其长度

# -- Agent sessions --
msg-agent-session-help = 启动、连接、列出和停止节点的智能体会话。
msg-agent-session-new-help = 在节点的目录中启动智能体会话，并连接到该会话。
msg-agent-session-attach-help = 连接到节点的智能体会话。处于 ended 状态的会话会用其类型的恢复形式重新启动。
msg-agent-session-list-help = 列出节点的智能体会话。
msg-agent-session-show-help = 显示节点的一个智能体会话及其进程和客户端。
msg-agent-session-send-help = 将提示词写入智能体会话的输入，然后发送 Enter。
msg-agent-session-interrupt-help = 将智能体类型的中断键发送到智能体会话。
msg-agent-session-stop-help = 停止节点的智能体会话，并移除其记录。
msg-agent-session-agent-help = 智能体 ID。
msg-agent-session-cwd-help = 节点上的绝对会话目录。
msg-agent-session-branch-help = 启动前要切换到的现有分支。
msg-agent-session-name-help = 会话名称：1 至 64 个字符，不得包含 ':'、'.' 或控制字符，也不得以 '-' 或 '$' 开头。
msg-agent-session-detached-help = 启动会话并立即返回，不连接到会话。
msg-agent-session-selector-help = 会话：其名称，或用 shell 引号包住的 '$' 及其 ID。
msg-agent-session-attach-selector-help = 会话：其名称；'$' 及其 ID；或者与 --agent 一起使用的 '@' 及原生会话 ID。
msg-agent-session-all-help = 添加节点上智能体存储中的 saved 会话。
msg-agent-session-detach-keys-help = docker 格式的断开连接按键序列，或 none。
msg-agent-session-prompt-help = 带换行符的提示词会以粘贴形式输入。请在 '--' 之后写以 '-' 开头的提示词。例如：lptr agent session send task-1 -- "-v is a flag"。
msg-agent-session-stdin-help = 从标准输入读取完整提示词，并以粘贴形式发送。
msg-agent-session-list-agent-help = 仅保留此智能体的会话。
msg-file-agent-help = 在节点的一个文件夹中启动智能体会话。路径缺失或路径为文件时，会在会话建立前失败。
msg-file-agent-directory-help = 节点上的文件夹：[<point>:]<directory>。指向文件夹的链接会被跟随。
header-branch = 分支
header-native = 原生
state-ended = ended
state-saved = saved
label-agent = 智能体
label-branch = 分支
label-duration = 持续时间
label-holder-session = 持有进程会话
label-native-id = 原生 ID
msg-agent-session-started = { $name }
msg-agent-session-sent =
    { $bytes ->
        [one] 已发送 { $bytes } 字节
       *[other] 已发送 { $bytes } 字节
    }
msg-agent-session-interrupted = 已发送中断键
msg-agent-session-stopped-signal = 智能体因信号 { $signal } 而结束
msg-agent-session-stopped-code = 智能体自行结束，退出代码为 { $code }
msg-agent-session-stopped-running = 会话已关闭，智能体仍作为进程 { $pid } 运行
msg-agent-session-stopped-ended = 处于 ended 状态的会话记录已移除
msg-agent-session-resumed = 会话 { $name } 已用其类型的恢复形式重新启动
msg-agent-attach-hint = 已连接到智能体会话 { $name }。按 { $keys } 可断开连接。
msg-agent-attach-hint-off = 已连接到智能体会话 { $name }。断开连接按键已关闭。
msg-agent-session-detached = 已与智能体会话 { $name } 断开连接
msg-agent-session-ended-code = 智能体会话已结束：智能体退出，退出代码为 { $code }
msg-agent-session-ended-signal = 智能体会话已结束：智能体因信号 { $signal } 而结束
msg-agent-session-ended-early = 会话 { $name } 的智能体在连接前已结束；请使用以下命令读取其退出状态：lptr agent session show { $args }
msg-agent-session-ended-early-resume = 会话 { $name } 的智能体在连接前已结束；请使用以下命令读取其退出状态：lptr agent session show { $args }；请使用以下命令重新启动该智能体：lptr agent session attach { $args }
msg-agent-session-closed = 智能体会话 { $name } 已停止
msg-agent-session-list-empty = 目标节点上没有智能体会话；请使用以下命令启动：lptr agent session new
msg-agent-session-list-empty-here = 此节点上没有智能体会话；请使用以下命令启动：lptr agent session new
msg-agent-holder-needs-restart = 目标节点的会话持有进程正在运行其他版本。请重新启动持有进程以使用智能体会话。
msg-agent-holder-needs-restart-here = 此节点的会话持有进程正在运行其他版本。请重新启动持有进程以使用智能体会话。
msg-agent-store-warning = 无法读取智能体 { $agent } 的 saved 会话：{ $detail }
msg-agent-saved-left-out =
    { $count ->
        [one] 列表省略了智能体 { $agent } 的 { $count } 个较旧 saved 会话；请使用以下命令连接：lptr agent session attach '@<native-id>' --agent { $agent }
       *[other] 列表省略了智能体 { $agent } 的 { $count } 个较旧 saved 会话；请使用以下命令连接其中一个：lptr agent session attach '@<native-id>' --agent { $agent }
    }
error-agent-unavailable = 智能体的可执行文件无法运行：{ $detail }；请使用以下命令检查：lptr agent show
error-agent-not-a-terminal = 此命令的输入和输出需要终端。请使用 `agent session new -d` 启动不带终端的会话。
error-agent-holder-version = 目标节点的会话持有进程正在运行不支持智能体会话的版本。请重新启动持有进程以启动智能体会话。
error-agent-holder-lost = 目标节点的会话持有进程已结束，其智能体会话也随之结束；请使用以下命令重新启动处于 ended 状态的会话：lptr agent session attach
error-agent-input-stalled = 智能体 5 秒内未接收输入；之前的输入会保留在智能体中
error-agent-session-ended = 此会话的智能体已结束；请使用以下命令重新启动：lptr agent session attach
error-agent-no-resume-form = custom 智能体没有恢复形式，因此无法重新启动其会话；请使用以下命令启动新会话：lptr agent session new
error-agent-native-id-unknown = 此会话的原生会话 ID 未知，因此无法重新启动；请使用以下命令启动新会话：lptr agent session new
error-agent-not-a-git-tree = 会话目录不是 git 工作树，因此 --branch 不适用
error-agent-tree-dirty = 会话目录中的已跟踪文件有更改；请在使用 --branch 前 commit 或 stash 这些更改
error-agent-branch-not-found = 分支不存在；现有分支：{ $detail }
error-agent-checkout-failed = git checkout 失败：{ $detail }
error-agent-checkout-timeout = git checkout 超过 60 秒的限制，服务已将其停止。会话目录可能处于两个分支之间；请使用以下命令检查：git status
error-agent-branch-name = 不接受以 '-' 开头的分支名称
error-agent-git-unavailable = 目标节点上服务的搜索路径中没有 git
error-agent-session-not-found = 目标节点上没有该名称或 ID 的智能体会话。对于 ID，请用 shell 引号包住 '$' 及 ID。例如：'$3fa9c01b'。
error-agent-name-in-use = 目标节点上已存在该名称的会话；智能体会话和终端会话共用同一名称空间
usage-agent-session-cwd-absolute = --cwd 路径“{ $path }”不是绝对路径；请提供节点上的完整路径
usage-agent-session-native-agent = @<native-id> 形式的会话需要 --agent <agent>
usage-agent-session-watch-point = agent session list --watch 仅跟踪此节点的会话。请在不指定节点且不使用 --network 的情况下运行。
usage-agent-session-watch-all = agent session list --watch 不跟踪智能体存储中的 saved 会话。请在不使用 --all 的情况下运行。
usage-agent-session-prompt-both = 请将提示词作为参数提供，或通过 --stdin 提供，不得同时使用两种方式
usage-agent-session-prompt-none = 请将提示词作为参数提供，或通过 --stdin 提供
usage-agent-session-prompt-too-large = 提示词包含 { $bytes } 字节；限制为 1000000 字节
service-unit-written = 已写入单元文件：{ $path }
service-unit-rewritten = 已重写单元文件：{ $path }；服务将从新路径重新启动
service-plist-rewritten = 已重写 plist：{ $path }；服务将从新路径重新启动
service-linger-refused = 警告：主机拒绝留驻；服务将在最后一次注销时停止，直到运行此命令：loginctl enable-linger { $user }
service-uninstalled = 已移除单元文件：{ $path }；数据目录会保留
service-manager-started = 已启用并启动 { $name }
service-manager-stopped = 已停止并禁用 { $name }；重启后仍会保持停止
service-manager-restarted = 已重新启动 { $name }
service-manager-line = 服务管理器：{ $kind }，{ $fields }
service-manager-unknown = 服务管理器：未知（{ $reason }）
service-manager-not-installed = 未安装
service-manager-installed = 已安装
service-manager-enabled = 已启用
service-manager-disabled = 已禁用
service-manager-pid = pid { $pid }
service-manager-restarts = 重启次数 { $count }
service-manager-last-exit = 上次退出代码 { $code }
service-manager-last-signal = 上次退出信号 { $signal }
service-binary-line = 二进制文件：{ $path }，磁盘上的版本 { $disk }，正在运行的版本 { $running }
service-binary-missing-line = binary: { $path } 不存在，正在运行的构建为 { $running }
service-value-unknown = 未知
service-holder-line = holder: { $build }
msg-service-upgrade-help = 将已安装的服务及其会话持有进程切换到单元指定路径上的构建。所有会话都继续运行。
msg-service-upgrade-json-help = 以 JSON 格式输出结果。
msg-service-upgrade-not-installed = 未安装服务；未做任何更改。要安装服务，请运行：lptr service install
msg-service-upgrade-outside-manager = 有服务在服务管理器之外运行；不会启动第二个服务，未做任何更改
msg-service-upgrade-other-binary = 单元指定的 { $path } 不是此程序；未做任何更改
msg-service-upgrade-current = 构建 { $build } 已是当前构建；未做任何更改
msg-service-upgraded =
    { $count ->
       *[other] 服务已从 { $before } 切换到 { $after }；{ $count } 个会话继续运行
    }
error-service-socket-not-started = { $error }；停止后启动 lptr-holder.socket 也失败了：{ $start }
error-service-upgrade-count-unknown = 无法确定会话数量：{ $cause }
error-service-upgrade-sessions-open =
    { $count ->
       *[other] 此节点上有 { $count } 个打开的会话，此次升级会结束这些会话；未做任何更改
    }
service-count-doubt-other-process = 响应的进程不是单元的主进程
service-count-doubt-no-credential = 系统没有指明连接到服务的进程
service-count-doubt-no-answer = 服务没有给出可用的响应
service-count-doubt-holder-lock = 有会话持有进程在运行，但没有服务响应
service-count-doubt-holder-state = 服务无法列出其会话持有进程中的会话
msg-completions-help = 输出 命令解释器的补全脚本。之后可用 Tab 键补全 lptr 的命令、子命令和选项。
msg-completions-shell-help = 脚本所用的命令解释器。
msg-service-other-build-notice = notice: 服务运行构建 { $service }，此 lptr 的构建为 { $client }。要将服务切换到此构建，请运行：lptr service upgrade
service-manual-setup = { $reason }；下面是用于手动设置的单元文件文本
error-service-no-runtime-dir = XDG_RUNTIME_DIR 未设置；无法从此会话访问用户服务管理器
error-service-no-user-manager = 此主机上没有 systemd 用户管理器（{ $condition }）
service-condition-no-systemctl = PATH 中没有 systemctl
service-condition-manager-state = systemctl --user is-system-running 回答“{ $state }”
error-service-foreground = 有服务在服务管理器之外运行；请先停止该服务，然后再次运行命令
error-service-not-installed = 服务未安装；请运行：lptr service install
error-service-manager-failed = { $tool } 退出，代码为 { $code }
error-service-manager-failed-detail = { $tool } 退出，代码为 { $code }：{ $detail }
error-service-manager-unsupported = 尚不支持此平台的服务管理器；请运行：lptr service run
error-service-bootout-past-bound = 执行 launchctl bootout { $secs } 秒后，launchd 仍保留该启动代理；launchd 报告 { $state }
error-service-start-silent = 服务启动后 { $secs } 秒内没有响应；服务管理器报告的状态为 { $state }；请查看：lptr service status
error-service-sessions-open =
    { $count ->
        [one] 此节点上有一个打开的会话，此命令会结束该会话；请添加 --force 后再次运行
       *[other] 此节点上有 { $count } 个打开的会话，此命令会结束这些会话；请添加 --force 后再次运行
    }
service-force-help = 结束此节点上打开的会话 (Linux)。
service-force-help-reinstall = 安装操作结束会话持有进程时，结束此节点上打开的会话 (Linux)。
service-help-example = 示例：{ $command }。
service-run-about = 在前台启动服务。
service-run-log-level-help = 本次运行的日志级别：info、debug 或 trace。RUST_LOG 会覆盖该级别；service.toml 中的 log_level 键为默认值。
service-run-log-level-unknown = 未知的日志级别“{ $value }”；请使用 info、debug 或 trace
service-logs-about = 从系统日志中读取服务日志。
service-logs-lines-help = 显示最后 N 行（默认 100 行）。
service-logs-follow-help = 继续读取新行。
service-logs-since-help = 显示一个时长（10m、2h、1d）或时间戳（YYYY-MM-DD、YYYY-MM-DD HH:MM、YYYY-MM-DD HH:MM:SS）之后的行。
service-logs-since-invalid = “{ $value }”不是时长（<N>m、<N>h、<N>d）或时间戳（YYYY-MM-DD、YYYY-MM-DD HH:MM、YYYY-MM-DD HH:MM:SS）
service-logs-json-help = 每行输出一个 JSON 对象。
error-service-sessions-unknown = 会话数量未知：服务在 { $secs } 秒内未提供数量，或会话持有进程在没有服务的情况下运行；此命令可能会结束打开的会话；请添加 --force 后再次运行
error-service-no-home = HOME 未设置；单元文件夹未知
error-service-io-run-tool = 无法运行 { $tool }：{ $error }
error-service-io-binary-path = 无法读取正在运行的二进制文件的路径：{ $error }
error-service-io-create-folder = 无法创建 { $path }：{ $error }
error-service-io-write-file = 无法写入 { $path }：{ $error }
error-service-io-remove-file = 无法移除 { $path }：{ $error }
error-service-tool-missing = PATH 中没有 { $tool }；服务日志通过该工具读取
error-service-busy = 服务未接受连接。请使用以下命令重新启动：lptr service run

# The management of an EasyTier network
usage-network-duplicate-peer = 对方 URL { $url } 出现了两次
error-network-type-exists = 此节点已有一个 { $type } 网络。每个节点只能有一个此类型的网络。
error-network-type-unsupported = 网络 { $name } 是 Tailcat 网络，不能通过该网络建立链接。请通过 Local、Tailscale 或 EasyTier 链接节点。
usage-network-relay = 中继值“{ $value }”既不是 "public"，也不是 DNS 名称
msg-network-add-tailcat-help = 添加 Tailcat 网络。它不需要账户或控制服务器。
msg-network-add-relay-help = 中继来源："public" 表示使用 Tailscale 的免费中继服务器，也可以指定自有中继服务器的 DNS 名称。默认值为 "public"。
msg-network-tailcat-notice =
    notice: 此网络使用 Tailscale 的免费中继服务器（tailcat.dev）。
      这些服务器会限制数据速率，且不保证持续可用。Tailscale 可以随时终止访问。
      中继服务器可以看到各节点的隧道密钥、网络地址和通信时间。
      它无法读取你的数据：LoopTier 对所有数据进行端到端加密。
      使用自有中继服务器：lptr network set <name> --relay <host>
label-cause = 原因
label-tunnel-address = 隧道地址
label-relay = 中继
label-relay-region = 中继区域
msg-network-state = “{ $name }”：{ $state }
msg-network-restarted = 已重新启动“{ $name }”（{ $state }）
msg-network-sessions-closed = 已关闭的会话数：{ $count }
error-network-stopped = 网络“{ $name }”处于 stopped 状态。请运行 `lptr network up { $name }` 启动该网络。
msg-network-up-help = 启动处于 stopped 状态的网络配置实例。
msg-network-down-help = 停止网络配置实例，并让其保持 stopped 状态。该网络上的会话将结束。
msg-network-reconnect-help = 重新启动网络配置实例。该网络上的会话将结束。
msg-network-add-peer-help = 用于拨号的对方 URL。要添加更多对方，请重复使用此选项。如果未指定对方，该配置将成为网络中的第一个节点。
msg-network-set-help = 更改网络配置的字段。正在运行的实例将重新启动，其会话将结束。
msg-network-set-name-help = 配置的新显示名称。
msg-network-set-secret-help = 从 stdin 读取新的网络密钥。
msg-network-set-peer-help = 新列表中的一个对方 URL。要添加更多对方，请重复使用此选项。新列表将替换已存储的列表。
msg-network-set-address-help = 新的虚拟地址："auto" 或 CIDR。
msg-network-remove-help = 删除网络配置及其实例、状态文件夹和路由记录。该网络上的会话将结束。
usage-network-set-no-field = network set 至少需要一个字段：--name、--secret-stdin、--peer、--address 或 --hostname
msg-network-changed = 已更改：{ $fields }
msg-network-peer-url = 对方：{ $url }
msg-network-peer-status = 对方：{ $url }（{ $status }）
msg-network-peer-cause = 对方：{ $url }（{ $status }：{ $cause }）
label-enabled = 已启用
header-path = 路径

# The login and the management of a Tailscale network
label-login-url = 登录 URL
label-control = 控制
label-health = 运行状况
label-control-server = 控制服务器
msg-network-login-help = 登录 Tailscale 网络的节点。该命令会输出登录 URL，并等待节点加入网络。
msg-network-logout-help = 登出 Tailscale 网络的节点。控制服务器会使节点密钥过期。该网络上的会话将结束。
msg-network-login-key-help = 从 stdin 读取身份验证密钥。节点无需浏览器即可加入网络。
msg-network-login-timeout-help = 最长等待时间（秒）。默认值为 0：不限制时间。超时后，登录操作仍会继续。
msg-network-login-url = 请在此处登录：{ $url }
msg-network-login-state = "{ $name }": { $state }
msg-network-login-done = joined "{ $name }" ({ $state }): { $ips }
msg-network-login-joined = 网络 "{ $name }" 处于 joined 状态；未做任何更改。若要重新登录，请执行 `lptr network logout { $name }`，然后执行 `lptr network login { $name }`。
msg-network-login-hint = 请执行 `lptr network login { $name }` 以登录。
msg-network-logout-done = 已登出 "{ $name }" ({ $state })
msg-network-logout-key-stays = 机器 { $hostname } 仍以有效密钥保留在控制服务器上。管理员可以在那里将其移除。
msg-network-identity-changed = 节点身份已更改：控制服务器上已有新机器；旧机器会一直保持过期状态，直到管理员将其移除
error-login-failed = 登录失败：{ $detail }
error-login-timeout = 登录未在 { $secs } 秒内结束。登录操作仍在继续。请执行 `lptr network show { $name }` 以读取登录 URL。
error-logout-failed = 登出失败：{ $detail }。节点密钥在控制服务器上仍然有效。
error-needs-auth = 网络 "{ $name }" 处于 { $state } 状态。请执行 `lptr network login { $name }` 以登录。
error-control-server-change = 无法更改网络的控制服务器。请执行 `lptr network logout`，然后执行 `lptr network login`；或者执行 `lptr network remove`，然后执行 `lptr network add`。
msg-network-set-hostname-help = Tailscale 节点的新主机名。节点会在运行时应用该名称，且其会话会继续。
msg-network-set-relay-help = Tailcat 网络的新中继来源："public" 表示使用 Tailscale 的免费中继服务器，也可以指定自有中继服务器的 DNS 名称。隧道服务端将重新启动。
msg-network-relay-changed =
    warning: 此网络的连接令牌已更改。仅持有旧连接令牌的节点将没有 Tailcat 连接路径。
      每个已链接的节点都需要使用相同的中继来源。在此之前，各节点会拒绝对方的提议，原因为 "relay_differs"。
error-join-failed-relay-saved =
    加入失败：{ $detail }。新的中继来源已保存，下次启动时将使用它。
    { msg-network-relay-changed }
