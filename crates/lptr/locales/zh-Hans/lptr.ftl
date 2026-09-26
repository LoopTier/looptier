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
error-accept = 接受连接时发生错误: { $detail }
warn-discovery-unavailable = { $detail }；本次运行无法使用发现功能，服务将在没有发现功能的情况下继续运行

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
msg-handshake-rejections-one = 上一秒有 1 次握手遭拒绝
msg-handshake-rejections = 上一秒有 { $count } 次握手遭拒绝
error-ping-connection-failed = 连接到对方失败

# -- Internal error codes --
error-internal = 内部错误: { $detail }
error-handshake = 握手错误: { $detail }
error-invalid-params = 命令参数无效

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
header-shell = SHELL
header-directory = DIRECTORY
header-created = CREATED
header-attached = ATTACHED
msg-terminal-list-empty = no terminal session runs on the target point
msg-terminal-holder-needs-restart = the session holder of the target point runs another version. Restart the holder to use its terminal sessions.
error-session-not-found = no terminal session of that name or ID runs on the target point. For an ID, write '$' and the ID in shell quotes, such as '$3fa9c01b'.
error-result-not-found = no result of that handle waits on the target point. A result is read once, and it ends with its terminal session.
error-name-in-use = a terminal session of that name already runs on the target point
error-shell-invalid = the shell does not exist on the target point, or it cannot run
error-pty-unavailable = the target point could not open a terminal device
error-resource-exhausted = the target point has no free process or file descriptor for the session
error-size-too-large = the terminal size is outside the limits: 1 to 10000 columns and rows, and at most 16 MiB of cells
error-holder-version = the session holder of the target point runs another version. Restart the holder to use its terminal sessions.
error-holder-lost = the session holder of the target point ended, and its terminal sessions are gone
error-holder-unavailable = the session holder of the target point did not start. The log of the Service on the target point names the cause.
error-control-client = a control client sends no keys
error-not-a-terminal = this command needs a terminal on its input and its output. Use `terminal new -d` to start a session without one.
error-detach-keys-invalid = the detach key sequence "{ $keys }" is not valid. Use a comma list of keys, such as ctrl-\,d, or the value none.
error-config-invalid = the config file { $path } holds an invalid value for { $key }
msg-attach-hint = attached to the terminal session { $name }. Press { $keys } to detach.
msg-attach-hint-off = attached to the terminal session { $name }. The detach key is off.
msg-detach-pending = detach key: finish { $keys }, or press another key to send both
msg-detached = detached from the terminal session { $name }
msg-session-ended-code = the terminal session ended: its shell exited with code { $code }
msg-session-ended-signal = the terminal session ended: its shell ended with signal { $signal }
msg-session-stopped = the terminal session { $name } was stopped
msg-session-ended-still-running = the terminal session ended: its shell still runs as process { $pid }
label-session-id = Session ID
label-shell = Shell
label-created = Created
label-attached = Attached
label-creator = Creator
label-client = Client
kind-interactive = interactive
kind-control = control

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
msg-process-exited = the process { $id } ended by itself with code { $code }
msg-process-still-running = the terminal session { $id } ended, and its shell still runs as process { $pid }
label-session = Session
