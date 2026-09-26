# Traditional Chinese (Taiwan) catalog for LoopTier CLI. Mirrors en/lptr.ftl key for key.

# -- Field labels --
label-point-id = 節點 ID
label-name = 名稱
label-public-key = 公開金鑰
label-key-residency = 密鑰常駐類型
label-can-control = 可控制
label-can-be-controlled = 可被控制
label-capabilities = 功能
bool-yes = 是
bool-no = 否
capabilities-none = 無
residency-software = 軟體
residency-secure-enclave = 安全隔離區

# -- Error prefix --
error-prefix = 錯誤

# -- Daemon and identity errors --
error-trust-store = 信任儲存庫錯誤: { $detail }
error-lock-held = 這個資料目錄中已有另一個服務執行個體在執行
error-io = { $context }: { $detail }
error-corrupt-identity = 身分檔案已損毀: { $path }: { $detail }
error-missing-key-with-trust = 找不到金鑰檔案: { $path }。信任檔案已存在，因此服務不會建立新的身分。請還原金鑰檔案，或刪除信任檔案以重新開始。
error-loose-permissions = 金鑰檔案 { $path } 的權限模式為 { $mode }；必須移除群組與其他使用者的存取權。請執行: chmod go= { $path }
error-loose-dir-permissions = 身分目錄 { $path } 的權限模式為 { $mode }；必須移除群組與其他使用者的存取權。請執行: chmod go= { $path }
error-identity-exists = 身分檔案已存在: { $path }
error-identity-v1 = 身分採用已停用的版本 1 格式。請將以下三個項目移到其他位置，然後重新啟動服務: { $identity }, { $trust }, { $paths }。網路設定檔會保留原位。移動後，請重新連結裝置。
error-identity-signer-unavailable = 身分檔案 { $path } 指定簽署者 "{ $signer }"。此身分需要原本建立它的程式。服務不會建立新的身分。

# -- Informational messages --
error-no-data-dir = 無法判斷資料目錄
error-unexpected-reply = 未預期的回應
error-accept = 接受連線時發生錯誤: { $detail }
warn-discovery-unavailable = { $detail }；本次執行無法使用探索功能，服務將在沒有探索功能的情況下繼續執行

# -- Discovery output --
header-point = 節點
header-address = 位址
header-port = 連接埠
msg-no-points-found = 找不到任何節點

# -- Ping output --
msg-ping-reply = 回應
msg-ping-timeout = 逾時
msg-ping-summary = 已傳送 { $sent } 個探測，已收到 { $received } 個
msg-ping-rtt-label = rtt
msg-ping-no-answer = 對方沒有回應

# -- Paths output --
header-network = 網路
header-latency = 延遲
msg-no-paths = 沒有路徑

# -- IPC errors --
error-no-link = 與目標節點沒有連結。請先執行 `lptr control request <point>`。
error-prefix-empty = 節點引數為空
error-prefix-too-long = 節點引數太長（{ $len } 個字元，上限為 { $max }）
error-prefix-too-short = 節點前置字串太短（{ $len } 個字元，下限為 { $min }）
error-prefix-not-base32 = 節點引數包含 base32 字母表以外的字元
error-already-pending = 已有一個連結請求正在等待中
error-link-exists = 已有與目標的連結
error-peer-link-exists = { $peer } 回報已有連結。請在該節點執行 `lptr grant revoke`，然後再次傳送請求。
error-cooldown-active = 冷卻時間仍在進行: 距離下次嘗試還剩 { $remaining } 秒
error-request-not-found = 找不到請求: { $id }
error-wrong-state = 請求 { $id } 目前狀態為 { $state }，預期狀態為 { $expected }
error-wrong-pick = 驗證時選擇錯誤。連結未完成。
error-verification-timeout = 驗證時間已過期
error-peer-binding-mismatch = 對方的身分與目標不符
error-target-not-found = 在探索結果中找不到符合「{ $prefix }」的目標
error-version-mismatch = 版本不符: 用戶端 v{ $client_v }，伺服器 v{ $server_v }。請在升級後重新啟動服務。
error-unknown-command = 未知的命令「{ $cmd }」。服務可能是較舊的版本。請在升級後重新啟動它。

# -- Transport errors --
error-transport = 傳輸錯誤: { $detail }
error-transport-daemon-unavailable = DNS-SD 服務無法使用: { $detail }
error-transport-registration-failed = DNS-SD 註冊失敗: { $detail }
error-transport-browse-failed = DNS-SD 瀏覽失敗: { $detail }
error-transport-all-unreachable = 對方的所有位址都無法連線
error-transport-bind-failed = 繫結至連接埠 { $port } 失敗: { $detail }
error-transport-bind-failed-no-port = 繫結失敗: { $detail }
error-transport-unknown-network = 未知的網路「{ $detail }」；目前僅支援「local」

# -- Link messages --
msg-overlay-peer-id = 對方: { $peer }
msg-verification-emoji = { $emoji } - { $secs } 秒
header-status = 狀態
header-last-seen = 最後上線
msg-no-control-links = 沒有控制連結
msg-no-grants = 沒有授權
msg-no-grant-requests = 沒有待處理的請求
status-online = 上線
status-offline = 離線
msg-link-complete = 已與 { $peer } 建立連結
msg-link-failed = 連結失敗: { $detail }
msg-point-removed = 節點已移除
msg-point-removed-hint = 若要重新連結該節點，請執行 `lptr control request <point>` 或 `lptr grant add <point>`
msg-pick-prompt = 請選擇 1、2 或 3:
msg-link-denied-or-failed = 目標拒絕了請求，或驗證失敗
msg-link-cancelled = 連結請求已取消
msg-link-cancelled-by-requester = 請求方取消了連結請求
msg-handshake-rejections-one = 上一秒有 1 次交握遭拒絕
msg-handshake-rejections = 上一秒有 { $count } 次交握遭拒絕
error-ping-connection-failed = 連線至對方失敗

# -- Internal error codes --
error-internal = 內部錯誤: { $detail }
error-handshake = 交握錯誤: { $detail }
error-invalid-params = 命令參數無效

# -- Network output --
header-type = 類型
header-state = 狀態
header-peer-name = 名稱
header-presence = 上線狀態
label-state = 狀態
label-type = 類型
label-interface-type = 介面類型
label-interface-name = 介面名稱
label-local-ip = 本機 IP
label-discovery = 探索
label-permission = 權限
label-settings-path = 設定
label-ips = IP 位址
label-tailnet = Tailnet
label-auth-state = 驗證狀態
label-virtual-ip = 虛擬 IP
label-hostname = 主機名稱
label-network-name = 網路名稱
label-version = 版本
msg-network-peers-title = 網路對方
msg-no-network-peers = 沒有網路對方
msg-network-added = 已新增「{ $name }」（{ $state }）
error-unknown-network-name = 未知的網路「{ $name }」；已知的設定檔: { $known }
error-peers-local = `network peers` 不適用於 local。請改用 `point discover`。
error-secret-empty = 密鑰為空；請透過標準輸入傳入
error-duplicate-name = 名為「{ $name }」的設定檔已存在
error-join-failed = 加入失敗: { $detail }

# -- SAS emoji names (64 entries, protocol v1) --
emoji-00 = 狗
emoji-01 = 貓
emoji-02 = 獅子
emoji-03 = 馬
emoji-04 = 獨角獸
emoji-05 = 豬
emoji-06 = 大象
emoji-07 = 兔子
emoji-08 = 熊貓
emoji-09 = 公雞
emoji-10 = 企鵝
emoji-11 = 烏龜
emoji-12 = 魚
emoji-13 = 章魚
emoji-14 = 蝴蝶
emoji-15 = 花
emoji-16 = 樹
emoji-17 = 仙人掌
emoji-18 = 蘑菇
emoji-19 = 地球
emoji-20 = 月亮
emoji-21 = 雲朵
emoji-22 = 火
emoji-23 = 香蕉
emoji-24 = 蘋果
emoji-25 = 草莓
emoji-26 = 玉米
emoji-27 = 披薩
emoji-28 = 蛋糕
emoji-29 = 愛心
emoji-30 = 笑臉
emoji-31 = 機器人
emoji-32 = 帽子
emoji-33 = 眼鏡
emoji-34 = 扳手
emoji-35 = 聖誕老人
emoji-36 = 讚
emoji-37 = 雨傘
emoji-38 = 沙漏
emoji-39 = 時鐘
emoji-40 = 禮物
emoji-41 = 燈泡
emoji-42 = 書
emoji-43 = 鉛筆
emoji-44 = 迴紋針
emoji-45 = 剪刀
emoji-46 = 鎖頭
emoji-47 = 鑰匙
emoji-48 = 鎚子
emoji-49 = 電話
emoji-50 = 旗幟
emoji-51 = 火車
emoji-52 = 腳踏車
emoji-53 = 飛機
emoji-54 = 火箭
emoji-55 = 獎盃
emoji-56 = 足球
emoji-57 = 吉他
emoji-58 = 喇叭
emoji-59 = 鈴鐺
emoji-60 = 船錨
emoji-61 = 耳機
emoji-62 = 資料夾
emoji-63 = 圖釘

# -- Status screen --
status-service-line = 服務: { $state }（v{ $version }，執行時間 { $uptime } 秒）
status-links-line = 連結: 控制 { $control }，授權 { $grant }，上線 { $online }
status-discovery-line = 探索: 正在廣播 { $adv }
service-status-stopped = 服務: 已停止。請執行: lptr service run
service-status-not-responding = 服務: 無回應
msg-wrong-pick = 選擇錯誤: 連結未完成
msg-request-ended = 請求 { $id } { $state }

# -- Client connector errors --
error-no-service = 沒有服務正在執行。請執行: lptr service run
error-service-no-reply = 服務在 { $secs } 秒內沒有回應。請重新執行: lptr service run
error-lost-connection = 與服務的連線已中斷
error-protocol = 通訊協定錯誤: { $detail }
error-invalid-pick-number = 選擇編號無效

error-wire-responder-exited = 連結回應端在交換完成前已結束
error-expected-input = 預期收到選擇輸入訊息

error-peer-rejected = 對方拒絕了連線。對方可能已移除這個裝置。請執行 `lptr point remove <point>`，然後傳送新的 `lptr control request`。
error-dial-failed = 連線失敗: { $detail }
error-dial-walk-timeout = 沒有候選位址在 { $secs } 秒內回應
# -- Link and grant output --
header-link = 連結
header-kind = 類型
header-request-id = 請求 ID
header-remaining = 剩餘時間
header-since = 連結時間
header-granted = 授權時間
header-processes = 處理程序
link-none = -
link-control = 控制
link-grant = 授權
link-both = 雙向
kind-control = 控制
kind-grant = 授權
error-no-grant = 該節點沒有授權
error-no-provider = 目標節點未提供 { $capability }
msg-grant-exists = { $peer } 已可控制此節點
msg-grant-complete = { $peer } 現在可控制此節點
msg-grant-revoked = 已移除 { $peer }（{ $name }）的授權
msg-grant-revoke-counts = 已關閉的工作階段: { $sessions }，已結束的處理程序: { $processes }
label-granted = 授權時間
label-status = 狀態
label-address = 位址
label-network = 網路
label-processes = 處理程序
status-requests-line = 請求: { $pending } 個待處理
status-sessions-line = 工作階段: { $sessions }
status-processes-line = 處理程序: { $processes }

# -- Removed commands --
usage-removed-use-control = 此命令已移除。請改用 `control`。
usage-removed-use-grant = 此命令已移除。請改用 `grant`。
usage-point-list-removed = `point list` 已移除。請改用 `control list`、`grant list` 或 `point discover`。

msg-discovery-no-point = 附近沒有節點
msg-discovery-points-nearby = 附近有 { $count } 個節點

# -- The terminal command --
error-cwd-missing = 工作目錄在目標節點上不存在
error-cwd-unreadable = 目標節點無法讀取該工作目錄
error-spawn-failed = 目標節點無法啟動該命令
error-session-lost = 與目標節點的連線已結束
error-exec-no-words = `--` 後面沒有命令
error-service-stopped-mid-stream = 命令執行期間服務已停止
msg-exec-ended-by-signal = 命令因訊號 { $number }（{ $name }）而結束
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
header-started = 開始時間
header-command = 命令
msg-no-processes = 沒有處理程序
error-process-not-found = 此服務中沒有該 ID 的處理程序
state-starting = 啟動中
state-running = 執行中
state-ending = 結束中
kind-terminal = 終端機
kind-agent = 智慧體
label-process-id = 處理程序 ID
label-controller = 控制方
label-started = 開始時間
label-command = 命令
label-directory = 工作目錄
label-pid = PID
msg-process-stopped = 處理程序 { $id } 因訊號 { $number }（{ $name }）而結束
msg-process-exited = the process { $id } ended by itself with code { $code }
msg-process-still-running = the terminal session { $id } ended, and its shell still runs as process { $pid }
label-session = Session
