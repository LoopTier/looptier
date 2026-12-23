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
error-ping-connection-failed = 連線至對方失敗

# -- Internal error codes --
error-internal = 內部錯誤: { $detail }
error-handshake = 交握錯誤: { $detail }
error-invalid-params = 命令參數無效
error-invalid-params-detail = 命令參數無效: { $detail }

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
error-peer-version =
    { $upgrade ->
        [self] 對方執行通訊協定版本 { $theirs }，此節點執行通訊協定版本 { $ours }。請升級此節點上的 lptr。
       *[peer] 對方執行通訊協定版本 { $theirs }，此節點執行通訊協定版本 { $ours }。請升級對方節點上的 lptr。
    }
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
header-shell = 命令殼層
header-directory = 目錄
header-created = 建立時間
header-attached = 已連線
msg-terminal-list-empty = 目標節點上沒有正在執行的終端機工作階段
msg-terminal-holder-needs-restart = 目標節點的工作階段持有處理程序執行的是其他版本。請重新啟動該處理程序，以使用其終端機工作階段。
error-session-not-found = 目標節點上沒有正在執行且具有該名稱或 ID 的終端機工作階段。若使用 ID，請將 '$' 和 ID 寫在命令殼層引號中，例如 '$3fa9c01b'。
error-result-not-found = 目標節點上沒有等待該句柄的結果。每個結果只能讀取一次，並隨其終端機工作階段一起結束。
error-result-restarted = 此結果讀取已結束，因為目標節點的工作階段持有處理程序已重新啟動。若要讀取結果，請再次執行命令。
error-name-in-use = 目標節點上已有同名的終端機工作階段正在執行
error-shell-invalid = 目標節點上不存在該命令殼層，或無法執行該命令殼層
error-pty-unavailable = 目標節點無法開啟終端機裝置
error-resource-exhausted = 目標節點沒有可供工作階段使用的可用處理程序或檔案描述元
error-size-too-large = 終端機大小超出限制：欄數和列數必須介於 1 到 10000 之間，且儲存格最多占用 16 MiB
error-holder-version = 目標節點的工作階段持有處理程序執行的是其他版本。請重新啟動該處理程序，以使用其終端機工作階段。
error-holder-lost = 目標節點的工作階段持有處理程序已結束，其終端機工作階段均已遺失
error-holder-lock = 節點的工作階段持有處理程序在停止 5 秒後仍持有其鎖。其處理程序可能仍在執行；請稍後再次執行停止作業。
error-holder-unavailable = 目標節點的工作階段持有處理程序未啟動。目標節點上的服務日誌會說明原因。
error-control-client = 控制模式用戶端不傳送按鍵
error-not-a-terminal = 此命令的輸入與輸出都需要終端機。若要在沒有終端機的情況下啟動終端機工作階段，請使用 `terminal new -d`。
error-detach-keys-invalid = 中斷連線按鍵序列 "{ $keys }" 無效。請使用逗號分隔的按鍵清單（如 ctrl-\,d）或值 none。
error-config-invalid = 設定檔 { $path } 中的 { $key } 值無效
msg-attach-hint = 已連線到終端機工作階段 { $name }。按 { $keys } 可中斷連線。
msg-attach-hint-off = 已連線到終端機工作階段 { $name }。中斷連線按鍵已關閉。
msg-detach-pending = 中斷連線按鍵：完成 { $keys }，或按其他按鍵以同時傳送這兩個按鍵
msg-detached = 已與終端機工作階段 { $name } 中斷連線
msg-session-ended-code = 終端機工作階段已結束：其命令殼層已結束，結束代碼為 { $code }
msg-session-ended-signal = 終端機工作階段已結束：其命令殼層因訊號 { $signal } 而結束
msg-session-stopped = 終端機工作階段 { $name } 已停止
msg-session-ended-still-running = 終端機工作階段已結束：其命令殼層仍以處理程序 { $pid } 執行
label-session-id = 工作階段 ID
label-shell = 命令殼層
label-created = 建立時間
label-attached = 已連線
label-creator = 建立者
label-client = 用戶端
kind-interactive = 互動式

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
msg-process-exited = 處理程序 { $id } 自行結束，結束代碼為 { $code }
msg-process-still-running = 終端機工作階段 { $id } 已結束，其命令殼層仍以處理程序 { $pid } 執行
label-session = 工作階段

## The default Point and the network flag (English until the translation lands)
error-config-read = 無法讀取設定檔 { $path }：{ $detail }
error-config-syntax = 設定檔 { $path } 不是有效的 TOML 文件。請修正或移除該檔案。
error-config-write = 無法寫入設定檔 { $path }：{ $detail }
error-no-config-dir = 無法判定設定目錄。請將 LPTR_CONFIG_DIR 設為一個目錄。
error-no-default-point = 未指定節點，LPTR_POINT 未設定，且未設定預設裝置。請指定節點，或使用 `lptr point use <point>` 設定預設裝置。
error-no-path-on-network = 網路 { $network } 上沒有通往該節點的連線路徑。有連線路徑的網路：{ $available }
error-point-ambiguous = 「{ $prefix }」與多個節點相符：{ $matches }。請提供更多裝置 ID 字元。
error-point-source-config = 此節點由 { $path } 中的預設裝置指定。請執行 `lptr point use <point>` 設定其他預設裝置，或執行 `lptr point use --clear`。
error-point-source-env = 節點「{ $value }」來自變數 LPTR_POINT。請變更或取消設定該變數。
error-point-unknown = 此節點控制的節點中，沒有與「{ $prefix }」相符的節點。請執行 `lptr control list` 檢視這些節點。
error-session-on-other-network = 與該節點的工作階段透過網路 { $network } 執行，且有一個開啟的資料流。請先結束該資料流，或省略 --network。
header-active = 使用中
state-draining = 排空中
msg-default-point-cleared = 預設裝置 { $name }（{ $short }）已移除。目前未設定預設裝置。
msg-default-point-none = 未設定預設裝置
msg-default-point-none-set = 先前未設定預設裝置
msg-default-point-removed = 被移除的節點是預設裝置。目前未設定預設裝置。
msg-default-point-set = 預設裝置目前是 { $name }（{ $short }）
msg-default-point-show = 預設裝置：{ $name }（{ $short }），來源：{ $source }
msg-default-point-show-env = 預設裝置：{ $value }，來源：{ $source }
msg-point-from-config = 節點：{ $name }（{ $short }）
msg-point-from-env = 節點：{ $value }（LPTR_POINT）

# Remote files
error-file-exists = { $path } 已存在
error-file-hash-mismatch = { $path } 的 SHA-256 在兩端不一致
error-file-io = 在 { $path } 的檔案操作失敗（錯誤 { $errno }）
error-file-name-invalid = 此名稱在目標節點上無效：{ $path }
error-file-no-space = 磁碟已滿 (ENOSPC)：{ $path }
error-file-not-a-file = { $path } 不是檔案
error-file-not-a-folder = { $path } 不是資料夾
error-file-not-empty = 資料夾 { $path } 不是空的
error-file-not-found = { $path } 在目標節點上不存在
error-file-permission-denied = 權限被拒：{ $path }
error-file-protected-folder = macOS 保護 { $path }。請在目標節點上，於「系統設定 > 隱私權與安全性 > 檔案與資料夾」中允許 LoopTier
error-file-special = { $path } 是 FIFO、裝置或 socket
error-file-target-silent = 目標節點 10 秒內沒有傳送任何內容，因此指令已停止
header-modified = 修改時間
header-size = 大小
kind-file = 檔案
kind-folder = 資料夾
kind-link = 連結
kind-other = 其他
label-children = 項目
label-kind = 類型
label-mode = 模式
label-modified = 修改時間
label-path = 路徑
label-size = 大小
label-target = 連結目標
msg-file-moved = 已將 { $from } 移動到 { $to }
msg-file-plan-more = 另有 { $count } 個路徑
msg-file-plan-move = 將移動 { $path }
msg-file-plan-remove = 將移除 { $path }
msg-file-progress = { $bytes } 位元組，{ $rate } 位元組/秒，{ $secs } 秒
msg-file-removed = 已移除 { $path }：共 { $count } 個路徑
msg-file-rm-stopped = 已停止移除 { $path }：已移除 { $count } 個路徑，其餘保留
msg-file-rm-stopped-no-count = 已停止移除。目標節點在 5 秒內沒有傳送數量。
msg-file-tree-skipped = { $status } { $rel }：{ $reason }
usage-file-json-stdout = 本機檔案為 - 時不能使用 --json。請移除 --json，或指定本機檔案。
usage-file-mv-cross-point = file mv 在單一節點上運作。來源和目標指向了兩個節點。
usage-file-mv-empty-path = file mv 兩側都需要路徑。空路徑不指向任何檔案。要指向主資料夾，請寫 ~。
usage-file-recursive-stdin = - (stdin) 不能與 --recursive 一起使用。請指定本機資料夾。
usage-file-recursive-stdout = - (stdout) 不能與 --recursive 一起使用。請指定本機資料夾。
usage-file-rm-empty-path = file rm 需要路徑。空路徑不指向任何檔案。要指向主資料夾，請寫 ~。

# Clipboard
error-clipboard-busy = 節點的剪貼簿正忙；請再次執行命令
error-clipboard-empty = 節點的剪貼簿是空的
error-clipboard-empty-text = 文字是空的；清空剪貼簿不是命令
error-clipboard-hash-mismatch = 剪貼簿項目在傳輸途中發生變化，其雜湊不符；請再次執行命令
error-clipboard-image-only = 節點的剪貼簿中有圖像而沒有文字；請使用 --image <path> 儲存圖像
error-clipboard-image-stdout-json = --json 和 --image - 都寫入標準輸出；請為 --image 指定檔案路徑
error-clipboard-no-data-control = 節點的顯示工作階段不允許服務存取剪貼簿；GNOME 工作階段不提供 data-control 協定
error-clipboard-no-display = 節點沒有顯示工作階段，因此沒有剪貼簿；請登入節點上的桌面工作階段
error-clipboard-no-text = 請提供文字、--stdin 或 --file <path>
error-clipboard-not-png = 圖像不是 PNG 檔案；剪貼簿只接受 PNG 圖像
error-clipboard-not-text = 文字不是有效的 UTF-8；剪貼簿只接受 UTF-8 文字
error-clipboard-pasteboard-denied = macOS 拒絕讀取 pasteboard；請在「從其他 App 貼上」設定中允許該服務
error-clipboard-text-and-input = 使用 --stdin 或 --file 時，只指定節點
error-clipboard-watch-image-folder = 使用 --watch 時，--image 接受資料夾，不接受 -
msg-clipboard-progress = { $bytes } 位元組，{ $rate } 位元組/秒，{ $secs } 秒
msg-clipboard-watch-busy = 已略過一次變更：節點的剪貼簿一直處於忙碌狀態
msg-clipboard-watch-item = seq { $seq }，來自 { $origin }：{ $type }，{ $size } 位元組
msg-clipboard-watch-mixed = seq { $seq }，來自 { $origin }：文字 { $text } 位元組，以及圖像 { $image } 位元組
msg-clipboard-watch-skipped = seq { $seq }，來自 { $origin }：已略過隱藏或暫時項目；--include-concealed 會顯示它

# The service commands and the watch form
error-service-older = 服務執行的版本比此命令列舊。升級後請重新啟動服務。
header-change = 變更
kind-change-added = 新增
kind-change-updated = 更新
kind-change-removed = 移除
error-watch-lagged = 監看已落後於服務的變更。請重新啟動監看以取得最新狀態。
error-terminal-list-watch-point = terminal list --watch 僅追蹤此節點的終端機工作階段。請在不指定節點且不使用 --network 的情況下執行。
msg-terminal-holder-running = 此節點的工作階段持有處理程序正在執行
msg-terminal-holder-absent = 此節點上沒有正在執行的工作階段持有處理程序
msg-terminal-list-empty-here = 此節點上沒有正在執行的終端機工作階段
msg-terminal-holder-needs-restart-here = 此節點的工作階段持有處理程序執行的是其他版本。請重新啟動該處理程序，以使用其終端機工作階段。
msg-terminal-list-watch-help = 輸出狀態，然後逐項輸出變更，直到您停止命令。監看僅追蹤此節點：LPTR_POINT 和預設裝置不適用。

# -- The session holder --
msg-holder-help = 重新啟動或停止節點的工作階段持有處理程序。
msg-holder-restart-help = 將節點的工作階段持有處理程序就地移轉至已安裝的二進位檔案。每個工作階段會保留其命令殼層、畫面和回捲緩衝區。
msg-holder-restart-force-help = 檢查失敗時，停止舊工作階段持有處理程序並結束其工作階段。下一個要求將啟動新的工作階段持有處理程序。
msg-holder-restart-dry-run-help = 僅執行重新啟動檢查，不做任何變更。
msg-holder-stop-help = 停止節點的工作階段持有處理程序，並結束其所有終端機工作階段和智慧體工作階段。
msg-holder-stop-force-help = 結束開啟的工作階段及持有處理程序。
msg-holder-stop-dry-run-help = 列出停止作業將結束的工作階段，但不停止任何內容。
msg-holder-restarted =
    { $count ->
        [one] 工作階段持有處理程序已從 { $before } 就地移轉至 { $after }，保留 { $count } 個工作階段，耗時 { $millis } 毫秒
       *[other] 工作階段持有處理程序已從 { $before } 就地移轉至 { $after }，保留 { $count } 個工作階段，耗時 { $millis } 毫秒
    }
msg-holder-restart-forced =
    { $count ->
        [one] 檢查失敗，因此舊工作階段持有處理程序已停止，且 { $count } 個工作階段已結束；新的工作階段持有處理程序正在為節點服務
       *[other] 檢查失敗，因此舊工作階段持有處理程序已停止，且 { $count } 個工作階段已結束；新的工作階段持有處理程序正在為節點服務
    }
msg-holder-none = 節點上沒有正在執行的工作階段持有處理程序
msg-holder-stopped =
    { $count ->
        [one] 工作階段持有處理程序已停止，且 { $count } 個工作階段已結束
       *[other] 工作階段持有處理程序已停止，且 { $count } 個工作階段已結束
    }
msg-holder-stop-dry-run =
    { $count ->
        [0] 停止作業不會結束任何工作階段
        [one] 停止作業將結束 { $count } 個工作階段：
       *[other] 停止作業將結束 { $count } 個工作階段：
    }
msg-holder-session = { $name } (${ $id })，{ $kind }
msg-holder-session-terminal = 終端機工作階段
msg-holder-session-agent = 智慧體工作階段
msg-holder-restart-dry-run =
    { $count ->
        [one] 檢查通過：工作階段持有處理程序從 { $before } 移轉至 { $after } 時，將保留 { $count } 個工作階段
       *[other] 檢查通過：工作階段持有處理程序從 { $before } 移轉至 { $after } 時，將保留 { $count } 個工作階段
    }
msg-holder-restart-dry-run-failed =
    { $count ->
        [0] 檢查失敗；holder restart --force 不會結束任何工作階段
        [one] 檢查失敗；holder restart --force 將結束 { $count } 個工作階段：
       *[other] 檢查失敗；holder restart --force 將結束 { $count } 個工作階段：
    }
msg-holder-old-runs = 舊工作階段持有處理程序仍與所有工作階段一起執行。若要結束工作階段並啟動新的持有處理程序，請執行：lptr holder restart --force
warn-install-holder-socket-kept = 警告：工作階段持有處理程序正在執行，因此其 socket 單元保留舊文字；工作階段會繼續。新文字會在工作階段持有處理程序結束後的安裝中生效。若要立即結束持有處理程序及其工作階段，請執行：lptr service install --force
warn-install-holder-check = 警告：工作階段持有處理程序的檢查失敗，因此該處理程序保留先前的組建；工作階段會繼續。若要結束這些工作階段並啟動新組建，請執行：lptr holder restart --force
error-restart-unsupported = 節點的工作階段持有處理程序所執行的版本無法就地重新啟動
error-state-version = 新的二進位檔案無法讀取正在執行的工作階段持有處理程序之已儲存狀態
error-restart-failed = 工作階段持有處理程序在新二進位檔案啟動前重新啟動失敗。節點上的持有處理程序日誌會說明失敗步驟。
error-restart-running = 工作階段持有處理程序正在執行另一個重新啟動作業。請在該作業結束後再試一次。
error-restart-input-stalled = 工作階段中的程式在 5 秒內未讀取任何輸入，因此工作階段持有處理程序未重新啟動
error-sessions-open = 工作階段持有處理程序中有開啟的工作階段，停止作業將結束這些工作階段。請使用 --dry-run 列出工作階段，或使用 --force 結束工作階段。
error-service-holder-lock = 服務停止 5 秒後，此節點的工作階段持有處理程序仍在執行。請結束持有處理程序，然後再次執行命令。
error-service-socket-path = 持有處理程序的 socket 路徑 { $path } 超過 107 位元組。請使用較短的資料目錄。

# -- The agent commands --
msg-agent-help = 註冊節點上的程式設計智慧體，並讀取其狀態。
msg-agent-list-help = 列出節點上的智慧體及其可用性。
msg-agent-show-help = 顯示節點上的一個智慧體、其欄位和可用性。
msg-agent-add-help = 將智慧體新增至節點的智慧體登錄檔。
msg-agent-set-help = 變更節點上一個智慧體的欄位。ID 和類型不可變更。
msg-agent-remove-help = 從節點的智慧體登錄檔移除一個智慧體。
msg-agent-point-help = 節點（前置字串或完整裝置 ID）。若未指定，命令會使用 LPTR_POINT、預設裝置或此節點。
msg-agent-id-help = 智慧體 ID：由 1 至 64 個小寫字母、數字和連字號組成，開頭和結尾不能是連字號。
msg-agent-type-help = 智慧體類型：codex、claude、pi、opencode 或 custom。
msg-agent-name-help = 顯示名稱：1 至 64 個字元。同一節點上的兩個智慧體不能使用不區分大小寫的相同名稱。
msg-agent-exec-help = 可執行檔的絕對路徑。custom 智慧體需要此路徑。
msg-agent-arg-help = 一個啟動引數。請依序為每個引數重複使用此選項。
msg-agent-env-help = 一個啟動環境變數，格式為 KEY=VALUE。請為每個變數重複使用此選項。
msg-agent-no-args-help = 移除所有啟動引數。
msg-agent-no-env-help = 移除所有環境變數。
msg-agent-json-help = 以 JSON 格式輸出。
msg-agent-network-help = 僅透過此網路開啟工作階段：local 或網路設定檔名稱。
msg-agent-codex-home-help = Codex 主資料夾（類型 codex）。
msg-agent-profile-help = Codex 設定檔（類型 codex）。
msg-agent-config-dir-help = Claude Code 設定資料夾（類型 claude）。
msg-agent-permission-mode-help = Claude Code 權限模式：default、acceptEdits、plan、auto 或 dontAsk（類型 claude）。
msg-agent-agent-dir-help = Pi 智慧體資料夾（類型 pi）。
msg-agent-session-dir-help = Pi 工作階段資料夾（類型 pi）。
msg-agent-provider-help = Pi 提供者（類型 pi）。
msg-agent-pi-model-help = Pi 模型樣式，最多 256 位元組。提供者需要此項（類型 pi）。
msg-agent-thinking-help = Pi 思考層級：default、off、minimal、low、medium、high、xhigh 或 max（類型 pi）。
msg-agent-config-file-help = OpenCode 設定檔案（類型 opencode）。
msg-agent-added = 已新增「{ $id }」（{ $type }，{ $state }）
msg-agent-changed = 已變更：{ $fields }
msg-agent-removed = 已移除「{ $id }」
msg-agent-none = 此節點上未登錄任何智慧體；請使用以下命令新增：lptr agent add
header-agent = 智慧體
header-agent-name = 名稱
header-availability = 可用性
header-version = 版本
label-agent-id = 智慧體 ID
label-executable = 可執行檔
label-agent-codex-home = Codex 主目錄
label-agent-profile = 設定檔
label-agent-config-dir = 設定資料夾
label-agent-permission-mode = 權限模式
label-agent-agent-dir = 智慧體資料夾
label-agent-session-dir = 工作階段資料夾
label-agent-provider = 提供者
label-agent-pi-model = 模型
label-agent-thinking = 思考層級
label-agent-config-file = 設定檔案
label-arguments = 引數
label-environment = 環境
label-availability = 可用性
error-agent-duplicate = 此節點上已有 ID 為「{ $id }」的智慧體
error-agent-duplicate-name = 此節點上已有名為「{ $name }」的智慧體；兩個智慧體不能使用不區分大小寫的相同名稱
error-agent-unknown = 沒有 ID 為「{ $id }」的智慧體；已知 ID：{ $known }
error-agent-busy = 智慧體「{ $id }」有正在執行的智慧體工作階段：{ $sessions }；請先停止這些工作階段
error-agent-unknown-type = 節點無法識別智慧體類型「{ $type }」；請更新該節點上的 lptr
error-agent-invalid-params = 智慧體參數違反規則：{ $detail }
error-agent-registry-invalid = 無法解析智慧體登錄檔：{ $detail }；請修復該檔案或將它移到其他位置
usage-agent-id = 智慧體 ID「{ $id }」無效；請使用 1 至 64 個小寫字母、數字和連字號，開頭和結尾不能是連字號
usage-agent-custom-exec = custom 智慧體需要 --exec <path>
usage-agent-exec-absolute = --exec 路徑「{ $path }」不是絕對路徑；請提供完整路徑
usage-agent-foreign-field = 類型 { $type } 不接受 --{ $flag }；其欄位為：{ $flags }
usage-agent-select = 「{ $value }」不是 --{ $flag } 的值；請使用下列值之一：{ $values }
usage-agent-env-form = 「{ $value }」的格式不是 KEY=VALUE；KEY 以字母或「_」開頭，並且只能包含字母、數字和「_」
usage-agent-env-repeat = 環境變數鍵 { $key } 指定了兩次
usage-agent-set-no-field = agent set 至少需要一個要變更的欄位
usage-agent-pi-model-needed = Pi 提供者需要模型；請指定 --pi-model <pattern>
usage-agent-size = 智慧體項目無法放入一個傳輸訊框內文；請減少引數和環境變數值，或縮短其長度

# -- Agent sessions --
msg-agent-session-help = 啟動、連線、列出和停止節點的智慧體工作階段。
msg-agent-session-new-help = 在節點的目錄中啟動智慧體工作階段，並連線到該工作階段。
msg-agent-session-attach-help = 連線到節點的智慧體工作階段。處於 ended 狀態的工作階段會使用其類型的恢復形式重新啟動。
msg-agent-session-list-help = 列出節點的智慧體工作階段。
msg-agent-session-show-help = 顯示節點的一個智慧體工作階段及其處理程序和用戶端。
msg-agent-session-send-help = 將提示詞寫入智慧體工作階段的輸入，然後傳送 Enter。
msg-agent-session-interrupt-help = 將智慧體類型的中斷鍵傳送到智慧體工作階段。
msg-agent-session-stop-help = 停止節點的智慧體工作階段，並移除其記錄。
msg-agent-session-agent-help = 智慧體 ID。
msg-agent-session-cwd-help = 節點上的絕對工作階段目錄。
msg-agent-session-branch-help = 啟動前要切換到的現有分支。
msg-agent-session-name-help = 工作階段名稱：1 至 64 個字元，不得包含 ':'、'.' 或控制字元，也不得以 '-' 或 '$' 開頭。
msg-agent-session-detached-help = 啟動工作階段並立即返回，不連線到工作階段。
msg-agent-session-selector-help = 工作階段：其名稱，或使用 shell 引號括住的 '$' 及其 ID。
msg-agent-session-attach-selector-help = 工作階段：其名稱；'$' 及其 ID；或與 --agent 一起使用的 '@' 及原生工作階段 ID。
msg-agent-session-all-help = 新增節點上智慧體儲存中的 saved 工作階段。
msg-agent-session-detach-keys-help = docker 格式的中斷連線按鍵序列，或 none。
msg-agent-session-prompt-help = 含換行字元的提示詞會以貼上形式輸入。請在 '--' 之後寫以 '-' 開頭的提示詞。例如：lptr agent session send task-1 -- "-v is a flag"。
msg-agent-session-stdin-help = 從標準輸入讀取完整提示詞，並以貼上形式傳送。
msg-agent-session-list-agent-help = 僅保留此智慧體的工作階段。
msg-file-agent-help = 在節點的一個資料夾中啟動智慧體工作階段。路徑不存在或路徑是檔案時，會在工作階段建立前失敗。
msg-file-agent-directory-help = 節點上的資料夾：[<point>:]<directory>。指向資料夾的連結會被跟隨。
header-branch = 分支
header-native = 原生
state-ended = ended
state-saved = saved
label-agent = 智慧體
label-branch = 分支
label-duration = 持續時間
label-holder-session = 持有處理程序工作階段
label-native-id = 原生 ID
msg-agent-session-started = { $name }
msg-agent-session-sent =
    { $bytes ->
        [one] 已傳送 { $bytes } 位元組
       *[other] 已傳送 { $bytes } 位元組
    }
msg-agent-session-interrupted = 已傳送中斷鍵
msg-agent-session-stopped-signal = 智慧體因訊號 { $signal } 而結束
msg-agent-session-stopped-code = 智慧體自行結束，結束代碼為 { $code }
msg-agent-session-stopped-running = 工作階段已關閉，智慧體仍以處理程序 { $pid } 執行
msg-agent-session-stopped-ended = 處於 ended 狀態的工作階段記錄已移除
msg-agent-session-resumed = 工作階段 { $name } 已使用其類型的恢復形式重新啟動
msg-agent-attach-hint = 已連線到智慧體工作階段 { $name }。按 { $keys } 可中斷連線。
msg-agent-attach-hint-off = 已連線到智慧體工作階段 { $name }。中斷連線按鍵已關閉。
msg-agent-session-detached = 已與智慧體工作階段 { $name } 中斷連線
msg-agent-session-ended-code = 智慧體工作階段已結束：智慧體結束，結束代碼為 { $code }
msg-agent-session-ended-signal = 智慧體工作階段已結束：智慧體因訊號 { $signal } 而結束
msg-agent-session-ended-early = 工作階段 { $name } 的智慧體在連線前已結束；請使用以下命令讀取其結束狀態：lptr agent session show { $args }
msg-agent-session-ended-early-resume = 工作階段 { $name } 的智慧體在連線前已結束；請使用以下命令讀取其結束狀態：lptr agent session show { $args }；請使用以下命令重新啟動該智慧體：lptr agent session attach { $args }
msg-agent-session-closed = 智慧體工作階段 { $name } 已停止
msg-agent-session-list-empty = 目標節點上沒有智慧體工作階段；請使用以下命令啟動：lptr agent session new
msg-agent-session-list-empty-here = 此節點上沒有智慧體工作階段；請使用以下命令啟動：lptr agent session new
msg-agent-holder-needs-restart = 目標節點的工作階段持有處理程序正在執行其他版本。請重新啟動持有處理程序以使用智慧體工作階段。
msg-agent-holder-needs-restart-here = 此節點的工作階段持有處理程序正在執行其他版本。請重新啟動持有處理程序以使用智慧體工作階段。
msg-agent-store-warning = 無法讀取智慧體 { $agent } 的 saved 工作階段：{ $detail }
msg-agent-saved-left-out =
    { $count ->
        [one] 清單省略了智慧體 { $agent } 的 { $count } 個較舊 saved 工作階段；請使用以下命令連線：lptr agent session attach '@<native-id>' --agent { $agent }
       *[other] 清單省略了智慧體 { $agent } 的 { $count } 個較舊 saved 工作階段；請使用以下命令連線其中一個：lptr agent session attach '@<native-id>' --agent { $agent }
    }
error-agent-unavailable = 智慧體的可執行檔無法執行：{ $detail }；請使用以下命令檢查：lptr agent show
error-agent-not-a-terminal = 此命令的輸入和輸出需要終端機。請使用 `agent session new -d` 啟動不帶終端機的工作階段。
error-agent-holder-version = 目標節點的工作階段持有處理程序正在執行不支援智慧體工作階段的版本。請重新啟動持有處理程序以啟動智慧體工作階段。
error-agent-holder-lost = 目標節點的工作階段持有處理程序已結束，其智慧體工作階段也隨之結束；請使用以下命令重新啟動處於 ended 狀態的工作階段：lptr agent session attach
error-agent-input-stalled = 智慧體 5 秒內未接收輸入；之前的輸入會保留在智慧體中
error-agent-session-ended = 此工作階段的智慧體已結束；請使用以下命令重新啟動：lptr agent session attach
error-agent-no-resume-form = custom 智慧體沒有恢復形式，因此無法重新啟動其工作階段；請使用以下命令啟動新工作階段：lptr agent session new
error-agent-native-id-unknown = 此工作階段的原生工作階段 ID 未知，因此無法重新啟動；請使用以下命令啟動新工作階段：lptr agent session new
error-agent-not-a-git-tree = 工作階段目錄不是 git 工作樹，因此 --branch 不適用
error-agent-tree-dirty = 工作階段目錄中的已追蹤檔案有變更；請在使用 --branch 前 commit 或 stash 這些變更
error-agent-branch-not-found = 分支不存在；現有分支：{ $detail }
error-agent-checkout-failed = git checkout 失敗：{ $detail }
error-agent-checkout-timeout = git checkout 超過 60 秒的限制，服務已將其停止。工作階段目錄可能處於兩個分支之間；請使用以下命令檢查：git status
error-agent-branch-name = 不接受以 '-' 開頭的分支名稱
error-agent-git-unavailable = 目標節點上服務的搜尋路徑中沒有 git
error-agent-session-not-found = 目標節點上沒有該名稱或 ID 的智慧體工作階段。對於 ID，請使用 shell 引號括住 '$' 及 ID。例如：'$3fa9c01b'。
error-agent-name-in-use = 目標節點上已存在該名稱的工作階段；智慧體工作階段和終端機工作階段共用同一名稱空間
usage-agent-session-cwd-absolute = --cwd 路徑「{ $path }」不是絕對路徑；請提供節點上的完整路徑
usage-agent-session-native-agent = @<native-id> 形式的工作階段需要 --agent <agent>
usage-agent-session-watch-point = agent session list --watch 僅追蹤此節點的工作階段。請在不指定節點且不使用 --network 的情況下執行。
usage-agent-session-watch-all = agent session list --watch 不追蹤智慧體儲存中的 saved 工作階段。請在不使用 --all 的情況下執行。
usage-agent-session-prompt-both = 請將提示詞作為引數提供，或透過 --stdin 提供，不得同時使用兩種方式
usage-agent-session-prompt-none = 請將提示詞作為引數提供，或透過 --stdin 提供
usage-agent-session-prompt-too-large = 提示詞包含 { $bytes } 位元組；限制為 1000000 位元組
service-unit-written = 已寫入單元檔案：{ $path }
service-unit-rewritten = 已重寫單元檔案：{ $path }；服務將從新路徑重新啟動
service-plist-rewritten = 已重寫 plist：{ $path }；服務將從新路徑重新啟動
service-linger-refused = 警告：主機拒絕留駐；服務將在最後一次登出時停止，直到執行此命令：loginctl enable-linger { $user }
service-uninstalled = 已移除單元檔案：{ $path }；資料目錄會保留
service-manager-started = 已啟用並啟動 { $name }
service-manager-stopped = 已停止並停用 { $name }；重新開機後仍會保持停止
service-manager-restarted = 已重新啟動 { $name }
service-manager-line = 服務管理器：{ $kind }，{ $fields }
service-manager-unknown = 服務管理器：未知（{ $reason }）
service-manager-not-installed = 未安裝
service-manager-installed = 已安裝
service-manager-enabled = 已啟用
service-manager-disabled = 已停用
service-manager-pid = pid { $pid }
service-manager-restarts = 重新啟動次數 { $count }
service-manager-last-exit = 上次結束代碼 { $code }
service-manager-last-signal = 上次結束訊號 { $signal }
service-binary-line = 二進位檔案：{ $path }，磁碟上的版本 { $disk }，正在執行的版本 { $running }
service-binary-missing-line = binary: { $path } 不存在，正在執行的組建為 { $running }
service-value-unknown = 未知
service-holder-line = holder: { $build }
msg-service-upgrade-help = 將已安裝的服務及其工作階段持有處理程序切換到單元指定路徑上的組建。所有工作階段都會繼續執行。
msg-service-upgrade-json-help = 以 JSON 格式輸出結果。
msg-service-upgrade-not-installed = 未安裝服務；未做任何變更。若要安裝服務，請執行：lptr service install
msg-service-upgrade-outside-manager = 有服務在服務管理器之外執行；不會啟動第二個服務，未做任何變更
msg-service-upgrade-other-binary = 單元指定的 { $path } 不是此程式；未做任何變更
msg-service-upgrade-current = 組建 { $build } 已是目前的組建；未做任何變更
msg-service-upgraded =
    { $count ->
       *[other] 服務已從 { $before } 切換到 { $after }；{ $count } 個工作階段繼續執行
    }
error-service-socket-not-started = { $error }；停止後啟動 lptr-holder.socket 也失敗了：{ $start }
error-service-upgrade-count-unknown = 無法確定工作階段數量：{ $cause }
error-service-upgrade-sessions-open =
    { $count ->
       *[other] 此節點上有 { $count } 個開啟的工作階段，此次升級會結束這些工作階段；未做任何變更
    }
service-count-doubt-other-process = 回應的處理程序不是單元的主要處理程序
service-count-doubt-no-credential = 系統沒有指明連線到服務的處理程序
service-count-doubt-no-answer = 服務沒有提供可用的回應
service-count-doubt-holder-lock = 有工作階段持有處理程序正在執行，但沒有服務回應
service-count-doubt-holder-state = 服務無法列出其工作階段持有處理程序中的工作階段
msg-completions-help = 輸出 命令殼層的自動完成指令碼。之後可用 Tab 鍵自動完成 lptr 的命令、子命令和選項。
msg-completions-shell-help = 指令碼所用的命令殼層。
msg-service-other-build-notice = notice: 服務執行組建 { $service }，此 lptr 的組建為 { $client }。若要將服務切換到此組建，請執行：lptr service upgrade
service-manual-setup = { $reason }；下面是用於手動設定的單元檔案文字
error-service-no-runtime-dir = XDG_RUNTIME_DIR 未設定；無法從此工作階段存取使用者服務管理器
error-service-no-user-manager = 此主機上沒有 systemd 使用者管理器（{ $condition }）
service-condition-no-systemctl = PATH 中沒有 systemctl
service-condition-manager-state = systemctl --user is-system-running 回答「{ $state }」
error-service-foreground = 有服務在服務管理器之外執行；請先停止該服務，然後再次執行命令
error-service-not-installed = 服務未安裝；請執行：lptr service install
error-service-manager-failed = { $tool } 結束，代碼為 { $code }
error-service-manager-failed-detail = { $tool } 結束，代碼為 { $code }：{ $detail }
error-service-manager-unsupported = 尚不支援此平台的服務管理器；請執行：lptr service run
error-service-bootout-past-bound = launchctl bootout 後 { $secs } 秒，launchd 仍保留該代理程式；launchd 回報的狀態為 { $state }
error-service-start-silent = 服務啟動後 { $secs } 秒內沒有回應；服務管理器回報的狀態為 { $state }；請查看：lptr service status
error-service-sessions-open =
    { $count ->
        [one] 此節點上有一個開啟的工作階段，此命令會結束該工作階段；請加入 --force 後再次執行
       *[other] 此節點上有 { $count } 個開啟的工作階段，此命令會結束這些工作階段；請加入 --force 後再次執行
    }
service-force-help = 結束此節點上開啟的工作階段 (Linux)。
service-force-help-reinstall = 安裝作業結束工作階段持有處理程序時，結束此節點上開啟的工作階段 (Linux)。
service-help-example = 範例：{ $command }。
service-run-about = 在前景啟動服務。
service-run-log-level-help = 本次執行的日誌層級：info、debug 或 trace。RUST_LOG 會覆寫該層級；service.toml 中的 log_level 鍵為預設值。
service-run-log-level-unknown = 未知的日誌層級「{ $value }」；請使用 info、debug 或 trace
service-logs-about = 從系統日誌中讀取服務日誌。
service-logs-lines-help = 顯示最後 N 行（預設 100 行）。
service-logs-follow-help = 繼續讀取新行。
service-logs-since-help = 顯示一段時間（10m、2h、1d）或時間戳記（YYYY-MM-DD、YYYY-MM-DD HH:MM、YYYY-MM-DD HH:MM:SS）之後的行。
service-logs-since-invalid = 「{ $value }」不是一段時間（<N>m、<N>h、<N>d）或時間戳記（YYYY-MM-DD、YYYY-MM-DD HH:MM、YYYY-MM-DD HH:MM:SS）
service-logs-json-help = 每行輸出一個 JSON 物件。
error-service-sessions-unknown = 工作階段數量未知：服務在 { $secs } 秒內未提供數量，或工作階段持有處理程序在沒有服務的情況下執行；此命令可能會結束開啟的工作階段；請加入 --force 後再次執行
error-service-no-home = HOME 未設定；單元資料夾未知
error-service-io-run-tool = 無法執行 { $tool }：{ $error }
error-service-io-binary-path = 無法讀取正在執行的二進位檔案路徑：{ $error }
error-service-io-create-folder = 無法建立 { $path }：{ $error }
error-service-io-write-file = 無法寫入 { $path }：{ $error }
error-service-io-remove-file = 無法移除 { $path }：{ $error }
error-service-tool-missing = PATH 中沒有 { $tool }；服務日誌透過該工具讀取
error-service-busy = 服務未接受連線。請使用以下命令重新啟動：lptr service run

# The management of an EasyTier network
usage-network-duplicate-peer = 對方 URL { $url } 出現兩次
error-network-type-exists = 此節點已有一個 { $type } 網路。每個節點只能有一個此類型的網路。
error-network-type-unsupported = 網路 { $name } 是 Tailcat 網路，無法透過此網路建立連結。請透過 Local、Tailscale 或 EasyTier 連結節點。
usage-network-relay = 中繼值「{ $value }」既不是 "public"，也不是 DNS 名稱
msg-network-add-tailcat-help = 新增 Tailcat 網路。它不需要帳戶或控制伺服器。
msg-network-add-relay-help = 中繼來源："public" 表示使用 Tailscale 的免費中繼伺服器，也可以指定自有中繼伺服器的 DNS 名稱。預設值為 "public"。
msg-network-tailcat-notice =
    notice: 此網路使用 Tailscale 的免費中繼伺服器（tailcat.dev）。
      這些伺服器會限制資料速率，且不保證持續可用。Tailscale 可以隨時終止存取。
      中繼伺服器可以看到各節點的隧道密鑰、網路位址和通訊時間。
      它無法讀取你的資料：LoopTier 對所有資料進行端對端加密。
      使用自有中繼伺服器：lptr network set <name> --relay <host>
label-cause = 原因
label-tunnel-address = 隧道位址
label-relay = 中繼
label-relay-region = 中繼區域
msg-network-state = 「{ $name }」：{ $state }
msg-network-restarted = 已重新啟動「{ $name }」（{ $state }）
msg-network-sessions-closed = 已關閉的工作階段數：{ $count }
error-network-stopped = 網路「{ $name }」處於 stopped 狀態。請執行 `lptr network up { $name }` 以啟動該網路。
msg-network-up-help = 啟動處於 stopped 狀態的網路設定檔執行個體。
msg-network-down-help = 停止網路設定檔的執行個體，並讓它維持 stopped 狀態。該網路上的工作階段將結束。
msg-network-reconnect-help = 重新啟動網路設定檔的執行個體。該網路上的工作階段將結束。
msg-network-add-peer-help = 用於撥號的對方 URL。若要加入更多對方，請重複使用此選項。若未指定對方，此設定檔會成為網路中的第一個節點。
msg-network-set-help = 變更網路設定檔的欄位。正在執行的執行個體會重新啟動，其工作階段會結束。
msg-network-set-name-help = 設定檔的新顯示名稱。
msg-network-set-secret-help = 從 stdin 讀取新的網路密鑰。
msg-network-set-peer-help = 新清單中的一個對方 URL。若要加入更多對方，請重複使用此選項。新清單會取代已儲存的清單。
msg-network-set-address-help = 新的虛擬位址："auto" 或 CIDR。
msg-network-remove-help = 移除網路設定檔及其執行個體、狀態資料夾和路由記錄。該網路上的工作階段將結束。
usage-network-set-no-field = network set 至少需要一個欄位：--name、--secret-stdin、--peer、--address 或 --hostname
msg-network-changed = 已變更：{ $fields }
msg-network-peer-url = 對方：{ $url }
msg-network-peer-status = 對方：{ $url }（{ $status }）
msg-network-peer-cause = 對方：{ $url }（{ $status }：{ $cause }）
label-enabled = 已啟用
header-path = 路徑

# The login and the management of a Tailscale network
label-login-url = 登入 URL
label-control = 控制
label-health = 健康狀態
label-control-server = 控制伺服器
msg-network-login-help = 登入 Tailscale 網路的節點。此命令會輸出登入 URL，並等待節點加入網路。
msg-network-logout-help = 登出 Tailscale 網路的節點。控制伺服器會使節點金鑰過期。該網路上的工作階段將結束。
msg-network-login-key-help = 從 stdin 讀取驗證金鑰。節點無需瀏覽器即可加入網路。
msg-network-login-timeout-help = 最長等待時間（秒）。預設值為 0：不限制時間。逾時後，登入作業仍會繼續。
msg-network-login-url = 請在此處登入：{ $url }
msg-network-login-state = "{ $name }": { $state }
msg-network-login-done = joined "{ $name }" ({ $state }): { $ips }
msg-network-login-joined = 網路 "{ $name }" 處於 joined 狀態；未做任何變更。若要重新登入，請執行 `lptr network logout { $name }`，然後執行 `lptr network login { $name }`。
msg-network-login-hint = 請執行 `lptr network login { $name }` 以登入。
msg-network-logout-done = 已登出 "{ $name }" ({ $state })
msg-network-logout-key-stays = 機器 { $hostname } 仍以有效金鑰保留在控制伺服器上。管理員可以在該處移除它。
msg-network-identity-changed = 節點身分已變更：控制伺服器上已有新的機器；舊機器會保持過期狀態，直到管理員移除它
error-login-failed = 登入失敗：{ $detail }
error-login-timeout = 登入未在 { $secs } 秒內結束。登入作業仍在繼續。請執行 `lptr network show { $name }` 以讀取登入 URL。
error-logout-failed = 登出失敗：{ $detail }。節點金鑰在控制伺服器上仍然有效。
error-needs-auth = 網路 "{ $name }" 處於 { $state } 狀態。請執行 `lptr network login { $name }` 以登入。
error-control-server-change = 無法變更網路的控制伺服器。請執行 `lptr network logout`，然後執行 `lptr network login`；或執行 `lptr network remove`，然後執行 `lptr network add`。
msg-network-set-hostname-help = Tailscale 節點的新主機名稱。節點會在執行時套用該名稱，且其工作階段會繼續。
msg-network-set-relay-help = Tailcat 網路的新中繼來源："public" 表示使用 Tailscale 的免費中繼伺服器，也可以指定自有中繼伺服器的 DNS 名稱。隧道服務端將重新啟動。
msg-network-relay-changed =
    warning: 此網路的連線令牌已變更。僅持有舊連線令牌的節點將沒有 Tailcat 連線路徑。
      每個已連結的節點都需要使用相同的中繼來源。在此之前，各節點會拒絕對方的提議，原因為 "relay_differs"。
error-join-failed-relay-saved =
    加入失敗: { $detail }。新的中繼來源已儲存，下次啟動時將使用它。
    { msg-network-relay-changed }
