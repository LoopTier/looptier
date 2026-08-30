# Traditional Chinese (Taiwan) catalog for LoopTier CLI. Mirrors en/lptr.ftl key for key.

# -- Field labels --
label-point-id = 節點 ID
label-name = 名稱
label-public-key = 公開金鑰
label-can-control = 可控制
label-can-be-controlled = 可被控制
label-capabilities = 功能
bool-yes = 是
bool-no = 否
capabilities-none = 無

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
error-no-identity = 沒有身分。請執行 `lptr service run` 來建立一個。

# -- Informational messages --
msg-service-started = 服務已啟動: { $id }（{ $name }）
service-ready = 服務就緒: { $id }，連接埠 { $port }
error-no-data-dir = 無法判斷資料目錄
error-service = 服務錯誤: { $detail }
error-unexpected-reply = 未預期的回應
error-create-runtime = 建立非同步執行環境: { $detail }
error-signal-handler = 訊號處理常式: { $detail }
error-accept = 接受連線時發生錯誤: { $detail }
warn-registration-unavailable = { $detail }；服務將在背景中重試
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

# -- Paths output --
header-network = 網路
header-latency = 延遲
msg-no-paths = 沒有路徑

# -- IPC errors --
error-not-paired = 目標節點尚未配對。請先執行 `lptr pair request <point>`。
error-prefix-empty = 節點引數為空
error-prefix-too-long = 節點引數太長（{ $len } 個字元，上限為 { $max }）
error-prefix-too-short = 節點前置字串太短（{ $len } 個字元，下限為 { $min }）
error-prefix-not-base32 = 節點引數包含 base32 字母表以外的字元
error-already-pending = 已有一個配對請求正在等待中
error-already-paired = 目標已配對
error-cooldown-active = 冷卻時間仍在進行: 距離下次嘗試還剩 { $remaining } 秒
error-request-not-found = 找不到請求: { $id }
error-wrong-state = 請求 { $id } 目前狀態為 { $state }，預期狀態為 { $expected }
error-wrong-pick = 驗證時選擇錯誤。配對未完成。
error-verification-timeout = 驗證時間已過期
error-peer-binding-mismatch = 對方的身分與目標不符
error-peer-rejected-ik = 對方拒絕了連線。對方可能已移除此裝置。請執行 `lptr point remove <point>`，然後傳送新的 `lptr pair request`。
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
error-transport-generic = 傳輸錯誤: { $detail }

# -- Pairing messages --
msg-pair-request-created = 配對請求 { $id } 已傳送至 { $target }（{ $secs } 秒）
msg-verification-emoji = { $emoji } - { $secs } 秒
header-status = 狀態
header-last-seen = 最後上線
msg-no-paired-points = 沒有已配對的節點
msg-no-access-requests = 沒有待處理的請求
status-online = 上線
status-offline = 離線
msg-pair-complete = 已與 { $peer } 配對
msg-pair-failed = 配對失敗: { $detail }
msg-pair-pending = 請求 { $id }: 正在等待目標回應（{ $secs } 秒）
msg-point-removed = 節點已移除
msg-pick-prompt = 請選擇 1、2 或 3:
msg-pair-denied-or-failed = 目標拒絕了請求，或驗證失敗
error-needs-service-ipc = 這個命令需要服務的 IPC 通訊端，但目前尚無法使用
msg-inbound-request-created = 收到來自 { $peer } 的傳入配對請求 { $id }
msg-inbound-expired = 傳入請求 { $id } 已過期（未收到決定）
msg-handshake-rejections-one = 上一秒有 1 次交握遭拒絕
msg-handshake-rejections = 上一秒有 { $count } 次交握遭拒絕
error-ping-connection-failed = 連線至對方失敗

# -- Internal error codes --
error-internal = 內部錯誤: { $detail }
error-no-session = 對方已配對，但沒有作用中的工作階段
error-handshake = 交握錯誤: { $detail }
error-invalid-params = 命令參數無效
error-pair-request-not-implemented = 無法透過 IPC 使用配對請求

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
status-peers-line = 對方: 已配對 { $paired }，上線 { $online }
status-discovery-line = 探索: 正在廣播 { $adv }
service-status-stopped = 服務: 已停止。請執行: lptr service run
service-status-not-responding = 服務: 無回應
msg-wrong-pick = 選擇錯誤: 配對未完成
msg-request-ended = 請求 { $id } { $state }

# -- Client connector errors --
error-no-service = 沒有服務正在執行。請執行: lptr service run
error-lost-connection = 與服務的連線已中斷
error-protocol = 通訊協定錯誤: { $detail }
error-invalid-pick-number = 選擇編號無效
