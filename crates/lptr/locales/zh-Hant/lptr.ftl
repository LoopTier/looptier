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
error-identity-v1 = 身分採用已停用的版本 1 格式。請將以下三個項目移到其他位置，然後重新啟動服務: { $identity }, { $trust }, { $paths }。網路設定檔會保留原位。移動後，請重新配對裝置。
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
error-no-link = 目標節點尚未配對。請先執行 `lptr control request <point>`。
error-prefix-empty = 節點引數為空
error-prefix-too-long = 節點引數太長（{ $len } 個字元，上限為 { $max }）
error-prefix-too-short = 節點前置字串太短（{ $len } 個字元，下限為 { $min }）
error-prefix-not-base32 = 節點引數包含 base32 字母表以外的字元
error-already-pending = 已有一個配對請求正在等待中
error-link-exists = 目標已配對
error-cooldown-active = 冷卻時間仍在進行: 距離下次嘗試還剩 { $remaining } 秒
error-request-not-found = 找不到請求: { $id }
error-wrong-state = 請求 { $id } 目前狀態為 { $state }，預期狀態為 { $expected }
error-wrong-pick = 驗證時選擇錯誤。配對未完成。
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
msg-no-control-links = 沒有已配對的節點
msg-no-grant-requests = 沒有待處理的請求
status-online = 上線
status-offline = 離線
msg-link-complete = 已與 { $peer } 配對
msg-link-failed = 配對失敗: { $detail }
msg-point-removed = 節點已移除
msg-pick-prompt = 請選擇 1、2 或 3:
msg-link-denied-or-failed = 目標拒絕了請求，或驗證失敗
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
status-links-line = links: { $control } control, { $grant } grant, { $online } online
status-discovery-line = 探索: 正在廣播 { $adv }
service-status-stopped = 服務: 已停止。請執行: lptr service run
service-status-not-responding = 服務: 無回應
msg-wrong-pick = 選擇錯誤: 配對未完成
msg-request-ended = 請求 { $id } { $state }

# -- Client connector errors --
error-no-service = 沒有服務正在執行。請執行: lptr service run
error-service-no-reply = 服務在 { $secs } 秒內沒有回應。請重新執行: lptr service run
error-lost-connection = 與服務的連線已中斷
error-protocol = 通訊協定錯誤: { $detail }
error-invalid-pick-number = 選擇編號無效

error-wire-responder-exited = 配對回應方在交換完成前已退出
error-expected-input = 預期收到選擇輸入訊息
msg-link-cancelled = 配對請求已取消
msg-link-cancelled-by-requester = 請求方取消了配對請求

error-peer-rejected = 對方拒絕了連線。對方可能已移除這個裝置。請執行 `lptr point remove <point>`，然後傳送新的 `lptr control request`。
error-dial-failed = 連線失敗: { $detail }
error-dial-walk-timeout = 沒有候選位址在 { $secs } 秒內回應
msg-discovery-no-point = 附近沒有節點
msg-discovery-points-nearby = 附近有 { $count } 個節點

# -- Grant list, show, and revoke (English text until the translation pass) --
msg-no-grants = no grants
header-granted = GRANTED
error-no-grant = no grant exists for that point
msg-grant-revoked = the grant of { $peer } ({ $name }) is removed
msg-grant-revoke-counts = sessions closed: { $sessions }, processes ended: { $processes }
label-granted = Granted
label-status = Status
label-address = Address
label-network = Network
label-processes = Processes
msg-point-removed-hint = to link the point again, run `lptr control request <point>` or `lptr grant add <point>`

# -- Control list (English text until the translation pass) --
header-since = SINCE

# -- Point discover and status counts (English text until the translation pass) --
header-link = LINK
link-none = -
link-control = control
link-grant = grant
link-both = both
status-requests-line = requests: { $pending } pending
status-sessions-line = sessions: { $sessions }
status-processes-line = processes: { $processes }
