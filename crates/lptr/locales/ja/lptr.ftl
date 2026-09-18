# Japanese catalog for LoopTier CLI. Mirrors en/lptr.ftl key for key.

# -- Field labels --
label-point-id = ポイント ID
label-name = 名前
label-public-key = 公開鍵
label-key-residency = 鍵の常駐先
label-can-control = 制御可能
label-can-be-controlled = 制御される
label-capabilities = 機能
bool-yes = はい
bool-no = いいえ
capabilities-none = なし
residency-software = ソフトウェア
residency-secure-enclave = Secure Enclave

# -- Error prefix --
error-prefix = エラー

# -- Daemon and identity errors --
error-trust-store = 信頼ストアエラー: { $detail }
error-lock-held = このデータディレクトリでは、別のサービスインスタンスが既に実行中です
error-io = { $context }: { $detail }
error-corrupt-identity = ID ファイルが破損しています: { $path }: { $detail }
error-missing-key-with-trust = 鍵ファイルが見つかりません: { $path }。信頼ファイルが存在するため、サービスは新しい ID を作成しません。鍵ファイルを復元するか、信頼ファイルを削除してやり直してください。
error-loose-permissions = 鍵ファイル { $path } のモードは { $mode } です。グループとその他のアクセス権を削除してください。実行: chmod go= { $path }
error-loose-dir-permissions = ID ディレクトリ { $path } のモードは { $mode } です。グループとその他のアクセス権を削除してください。実行: chmod go= { $path }
error-identity-exists = ID ファイルは既に存在します: { $path }
error-identity-v1 = ID は廃止されたバージョン 1 の形式です。次の 3 項目を別の場所に移動してから、サービスを再度開始してください: { $identity }, { $trust }, { $paths }。ネットワークのプロファイルは残ります。移動後にデバイスを再度ペアリングしてください。
error-identity-signer-unavailable = ID ファイル { $path } は署名者 "{ $signer }" を指定しています。この ID を使うには、作成したプログラムが必要です。サービスは新しい ID を作成しません。

# -- Informational messages --
error-no-data-dir = データディレクトリを特定できません
error-unexpected-reply = 予期しない応答
error-accept = 接続の受け入れでエラーが発生しました: { $detail }
warn-discovery-unavailable = { $detail }。今回の実行では検出機能を利用できません。サービスは検出機能なしで続行します

# -- Discovery output --
header-point = ポイント
header-address = アドレス
header-port = ポート
msg-no-points-found = ポイントが見つかりません

# -- Ping output --
msg-ping-reply = 応答
msg-ping-timeout = タイムアウト
msg-ping-summary = 送信: { $sent } 件、受信: { $received } 件
msg-ping-rtt-label = rtt
msg-ping-no-answer = 相手から応答がありませんでした

# -- Paths output --
header-network = ネットワーク
header-latency = レイテンシ
msg-no-paths = パスがありません

# -- IPC errors --
error-no-link = 対象のポイントはペアリングされていません。先に `lptr control request <point>` を実行してください。
error-prefix-empty = ポイント引数が空です
error-prefix-too-long = ポイント引数が長すぎます（{ $len } 文字、上限は { $max }）
error-prefix-too-short = ポイントのプレフィックスが短すぎます（{ $len } 文字、下限は { $min }）
error-prefix-not-base32 = ポイント引数に base32 アルファベット以外の文字が含まれています
error-already-pending = ペアリングリクエストは既に保留中です
error-link-exists = 対象は既にペアリング済みです
error-cooldown-active = クールダウン中です: 次の試行まで残り { $remaining } 秒
error-request-not-found = リクエストが見つかりません: { $id }
error-wrong-state = リクエスト { $id } の状態は { $state } です（期待される状態: { $expected }）
error-wrong-pick = 検証時の選択が誤っています。ペアリングは完了しませんでした。
error-verification-timeout = 検証時間の期限が切れました
error-peer-binding-mismatch = 相手の ID が対象と一致しません
error-target-not-found = 検出結果に「{ $prefix }」に一致する対象が見つかりません
error-version-mismatch = バージョンが一致しません: クライアント v{ $client_v }、サーバー v{ $server_v }。アップグレード後にサービスを再起動してください。
error-unknown-command = 不明なコマンド「{ $cmd }」。サービスが古いバージョンの可能性があります。アップグレード後に再起動してください。

# -- Transport errors --
error-transport = トランスポートエラー: { $detail }
error-transport-daemon-unavailable = DNS-SD デーモンが利用できません: { $detail }
error-transport-registration-failed = DNS-SD の登録に失敗しました: { $detail }
error-transport-browse-failed = DNS-SD のブラウズに失敗しました: { $detail }
error-transport-all-unreachable = 相手のすべてのアドレスに到達できません
error-transport-bind-failed = ポート { $port } へのバインドに失敗しました: { $detail }
error-transport-bind-failed-no-port = バインドに失敗しました: { $detail }
error-transport-unknown-network = 不明なネットワーク「{ $detail }」。現在「local」のみ利用できます

# -- Link messages --
msg-overlay-peer-id = 相手: { $peer }
msg-verification-emoji = { $emoji } - { $secs } 秒
header-status = ステータス
header-last-seen = 最終確認
msg-no-control-links = ペアリング済みのポイントはありません
msg-no-grant-requests = 保留中のリクエストはありません
status-online = オンライン
status-offline = オフライン
msg-link-complete = { $peer } とペアリングしました
msg-link-failed = ペアリングに失敗しました: { $detail }
msg-point-removed = ポイントを削除しました
msg-pick-prompt = 1、2、3 のいずれかを選択してください:
msg-link-denied-or-failed = 対象がリクエストを拒否したか、検証に失敗しました
msg-handshake-rejections-one = 直前の1秒間に1件のハンドシェイクが拒否されました
msg-handshake-rejections = 直前の1秒間に { $count } 件のハンドシェイクが拒否されました
error-ping-connection-failed = 相手への接続に失敗しました

# -- Internal error codes --
error-internal = 内部エラー: { $detail }
error-handshake = ハンドシェイクエラー: { $detail }
error-invalid-params = コマンドパラメータが無効です

# -- Network output --
header-type = タイプ
header-state = 状態
header-peer-name = 名前
header-presence = プレゼンス
label-state = 状態
label-type = 種類
label-interface-type = インターフェースの種類
label-interface-name = インターフェース名
label-local-ip = ローカル IP
label-discovery = 検出
label-permission = アクセス権
label-settings-path = 設定
label-ips = IP
label-tailnet = テールネット
label-auth-state = 認証状態
label-virtual-ip = 仮想 IP
label-hostname = ホスト名
label-network-name = ネットワーク名
label-version = バージョン
msg-network-peers-title = ネットワークの相手
msg-no-network-peers = ネットワーク上に相手がいません
msg-network-added = 「{ $name }」を追加しました（{ $state }）
error-unknown-network-name = 不明なネットワーク「{ $name }」。既知のプロファイル: { $known }
error-peers-local = `network peers` は local には適用されません。代わりに `point discover` を使用してください。
error-secret-empty = シークレットが空です。標準入力にパイプしてください
error-duplicate-name = 「{ $name }」という名前のプロファイルは既に存在します
error-join-failed = 参加に失敗しました: { $detail }

# -- SAS emoji names (64 entries, protocol v1) --
emoji-00 = 犬
emoji-01 = 猫
emoji-02 = ライオン
emoji-03 = 馬
emoji-04 = ユニコーン
emoji-05 = ブタ
emoji-06 = ゾウ
emoji-07 = うさぎ
emoji-08 = パンダ
emoji-09 = ニワトリ
emoji-10 = ペンギン
emoji-11 = 亀
emoji-12 = 魚
emoji-13 = たこ
emoji-14 = ちょうちょ
emoji-15 = 花
emoji-16 = 木
emoji-17 = サボテン
emoji-18 = きのこ
emoji-19 = 地球
emoji-20 = 月
emoji-21 = 雲
emoji-22 = 炎
emoji-23 = バナナ
emoji-24 = リンゴ
emoji-25 = いちご
emoji-26 = とうもろこし
emoji-27 = ピザ
emoji-28 = ケーキ
emoji-29 = ハート
emoji-30 = スマイル
emoji-31 = ロボット
emoji-32 = 帽子
emoji-33 = めがね
emoji-34 = スパナ
emoji-35 = サンタ
emoji-36 = いいね
emoji-37 = 傘
emoji-38 = 砂時計
emoji-39 = 時計
emoji-40 = ギフト
emoji-41 = 電球
emoji-42 = 本
emoji-43 = 鉛筆
emoji-44 = クリップ
emoji-45 = はさみ
emoji-46 = 錠前
emoji-47 = 鍵
emoji-48 = 金槌
emoji-49 = 電話機
emoji-50 = 旗
emoji-51 = 電車
emoji-52 = 自転車
emoji-53 = 飛行機
emoji-54 = ロケット
emoji-55 = トロフィー
emoji-56 = ボール
emoji-57 = ギター
emoji-58 = トランペット
emoji-59 = ベル
emoji-60 = いかり
emoji-61 = ヘッドホン
emoji-62 = フォルダー
emoji-63 = ピン

# -- Status screen --
status-service-line = サービス: { $state }（v{ $version }、稼働時間 { $uptime } 秒）
status-links-line = links: { $control } control, { $grant } grant, { $online } online
status-discovery-line = 検出: 公開中 { $adv }
service-status-stopped = サービス: 停止中。実行: lptr service run
service-status-not-responding = サービス: 応答なし
msg-wrong-pick = 選択の誤り: ペアリングは完了しませんでした
msg-request-ended = リクエスト { $id } { $state }

# -- Client connector errors --
error-no-service = サービスが実行されていません。実行: lptr service run
error-service-no-reply = サービスは { $secs } 秒以内に応答しませんでした。再実行: lptr service run
error-lost-connection = サービスへの接続が失われました
error-protocol = プロトコルエラー: { $detail }
error-invalid-pick-number = 選択番号が無効です

error-wire-responder-exited = ペアリングのレスポンダーが、交換の完了前に終了しました
error-expected-input = 選択の入力メッセージを期待していました
msg-link-cancelled = ペアリングリクエストはキャンセルされました
msg-link-cancelled-by-requester = リクエスト元がペアリングリクエストをキャンセルしました

error-peer-rejected = 相手が接続を拒否しました。相手がこのデバイスを削除した可能性があります。`lptr point remove <point>` を実行してから、新しい `lptr control request` を送信してください。
error-dial-failed = 接続に失敗しました: { $detail }
error-dial-walk-timeout = { $secs } 秒以内に応答した候補はありませんでした
msg-discovery-no-point = 近くにポイントはありません
msg-discovery-points-nearby = { $count } 個のポイントが近くにあります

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
