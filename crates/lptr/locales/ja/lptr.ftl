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
error-identity-v1 = ID は廃止されたバージョン 1 の形式です。次の 3 項目を別の場所に移動してから、サービスを再度開始してください: { $identity }, { $trust }, { $paths }。ネットワークのプロファイルは残ります。移動後にデバイスを再度リンクしてください。
error-identity-signer-unavailable = ID ファイル { $path } は署名者 "{ $signer }" を指定しています。この ID を使うには、作成したプログラムが必要です。サービスは新しい ID を作成しません。

# -- Informational messages --
error-no-data-dir = データディレクトリを特定できません
error-unexpected-reply = 予期しない応答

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
error-no-link = 対象ポイントとのリンクはありません。先に `lptr control request <point>` を実行してください。
error-prefix-empty = ポイント引数が空です
error-prefix-too-long = ポイント引数が長すぎます（{ $len } 文字、上限は { $max }）
error-prefix-too-short = ポイントのプレフィックスが短すぎます（{ $len } 文字、下限は { $min }）
error-prefix-not-base32 = ポイント引数に base32 アルファベット以外の文字が含まれています
error-already-pending = リンクリクエストは既に保留中です
error-link-exists = 対象とのリンクは既に存在します
error-peer-link-exists = { $peer } には既存のリンクがあります。そのポイントで `lptr grant revoke` を実行してから、リクエストを再送信してください。
error-cooldown-active = クールダウン中です: 次の試行まで残り { $remaining } 秒
error-request-not-found = リクエストが見つかりません: { $id }
error-wrong-state = リクエスト { $id } の状態は { $state } です（期待される状態: { $expected }）
error-wrong-pick = 検証時の選択が誤っています。リンクは完了しませんでした。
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
msg-no-control-links = 制御リンクはありません
msg-no-grants = 許可はありません
msg-no-grant-requests = 保留中のリクエストはありません
status-online = オンライン
status-offline = オフライン
msg-link-complete = { $peer } とリンクしました
msg-link-failed = リンクに失敗しました: { $detail }
msg-point-removed = ポイントを削除しました
msg-point-removed-hint = ポイントを再度リンクするには、`lptr control request <point>` または `lptr grant add <point>` を実行してください
msg-pick-prompt = 1、2、3 のいずれかを選択してください:
msg-link-denied-or-failed = 対象がリクエストを拒否したか、検証に失敗しました
error-ping-connection-failed = 相手への接続に失敗しました

# -- Internal error codes --
error-internal = 内部エラー: { $detail }
error-handshake = ハンドシェイクエラー: { $detail }
error-invalid-params = コマンドパラメータが無効です
error-invalid-params-detail = コマンドパラメータが無効です: { $detail }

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
status-links-line = リンク: 制御 { $control }、許可 { $grant }、オンライン { $online }
status-discovery-line = 検出: 公開中 { $adv }
service-status-stopped = サービス: 停止中。実行: lptr service run
service-status-not-responding = サービス: 応答なし
msg-wrong-pick = 選択の誤り: リンクは完了しませんでした
msg-request-ended = リクエスト { $id } { $state }

# -- Client connector errors --
error-no-service = サービスが実行されていません。実行: lptr service run
error-service-no-reply = サービスは { $secs } 秒以内に応答しませんでした。再実行: lptr service run
error-lost-connection = サービスへの接続が失われました
error-protocol = プロトコルエラー: { $detail }
error-invalid-pick-number = 選択番号が無効です

error-wire-responder-exited = リンクのレスポンダーが、交換の完了前に終了しました
error-expected-input = 選択の入力メッセージを期待していました
msg-link-cancelled = リンクリクエストはキャンセルされました
msg-link-cancelled-by-requester = リクエスト元がリンクリクエストをキャンセルしました

error-peer-rejected = 相手が接続を拒否しました。相手がこのデバイスを削除した可能性があります。`lptr point remove <point>` を実行してから、新しい `lptr control request` を送信してください。
error-dial-failed = 接続に失敗しました: { $detail }
error-dial-walk-timeout = { $secs } 秒以内に応答した候補はありませんでした
error-peer-version =
    { $upgrade ->
        [self] 相手のプロトコルバージョンは { $theirs }、このポイントのプロトコルバージョンは { $ours } です。このポイントの lptr をアップグレードしてください。
       *[peer] 相手のプロトコルバージョンは { $theirs }、このポイントのプロトコルバージョンは { $ours } です。相手の lptr をアップグレードしてください。
    }

# -- Link and grant output --
header-link = リンク
header-kind = 種類
header-request-id = ID
header-remaining = 残り
header-since = リンク日時
header-granted = 許可日時
header-processes = プロセス
link-none = -
link-control = 制御
link-grant = 許可
link-both = 両方
kind-control = 制御
kind-grant = 許可
error-no-grant = そのポイントに付与した許可はありません
error-no-provider = 対象ポイントは { $capability } を提供していません
msg-grant-exists = { $peer } は既にこのポイントを制御しています
msg-grant-complete = { $peer } はこのポイントを制御できるようになりました
msg-grant-revoked = { $peer }（{ $name }）への許可を削除しました
msg-grant-revoke-counts = 終了したセッション: { $sessions }、終了したプロセス: { $processes }
label-granted = 許可日時
label-status = 状態
label-address = アドレス
label-network = ネットワーク
label-processes = プロセス
status-requests-line = リクエスト: 保留中 { $pending }
status-sessions-line = セッション: { $sessions }
status-processes-line = プロセス: { $processes }

# -- Removed commands --
usage-removed-use-control = このコマンドは廃止されました。代わりに `control` を使用してください。
usage-removed-use-grant = このコマンドは廃止されました。代わりに `grant` を使用してください。
usage-point-list-removed = `point list` は廃止されました。`control list`、`grant list`、または `point discover` を使用してください。

msg-discovery-no-point = 近くにポイントはありません
msg-discovery-points-nearby = { $count } 個のポイントが近くにあります

# -- The terminal command --
error-cwd-missing = 作業ディレクトリが対象ポイントに存在しません
error-cwd-unreadable = 対象ポイントはその作業ディレクトリを読み取れません
error-spawn-failed = 対象ポイントはコマンドを開始できませんでした
error-session-lost = 対象ポイントへの接続が終了しました
error-exec-no-words = `--` の後にコマンドがありません
error-service-stopped-mid-stream = コマンドの実行中にサービスが停止しました
msg-exec-ended-by-signal = コマンドはシグナル { $number }（{ $name }）で終了しました
msg-exec-stopped = コマンドが停止しました

# -- Terminal sessions --
header-shell = シェル
header-directory = ディレクトリ
header-created = 作成日時
header-attached = 接続数
msg-terminal-list-empty = 対象ポイントで実行中のターミナルセッションはありません
msg-terminal-holder-needs-restart = 対象ポイントのセッション保持プロセスは別のバージョンで実行されています。そのターミナルセッションを使用するには、このプロセスを再起動してください。
error-session-not-found = その名前または ID のターミナルセッションは対象ポイントで実行されていません。ID を指定するには、'$3fa9c01b' のように '$' と ID をシェルの引用符で囲んで入力してください。
error-result-not-found = そのハンドルの結果は対象ポイントで待機していません。結果は一度しか読み取れず、ターミナルセッションの終了時に破棄されます。
error-result-restarted = 対象ポイントのセッション保持プロセスが再起動したため、結果の読み取りが終了しました。結果を読み取るには、コマンドをもう一度実行してください。
error-name-in-use = その名前のターミナルセッションは対象ポイントで既に実行されています
error-shell-invalid = 対象ポイントにそのシェルが存在しないか、実行できません
error-pty-unavailable = 対象ポイントは端末デバイスを開けませんでした
error-resource-exhausted = 対象ポイントはセッション用のプロセスまたはファイル記述子を確保できません
error-size-too-large = ターミナルのサイズが制限外です。列数と行数は 1～10000、セルの合計サイズは最大 16 MiB です
error-holder-version = 対象ポイントのセッション保持プロセスは別のバージョンで実行されています。そのターミナルセッションを使用するには、このプロセスを再起動してください。
error-holder-lost = 対象ポイントのセッション保持プロセスが終了したため、そのターミナルセッションは失われました
error-holder-lock = ポイントのセッション保持プロセスは停止後 5 秒経過してもロックを保持しています。その子プロセスはまだ実行中の可能性があります。後でもう一度停止してください。
error-holder-unavailable = 対象ポイントのセッション保持プロセスを開始できませんでした。原因は対象ポイントのサービスログに記録されています。
error-control-client = 制御クライアントはキーを送信しません
error-not-a-terminal = このコマンドの入力と出力には端末が必要です。端末なしでセッションを開始するには `terminal new -d` を使用してください。
error-detach-keys-invalid = 切断キーシーケンス「{ $keys }」は無効です。ctrl-\,d のようなキーのコンマ区切りリスト、または値 none を使用してください。
error-config-invalid = 設定ファイル { $path } の { $key } に無効な値があります
msg-attach-hint = ターミナルセッション { $name } に接続しました。切断するには { $keys } を押してください。
msg-attach-hint-off = ターミナルセッション { $name } に接続しました。切断キーは無効です。
msg-detach-pending = 切断キー: { $keys } を最後まで入力するか、別のキーを押して両方を送信してください
msg-detached = ターミナルセッション { $name } から切断しました
msg-session-ended-code = ターミナルセッションが終了しました。シェルの終了コードは { $code } です
msg-session-ended-signal = ターミナルセッションが終了しました。シェルはシグナル { $signal } で終了しました
msg-session-stopped = ターミナルセッション { $name } を停止しました
msg-session-ended-still-running = ターミナルセッションは終了しましたが、シェルはプロセス { $pid } として実行中です
label-session-id = ターミナルセッション ID
label-shell = シェル
label-created = 作成日時
label-attached = 接続数
label-creator = 作成元
label-client = クライアント
kind-interactive = 対話型

# -- The process table --
header-id = ID
header-controller = 制御元
header-started = 開始日時
header-command = コマンド
msg-no-processes = プロセスはありません
error-process-not-found = このサービスにその ID のプロセスはありません
state-starting = 開始中
state-running = 実行中
state-ending = 終了中
kind-terminal = ターミナル
kind-agent = エージェント
label-process-id = プロセス ID
label-controller = 制御元
label-started = 開始日時
label-command = コマンド
label-directory = 作業ディレクトリ
label-pid = PID
msg-process-stopped = プロセス { $id } はシグナル { $number }（{ $name }）で終了しました
msg-process-exited = プロセス { $id } は終了コード { $code } で自然終了しました
msg-process-still-running = ターミナルセッション { $id } は終了しましたが、シェルはプロセス { $pid } として実行中です
label-session = ターミナルセッション

## The default Point and the network flag (English until the translation lands)
error-config-read = 設定ファイル { $path } を読み取れません: { $detail }
error-config-syntax = 設定ファイル { $path } は有効な TOML 文書ではありません。ファイルを修正するか、削除してください。
error-config-write = 設定ファイル { $path } に書き込めません: { $detail }
error-no-config-dir = 設定ディレクトリを特定できません。LPTR_CONFIG_DIR にディレクトリを設定してください。
error-no-default-point = ポイントが指定されておらず、LPTR_POINT も既定のポイントも設定されていません。ポイントを指定するか、`lptr point use <point>` で既定のポイントを設定してください。
error-no-path-on-network = ネットワーク { $network } にはポイントへのパスがありません。パスがあるネットワーク: { $available }
error-point-ambiguous = "{ $prefix }" に複数のポイントが一致します: { $matches }。デバイス ID の文字を増やしてください。
error-point-source-config = { $path } に設定された既定のポイントを使用しました。`lptr point use <point>` を実行して別の既定のポイントを設定するか、`lptr point use --clear` を実行してください。
error-point-source-env = ポイント "{ $value }" は環境変数 LPTR_POINT から取得されました。環境変数を変更するか、設定を解除してください。
error-point-unknown = このポイントが制御するポイントに "{ $prefix }" と一致するものはありません。`lptr control list` を実行して一覧を表示してください。
error-session-on-other-network = ポイントへのセッションはネットワーク { $network } を経由しており、開いているストリームがあります。先にそのストリームを終了するか、--network を指定しないでください。
header-active = アクティブ
state-draining = ドレイン中
msg-default-point-cleared = 既定のポイント { $name } ({ $short }) の設定を解除しました。現在、既定のポイントは設定されていません。
msg-default-point-none = 既定のポイントは設定されていません
msg-default-point-none-set = 既定のポイントは設定されていませんでした
msg-default-point-removed = 削除したポイントは既定のポイントでした。現在、既定のポイントは設定されていません。
msg-default-point-set = 既定のポイントを { $name } ({ $short }) に設定しました
msg-default-point-show = 既定のポイント: { $name } ({ $short })、取得元: { $source }
msg-default-point-show-env = 既定のポイント: { $value }、取得元: { $source }
msg-point-from-config = ポイント: { $name } ({ $short })
msg-point-from-env = ポイント: { $value } (LPTR_POINT)

# Remote files
error-file-exists = { $path } はすでに存在します
error-file-hash-mismatch = { $path } の SHA-256 が両端で異なります
error-file-io = { $path } のファイル操作に失敗しました (エラー { $errno })
error-file-name-invalid = 対象ポイントでは使えない名前です: { $path }
error-file-no-space = ディスクがいっぱいです (ENOSPC): { $path }
error-file-not-a-file = { $path } はファイルではありません
error-file-not-a-folder = { $path } はフォルダではありません
error-file-not-empty = フォルダ { $path } は空ではありません
error-file-not-found = { $path } は対象ポイントに存在しません
error-file-permission-denied = 権限がありません: { $path }
error-file-protected-folder = macOS が { $path } を保護しています。対象ポイントで、システム設定 > プライバシーとセキュリティ > ファイルとフォルダで LoopTier を許可してください
error-file-special = { $path } は FIFO、デバイス、またはソケットです
error-file-target-silent = 対象ポイントが 10 秒間何も送らなかったため、コマンドを停止しました
header-modified = 更新日時
header-size = サイズ
kind-file = ファイル
kind-folder = フォルダ
kind-link = リンク
kind-other = その他
label-children = 項目
label-kind = 種類
label-mode = モード
label-modified = 更新日時
label-path = パス
label-size = サイズ
label-target = リンク先
msg-file-moved = { $from } を { $to } に移動しました
msg-file-plan-more = ほか { $count } 件のパス
msg-file-plan-move = { $path } を移動します
msg-file-plan-remove = { $path } を削除します
msg-file-progress = { $bytes } バイト、{ $rate } バイト/秒、{ $secs } 秒
msg-file-removed = { $path } を削除しました: 合計 { $count } 件のパス
msg-file-rm-stopped = { $path } の削除を停止しました: { $count } 件のパスを削除済み、残りはそのままです
msg-file-rm-stopped-no-count = 削除を停止しました。対象ポイントが 5 秒以内に件数を送りませんでした。
msg-file-tree-skipped = { $status } { $rel }: { $reason }
usage-file-json-stdout = ローカルファイルに - を指定した場合は --json を使えません。--json を外すか、ローカルのファイルを指定してください。
usage-file-mv-cross-point = file mv は 1 つのポイントで動作します。移動元と移動先が 2 つのポイントを指しています。
usage-file-mv-empty-path = file mv には両側にパスが必要です。空のパスはファイルを指しません。ホームフォルダを指すには ~ を書いてください。
usage-file-recursive-stdin = - (stdin) は --recursive と併用できません。ローカルのフォルダを指定してください。
usage-file-recursive-stdout = - (stdout) は --recursive と併用できません。ローカルのフォルダを指定してください。
usage-file-rm-empty-path = file rm にはパスが必要です。空のパスはファイルを指しません。ホームフォルダを指すには ~ を書いてください。

# Clipboard
error-clipboard-busy = ポイントのクリップボードは使用中です。コマンドをもう一度実行してください
error-clipboard-empty = ポイントのクリップボードは空です
error-clipboard-empty-text = テキストが空です。クリップボードを空にするコマンドはありません
error-clipboard-hash-mismatch = クリップボードの項目が転送中に変わり、ハッシュが一致しません。コマンドをもう一度実行してください
error-clipboard-image-only = ポイントのクリップボードには画像があり、テキストはありません。画像を保存するには --image <path> を使用してください
error-clipboard-image-stdout-json = --json と --image - はどちらも標準出力に書き込みます。--image にはファイルパスを指定してください
error-clipboard-no-data-control = ポイントの表示セッションはサービスにクリップボードへのアクセスを許可しません。GNOME セッションは data-control プロトコルを提供しません
error-clipboard-no-display = ポイントには表示セッションがないため、クリップボードもありません。ポイントのデスクトップセッションにログインしてください
error-clipboard-no-text = テキスト、--stdin、または --file <path> を指定してください
error-clipboard-not-png = 画像が PNG ファイルではありません。クリップボードは PNG 画像のみ受け付けます
error-clipboard-not-text = テキストが有効な UTF-8 ではありません。クリップボードは UTF-8 テキストのみ受け付けます
error-clipboard-pasteboard-denied = macOS がペーストボードの読み取りを拒否しました。「他のAppからペースト」の設定でサービスを許可してください
error-clipboard-text-and-input = --stdin または --file を使うときは、ポイントだけを指定してください
error-clipboard-watch-image-folder = --watch を使うとき、--image にはフォルダを指定します。- は使えません
msg-clipboard-progress = { $bytes } バイト、{ $rate } バイト/秒、{ $secs } 秒
msg-clipboard-watch-busy = 変更を 1 件スキップしました: ポイントのクリップボードが使用中のままでした
msg-clipboard-watch-item = seq { $seq }、送信元 { $origin }: { $type }、{ $size } バイト
msg-clipboard-watch-mixed = seq { $seq }、送信元 { $origin }: テキスト { $text } バイトと画像 { $image } バイト
msg-clipboard-watch-skipped = seq { $seq }、送信元 { $origin }: 非表示または一時的な項目をスキップしました。--include-concealed で表示します

# The service commands and the watch form
error-service-older = サービスはこのコマンドラインより古いバージョンで実行されています。アップグレード後に再起動してください。
header-change = 変更
kind-change-added = 追加
kind-change-updated = 更新
kind-change-removed = 削除
error-watch-lagged = 監視がサービスの変更に追いつけませんでした。最新の状態から始めるには、もう一度開始してください。
error-terminal-list-watch-point = terminal list --watch はこのポイントのセッションだけを追跡します。ポイントと --network を指定せずに実行してください。
msg-terminal-holder-running = このポイントのセッション保持プロセスは実行中です
msg-terminal-holder-absent = このポイントではセッション保持プロセスが実行されていません
msg-terminal-list-empty-here = このポイントで実行中のターミナルセッションはありません
msg-terminal-holder-needs-restart-here = このポイントのセッション保持プロセスは別のバージョンで実行されています。そのターミナルセッションを使用するには、このプロセスを再起動してください。
msg-terminal-list-watch-help = 状態を表示し、コマンドを停止するまで各変更を表示します。監視はこのポイントだけを対象とするため、LPTR_POINT と既定のポイントは適用されません。

# -- The session holder --
msg-holder-help = ポイントのセッション保持プロセスを再起動または停止します。
msg-holder-restart-help = ポイントのセッション保持プロセスを、その場でインストール済みバイナリへ移行します。各セッションのシェル、画面、スクロールバックは維持されます。
msg-holder-restart-force-help = チェックに失敗した場合は、古いセッション保持プロセスを停止し、そのセッションを終了します。次の要求で新しいセッション保持プロセスが起動します。
msg-holder-restart-dry-run-help = 再起動のチェックだけを実行し、何も変更しません。
msg-holder-stop-help = ポイントのセッション保持プロセスを停止し、そのすべてのターミナルセッションとエージェントセッションを終了します。
msg-holder-stop-force-help = セッション保持プロセスとともに開いているセッションを終了します。
msg-holder-stop-dry-run-help = 停止によって終了するセッションを一覧表示し、何も停止しません。
msg-holder-restarted =
    { $count ->
        [one] セッション保持プロセスは、その場で { $before } から { $after } へ移行し、{ $count } 件のセッションを維持しました。所要時間は { $millis } ms です
       *[other] セッション保持プロセスは、その場で { $before } から { $after } へ移行し、{ $count } 件のセッションを維持しました。所要時間は { $millis } ms です
    }
msg-holder-restart-forced =
    { $count ->
        [one] チェックに失敗したため、古いセッション保持プロセスが停止し、{ $count } 件のセッションが終了しました。新しいセッション保持プロセスがポイントに対応します
       *[other] チェックに失敗したため、古いセッション保持プロセスが停止し、{ $count } 件のセッションが終了しました。新しいセッション保持プロセスがポイントに対応します
    }
msg-holder-none = ポイントではセッション保持プロセスが実行されていません
msg-holder-stopped =
    { $count ->
        [one] セッション保持プロセスが停止し、{ $count } 件のセッションが終了しました
       *[other] セッション保持プロセスが停止し、{ $count } 件のセッションが終了しました
    }
msg-holder-stop-dry-run =
    { $count ->
        [0] 停止によって終了するセッションはありません
        [one] 停止によって { $count } 件のセッションが終了します:
       *[other] 停止によって { $count } 件のセッションが終了します:
    }
msg-holder-session = { $name } (${ $id }), { $kind }
msg-holder-session-terminal = ターミナルセッション
msg-holder-session-agent = エージェントセッション
msg-holder-restart-dry-run =
    { $count ->
        [one] チェックに合格しました。セッション保持プロセスを { $before } から { $after } へ移行しても、{ $count } 件のセッションが維持されます
       *[other] チェックに合格しました。セッション保持プロセスを { $before } から { $after } へ移行しても、{ $count } 件のセッションが維持されます
    }
msg-holder-restart-dry-run-failed =
    { $count ->
        [0] チェックに失敗しました。holder restart --force を実行してもセッションは終了しません
        [one] チェックに失敗しました。holder restart --force を実行すると { $count } 件のセッションが終了します:
       *[other] チェックに失敗しました。holder restart --force を実行すると { $count } 件のセッションが終了します:
    }
msg-holder-old-runs = 古いセッション保持プロセスは各セッションとともにまだ実行中です。セッションを終了して新しいセッション保持プロセスを起動するには、次を実行してください: lptr holder restart --force
warn-install-holder-socket-kept = 警告: セッション保持プロセスが実行中のため、そのソケットユニットでは古いテキストが維持され、セッションも維持されます。新しいテキストは、セッション保持プロセスの終了後にインストールすると適用されます。今すぐプロセスとセッションを終了するには、次を実行してください: lptr service install --force
warn-install-holder-check = 警告: チェックに失敗したため、セッション保持プロセスでは以前のビルドが維持され、セッションも維持されます。セッションを終了して新しいビルドを起動するには、次を実行してください: lptr holder restart --force
error-restart-unsupported = ポイントのセッション保持プロセスは、その場で再起動できないバージョンで実行されています
error-state-version = 新しいバイナリは、実行中のセッション保持プロセスが保存した状態を読み取れません
error-restart-failed = 新しいバイナリが起動する前に、セッション保持プロセスの再起動に失敗しました。ポイントのセッション保持プロセスのログに失敗した手順が記録されています。
error-restart-running = セッション保持プロセスの別の再起動が実行中です。その終了後にもう一度実行してください。
error-restart-input-stalled = セッション内のプログラムが 5 秒間入力を読み取らなかったため、セッション保持プロセスは再起動しませんでした
error-sessions-open = セッション保持プロセスに開いているセッションがあり、停止すると終了します。--dry-run で一覧表示するか、--force で終了してください。
error-service-holder-lock = このポイントのセッション保持プロセスは、サービスの停止後 5 秒経過しても実行中です。プロセスを終了してから、コマンドをもう一度実行してください。
error-service-socket-path = セッション保持プロセスのソケットパス { $path } は 107 バイトを超えています。より短いデータディレクトリを使用してください。

# -- The agent commands --
msg-agent-help = ポイントのコーディングエージェントを登録し、その状態を確認します。
msg-agent-list-help = ポイントのエージェントを利用可否とともに一覧表示します。
msg-agent-show-help = ポイントのエージェント 1 件について、フィールドと利用可否を表示します。
msg-agent-add-help = ポイントのエージェントレジストリにエージェントを追加します。
msg-agent-set-help = ポイントのエージェント 1 件のフィールドを変更します。ID とタイプは変更できません。
msg-agent-remove-help = ポイントのエージェントレジストリからエージェント 1 件を削除します。
msg-agent-point-help = ポイント（プレフィックスまたは完全なデバイス ID）。指定しない場合、コマンドは LPTR_POINT、既定のポイント、またはこのポイントを使用します。
msg-agent-id-help = エージェント ID。1～64 文字の小文字、数字、ハイフンを使用し、先頭と末尾にはハイフンを使用できません。
msg-agent-type-help = エージェントのタイプ: codex、claude、pi、opencode、custom。
msg-agent-name-help = 表示名。1～64 文字です。同じポイントの 2 つのエージェントは、大文字と小文字を区別せず、同じ名前を使用できません。
msg-agent-exec-help = 実行可能ファイルの絶対パス。custom エージェントには必須です。
msg-agent-arg-help = 起動引数 1 つ。引数ごとにこのフラグを順番に繰り返します。
msg-agent-env-help = 起動時の環境変数 1 つ（KEY=VALUE 形式）。変数ごとにこのフラグを繰り返します。
msg-agent-no-args-help = すべての起動引数を削除します。
msg-agent-no-env-help = すべての環境変数を削除します。
msg-agent-json-help = 出力を JSON 形式で表示します。
msg-agent-network-help = このネットワークだけでセッションを開きます: local またはネットワークプロファイル名。
msg-agent-codex-home-help = Codex ホームフォルダ（タイプ codex）。
msg-agent-profile-help = Codex プロファイル（タイプ codex）。
msg-agent-config-dir-help = Claude Code 設定フォルダ（タイプ claude）。
msg-agent-permission-mode-help = Claude Code の権限モード: default、acceptEdits、plan、auto、dontAsk（タイプ claude）。
msg-agent-agent-dir-help = Pi エージェントフォルダ（タイプ pi）。
msg-agent-session-dir-help = Pi セッションフォルダ（タイプ pi）。
msg-agent-provider-help = Pi プロバイダー（タイプ pi）。
msg-agent-pi-model-help = Pi モデルのパターン。最大 256 バイトです。プロバイダーにはこの値が必要です（タイプ pi）。
msg-agent-thinking-help = Pi の思考レベル: default、off、minimal、low、medium、high、xhigh、max（タイプ pi）。
msg-agent-config-file-help = OpenCode 設定ファイル（タイプ opencode）。
msg-agent-added = 「{ $id }」を追加しました（{ $type }、{ $state }）
msg-agent-changed = 変更しました: { $fields }
msg-agent-removed = 「{ $id }」を削除しました
msg-agent-none = このポイントにはエージェントが登録されていません。次のコマンドで追加してください: lptr agent add
header-agent = エージェント
header-agent-name = 名前
header-availability = 利用可否
header-version = バージョン
label-agent-id = エージェント ID
label-executable = 実行可能ファイル
label-agent-codex-home = Codex ホーム
label-agent-profile = プロファイル
label-agent-config-dir = 設定フォルダ
label-agent-permission-mode = 権限モード
label-agent-agent-dir = エージェントフォルダ
label-agent-session-dir = セッションフォルダ
label-agent-provider = プロバイダー
label-agent-pi-model = モデル
label-agent-thinking = 思考レベル
label-agent-config-file = 設定ファイル
label-arguments = 引数
label-environment = 環境変数
label-availability = 利用可否
error-agent-duplicate = ID「{ $id }」のエージェントは、このポイントに既に存在します
error-agent-duplicate-name = 「{ $name }」という名前のエージェントは、このポイントに既に存在します。大文字と小文字を区別せず、2 つのエージェントが同じ名前を共有することはできません
error-agent-unknown = ID「{ $id }」のエージェントはありません。既知の ID: { $known }
error-agent-busy = エージェント「{ $id }」には実行中のセッションがあります: { $sessions }。先に停止してください
error-agent-unknown-type = エージェントのタイプ「{ $type }」はポイントで認識されません。そのポイントの lptr を更新してください
error-agent-invalid-params = エージェントのパラメータが規則に違反しています: { $detail }
error-agent-registry-invalid = エージェントレジストリを解析できません: { $detail }。ファイルを修復するか、別の場所に移動してください
usage-agent-id = エージェント ID「{ $id }」は無効です。1～64 文字の小文字、数字、ハイフンを使用し、先頭と末尾にはハイフンを使用しないでください
usage-agent-custom-exec = custom エージェントには --exec <path> が必要です
usage-agent-exec-absolute = --exec のパス「{ $path }」は絶対パスではありません。完全なパスを指定してください
usage-agent-foreign-field = タイプ { $type } には --{ $flag } を指定できません。使用できるフィールド: { $flags }
usage-agent-select = 「{ $value }」は --{ $flag } の値ではありません。次のいずれかを使用してください: { $values }
usage-agent-env-form = 「{ $value }」は KEY=VALUE 形式ではありません。KEY は英字または「_」で始まり、英字、数字、「_」だけを使用できます
usage-agent-env-repeat = 環境変数キー { $key } が 2 回指定されています
usage-agent-set-no-field = agent set には変更するフィールドが 1 つ以上必要です
usage-agent-pi-model-needed = Pi プロバイダーにはモデルが必要です。--pi-model <pattern> を指定してください
usage-agent-size = エージェントエントリが通信プロトコルの 1 フレーム本体に収まりません。引数や環境変数の値の数を減らすか、短くしてください

# -- Agent sessions --
msg-agent-session-help = ポイントのエージェントセッションを開始、接続、一覧表示、停止します。
msg-agent-session-new-help = ポイントのディレクトリでエージェントセッションを開始し、そのセッションに接続します。
msg-agent-session-attach-help = ポイントのエージェントセッションに接続します。ended 状態のセッションは、そのタイプの再開形式で再び開始します。
msg-agent-session-list-help = ポイントのエージェントセッションを一覧表示します。
msg-agent-session-show-help = ポイントのエージェントセッション 1 件を、そのプロセスとクライアントとともに表示します。
msg-agent-session-send-help = エージェントセッションの入力にプロンプトを書き込み、Enter を送信します。
msg-agent-session-interrupt-help = エージェントのタイプに設定された割り込みキーをエージェントセッションに送信します。
msg-agent-session-stop-help = ポイントのエージェントセッションを停止し、その記録を削除します。
msg-agent-session-agent-help = エージェント ID。
msg-agent-session-cwd-help = ポイント上のセッションディレクトリの絶対パス。
msg-agent-session-branch-help = 開始前にチェックアウトする既存のブランチ。
msg-agent-session-name-help = セッション名。1～64 文字で、':'、'.'、制御文字を含めることはできず、先頭に '-' または '$' を使用できません。
msg-agent-session-detached-help = セッションを開始し、接続せずにすぐ戻ります。
msg-agent-session-selector-help = セッション。名前、または '$' と ID をシェルの引用符で囲んだ形式です。
msg-agent-session-attach-selector-help = セッション。名前、'$' と ID、または --agent とともに指定する '@' とネイティブセッション ID です。
msg-agent-session-all-help = ポイント上のエージェントストアにある saved セッションを追加します。
msg-agent-session-detach-keys-help = docker 形式の切断キーシーケンス、または none。
msg-agent-session-prompt-help = 改行を含むプロンプトは貼り付け形式で送信されます。'-' で始まるプロンプトは '--' の後に指定してください。例: lptr agent session send task-1 -- "-v is a flag"。
msg-agent-session-stdin-help = 標準入力からプロンプト全体を読み取り、貼り付け形式で送信します。
msg-agent-session-list-agent-help = このエージェントのセッションだけを残します。
msg-file-agent-help = ポイントの 1 つのフォルダでエージェントセッションを開始します。パスがない場合、またはファイルの場合は、セッションが作成される前に失敗します。
msg-file-agent-directory-help = ポイント上のフォルダ: [<point>:]<directory>。フォルダへのリンクをたどります。
header-branch = ブランチ
header-native = ネイティブ
state-ended = ended
state-saved = saved
label-agent = エージェント
label-branch = ブランチ
label-duration = 継続時間
label-holder-session = 保持プロセスのセッション
label-native-id = ネイティブ ID
msg-agent-session-started = { $name }
msg-agent-session-sent =
    { $bytes ->
       *[other] { $bytes } バイトを送信しました
    }
msg-agent-session-interrupted = 割り込みキーを送信しました
msg-agent-session-stopped-signal = エージェントがシグナル { $signal } で終了しました
msg-agent-session-stopped-code = エージェントがコード { $code } で自ら終了しました
msg-agent-session-stopped-running = セッションは閉じましたが、エージェントはプロセス { $pid } として実行中です
msg-agent-session-stopped-ended = ended 状態のセッションの記録を削除しました
msg-agent-session-resumed = セッション { $name } を、そのタイプの再開形式で再び開始しました
msg-agent-attach-hint = エージェントセッション { $name } に接続しました。切断するには { $keys } を押してください。
msg-agent-attach-hint-off = エージェントセッション { $name } に接続しました。切断キーは無効です。
msg-agent-session-detached = エージェントセッション { $name } から切断しました
msg-agent-session-ended-code = エージェントセッションが終了しました。エージェントの終了コードは { $code } です
msg-agent-session-ended-signal = エージェントセッションが終了しました。エージェントはシグナル { $signal } で終了しました
msg-agent-session-ended-early = セッション { $name } のエージェントは接続前に終了しました。次のコマンドで終了ステータスを確認してください: lptr agent session show { $args }
msg-agent-session-ended-early-resume = セッション { $name } のエージェントは接続前に終了しました。次のコマンドで終了ステータスを確認してください: lptr agent session show { $args }。次のコマンドで再び開始してください: lptr agent session attach { $args }
msg-agent-session-closed = エージェントセッション { $name } を停止しました
msg-agent-session-list-empty = 対象ポイントにエージェントセッションがありません。次のコマンドで開始してください: lptr agent session new
msg-agent-session-list-empty-here = このポイントにエージェントセッションがありません。次のコマンドで開始してください: lptr agent session new
msg-agent-holder-needs-restart = 対象ポイントのセッション保持プロセスは別のバージョンで実行されています。エージェントセッションを使用するには、このプロセスを再起動してください。
msg-agent-holder-needs-restart-here = このポイントのセッション保持プロセスは別のバージョンで実行されています。エージェントセッションを使用するには、このプロセスを再起動してください。
msg-agent-store-warning = エージェント { $agent } の saved セッションを読み取れませんでした: { $detail }
msg-agent-saved-left-out =
    { $count ->
       *[other] 一覧では、エージェント { $agent } の古い saved セッション { $count } 件を省略しています。次のコマンドでその 1 件に接続してください: lptr agent session attach '@<native-id>' --agent { $agent }
    }
error-agent-unavailable = エージェントの実行可能ファイルを実行できません: { $detail }。次のコマンドで確認してください: lptr agent show
error-agent-not-a-terminal = このコマンドの入力と出力には端末が必要です。端末なしでセッションを開始するには `agent session new -d` を使用してください。
error-agent-holder-version = 対象ポイントのセッション保持プロセスは、エージェントセッションに対応していないバージョンで実行されています。エージェントセッションを開始するには、このプロセスを再起動してください。
error-agent-holder-lost = 対象ポイントのセッション保持プロセスが終了したため、そのエージェントセッションも終了しました。次のコマンドで ended 状態のセッションを再び開始してください: lptr agent session attach
error-agent-input-stalled = エージェントは 5 秒間入力を受け取りませんでした。先に送信した入力はエージェントに残っています
error-agent-session-ended = このセッションのエージェントは終了しました。次のコマンドで再び開始してください: lptr agent session attach
error-agent-no-resume-form = custom エージェントには再開形式がないため、そのセッションは再び開始できません。次のコマンドで新しいセッションを開始してください: lptr agent session new
error-agent-native-id-unknown = このセッションのネイティブセッション ID が不明なため、再び開始できません。次のコマンドで新しいセッションを開始してください: lptr agent session new
error-agent-not-a-git-tree = セッションディレクトリは git ワークツリーではないため、--branch は適用されません
error-agent-tree-dirty = セッションディレクトリの追跡対象ファイルに変更があります。--branch を使用する前に commit または stash してください
error-agent-branch-not-found = ブランチが存在しません。使用できるブランチ: { $detail }
error-agent-checkout-failed = git checkout に失敗しました: { $detail }
error-agent-checkout-timeout = git checkout が 60 秒の制限を超えたため、サービスが停止しました。セッションディレクトリは 2 つのブランチの中間状態の可能性があります。次のコマンドで確認してください: git status
error-agent-branch-name = '-' で始まるブランチ名は使用できません
error-agent-git-unavailable = 対象ポイントで、サービスの検索パスに git がありません
error-agent-session-not-found = 対象ポイントに、その名前または ID のエージェントセッションがありません。ID を指定するには、'$3fa9c01b' のように '$' と ID をシェルの引用符で囲んで入力してください。
error-agent-name-in-use = 対象ポイントに、その名前のセッションが既にあります。エージェントセッションとターミナルセッションは同じ名前空間を共有します
usage-agent-session-cwd-absolute = --cwd のパス「{ $path }」は絶対パスではありません。ポイント上の完全なパスを指定してください
usage-agent-session-native-agent = @<native-id> 形式のセッションには --agent <agent> が必要です
usage-agent-session-watch-point = agent session list --watch はこのポイントのセッションだけを追跡します。ポイントと --network を指定せずに実行してください。
usage-agent-session-watch-all = agent session list --watch はエージェントストアの saved セッションを追跡しません。--all を指定せずに実行してください。
usage-agent-session-prompt-both = プロンプトは引数または --stdin のどちらか一方で指定してください
usage-agent-session-prompt-none = プロンプトを引数または --stdin で指定してください
usage-agent-session-prompt-too-large = プロンプトは { $bytes } バイトです。上限は 1000000 バイトです
service-unit-written = ユニットファイルを書き込みました: { $path }
service-unit-rewritten = ユニットファイルを書き直しました: { $path }。サービスは新しいパスで再起動します
service-plist-rewritten = plist を書き直しました: { $path }。サービスは新しいパスで再起動します
service-linger-refused = 警告: ホストが linger を拒否しました。最後のログアウト時にサービスが停止するため、次のコマンドを実行してください: loginctl enable-linger { $user }
service-uninstalled = ユニットファイルを削除しました: { $path }。データディレクトリは残ります
service-manager-started = { $name } を有効にして起動しました
service-manager-stopped = { $name } を停止して無効にしました。再起動後も停止したままです
service-manager-restarted = { $name } を再起動しました
service-manager-line = サービスマネージャー: { $kind }、{ $fields }
service-manager-unknown = サービスマネージャー: 不明（{ $reason }）
service-manager-not-installed = 未インストール
service-manager-installed = インストール済み
service-manager-enabled = 有効
service-manager-disabled = 無効
service-manager-pid = pid { $pid }
service-manager-restarts = 再起動回数 { $count }
service-manager-last-exit = 最後の終了コード { $code }
service-manager-last-signal = 最後の終了シグナル { $signal }
service-binary-line = バイナリ: { $path }、ディスク上のバージョン { $disk }、実行中 { $running }
service-binary-missing-line = binary: { $path } がありません。実行中のビルドは { $running } です
service-value-unknown = 不明
service-holder-line = holder: { $build }
msg-service-upgrade-help = インストール済みのサービスとそのセッション保持プロセスを、ユニットが指定するパスにあるビルドへ切り替えます。すべてのセッションは継続します。
msg-service-upgrade-json-help = 結果を JSON 形式で出力します。
msg-service-upgrade-not-installed = サービスがインストールされていません。変更はありません。サービスをインストールするには、次を実行してください: lptr service install
msg-service-upgrade-outside-manager = サービスマネージャー外でサービスが実行中です。別のサービスは起動せず、変更はありません
msg-service-upgrade-other-binary = ユニットが指定する { $path } はこのプログラムではありません。変更はありません
msg-service-upgrade-current = ビルド { $build } はすでに適用されています。変更はありません
msg-service-upgraded =
    { $count ->
       *[other] サービスを { $before } から { $after } へ切り替えました。{ $count } 件のセッションは継続しています
    }
error-service-socket-not-started = { $error }。停止後の lptr-holder.socket の起動も失敗しました: { $start }
error-service-upgrade-count-unknown = セッション数が不明です: { $cause }
error-service-upgrade-sessions-open =
    { $count ->
       *[other] このポイントで { $count } 件のセッションが開いており、このアップグレードによって終了します。変更はありません
    }
service-count-doubt-other-process = ユニットのメインプロセスではないプロセスが応答しました
service-count-doubt-no-credential = サービスへの接続に対応するプロセスをシステムが示しませんでした
service-count-doubt-no-answer = サービスから利用可能な応答がありませんでした
service-count-doubt-holder-lock = セッション保持プロセスが実行中ですが、応答するサービスがありません
service-count-doubt-holder-state = サービスが自身のセッション保持プロセスのセッションを一覧表示できません
msg-completions-help = シェルの補完スクリプトを出力します。Tab キーで lptr のコマンド、サブコマンド、オプションを補完できます。
msg-completions-shell-help = スクリプトの対象となるシェル。
msg-service-other-build-notice = notice: サービスのビルドは { $service }、この lptr のビルドは { $client } です。サービスをこのビルドへ切り替えるには、次を実行してください: lptr service upgrade
service-manual-setup = { $reason }。手動設定用のユニットファイルのテキストを以下に示します
error-service-no-runtime-dir = XDG_RUNTIME_DIR が設定されていないため、このセッションからユーザーサービスマネージャーに接続できません
error-service-no-user-manager = このホストに systemd ユーザーマネージャーがありません（{ $condition }）
service-condition-no-systemctl = PATH に systemctl がありません
service-condition-manager-state = systemctl --user is-system-running が「{ $state }」と応答しました
error-service-foreground = サービスマネージャー外でサービスが実行中です。先にそのサービスを停止し、コマンドをもう一度実行してください
error-service-not-installed = サービスがインストールされていません。実行: lptr service install
error-service-manager-failed = { $tool } がコード { $code } で終了しました
error-service-manager-failed-detail = { $tool } がコード { $code } で終了しました: { $detail }
error-service-manager-unsupported = このプラットフォームのサービスマネージャーはまだサポートされていません。実行: lptr service run
error-service-bootout-past-bound = launchctl bootout の { $secs } 秒後も launchd がエージェントを保持しています。launchd が報告する状態は { $state } です
error-service-start-silent = 起動後 { $secs } 秒以内にサービスが応答しませんでした。サービスマネージャーが報告する状態は { $state } です。次のコマンドで確認してください: lptr service status
error-service-sessions-open =
    { $count ->
        [one] このポイントで 1 件のセッションが開いており、このコマンドによって終了します。--force を指定してもう一度実行してください
       *[other] このポイントで { $count } 件のセッションが開いており、このコマンドによって終了します。--force を指定してもう一度実行してください
    }
service-force-help = このポイントで開いているセッションを終了します（Linux）。
service-force-help-reinstall = インストールによってセッション保持プロセスが終了する場合に、このポイントで開いているセッションを終了します（Linux）。
service-help-example = 例: { $command }。
service-run-about = フォアグラウンドでサービスを起動します。
service-run-log-level-help = この実行のログレベルです: info、debug、または trace。RUST_LOG がこの設定を上書きします。service.toml の log_level キーが既定値です。
service-run-log-level-unknown = 不明なログレベル「{ $value }」です。info、debug、または trace を使用してください
service-logs-about = システムログからサービスログを読み取ります。
service-logs-lines-help = 最後の N 行を表示します（既定値 100）。
service-logs-follow-help = 新しい行を引き続き読み取ります。
service-logs-since-help = 期間（10m、2h、1d）またはタイムスタンプ（YYYY-MM-DD、YYYY-MM-DD HH:MM、YYYY-MM-DD HH:MM:SS）より後の行を表示します。
service-logs-since-invalid = 「{ $value }」は期間（<N>m、<N>h、<N>d）でもタイムスタンプ（YYYY-MM-DD、YYYY-MM-DD HH:MM、YYYY-MM-DD HH:MM:SS）でもありません
service-logs-json-help = 1 行に 1 つの JSON オブジェクトを表示します。
error-service-sessions-unknown = セッション数が不明です。サービスが { $secs } 秒以内に数を返さなかったか、サービスなしでセッション保持プロセスが実行中です。このコマンドは開いているセッションを終了する可能性があります。--force を指定してもう一度実行してください
error-service-no-home = HOME が設定されていないため、ユニットフォルダーが不明です
error-service-io-run-tool = { $tool } を実行できません: { $error }
error-service-io-binary-path = 実行中のバイナリのパスを読み取れません: { $error }
error-service-io-create-folder = { $path } を作成できません: { $error }
error-service-io-write-file = { $path } に書き込めません: { $error }
error-service-io-remove-file = { $path } を削除できません: { $error }
error-service-tool-missing = PATH に { $tool } がありません。サービスログはそのツールを使って読み取ります
error-service-busy = サービスは接続を受け付けませんでした。次のコマンドで再起動してください: lptr service run

# The management of an EasyTier network
usage-network-duplicate-peer = 相手の URL { $url } が 2 回指定されています
error-network-type-exists = このポイントにはすでに { $type } ネットワークがあります。ポイントが持てるこの種類のネットワークは 1 つだけです。
error-network-type-unsupported = ネットワーク { $name } は Tailcat ネットワークであり、このネットワークではリンクを確立できません。Local、Tailscale、または EasyTier でポイントをリンクしてください。
usage-network-relay = リレーの値「{ $value }」は "public" でも DNS 名でもありません
msg-network-add-tailcat-help = Tailcat ネットワークを追加します。アカウントもコントロールサーバーも必要ありません。
msg-network-add-relay-help = リレーソースです。Tailscale の無料リレーサーバーを使う場合は "public"、独自のリレーサーバーを使う場合はその DNS 名を指定します。既定値は "public" です。
msg-network-tailcat-notice =
    notice: このネットワークは Tailscale の無料リレーサーバー（tailcat.dev）を使用します。
      これらのサーバーはデータ転送速度を制限し、稼働時間を保証しません。Tailscale はいつでもアクセスを終了できます。
      リレーサーバーは、ポイントのトンネルキー、ネットワークアドレス、通信のタイミングを確認できます。
      データを読むことはできません。LoopTier はすべてのデータをエンドツーエンドで暗号化します。
      独自のリレーサーバーを使うには: lptr network set <name> --relay <host>
label-cause = 原因
label-tunnel-address = トンネルアドレス
label-relay = リレー
label-relay-region = リレーリージョン
msg-network-state = 「{ $name }」: { $state }
msg-network-restarted = 「{ $name }」を再起動しました（{ $state }）
msg-network-sessions-closed = 終了したセッション: { $count }
error-network-stopped = ネットワーク「{ $name }」は stopped 状態です。開始するには `lptr network up { $name }` を実行してください。
msg-network-up-help = stopped 状態のネットワークプロファイルのインスタンスを開始します。
msg-network-down-help = ネットワークプロファイルのインスタンスを停止し、stopped 状態のままにします。このネットワーク上のセッションは終了します。
msg-network-reconnect-help = ネットワークプロファイルのインスタンスを再起動します。このネットワーク上のセッションは終了します。
msg-network-add-peer-help = 接続する相手の URL です。相手を追加するには、このフラグを繰り返します。相手がない場合、このプロファイルがネットワークの最初のノードになります。
msg-network-set-help = ネットワークプロファイルのフィールドを変更します。実行中のインスタンスは再起動し、そのセッションは終了します。
msg-network-set-name-help = プロファイルの新しい表示名です。
msg-network-set-secret-help = 新しいネットワークシークレットを標準入力から読み取ります。
msg-network-set-peer-help = 新しいリストに含める相手の URL です。相手を追加するには、このフラグを繰り返します。このリストは保存済みのリストを置き換えます。
msg-network-set-address-help = 新しい仮想アドレスです: "auto" または CIDR。
msg-network-remove-help = ネットワークプロファイルを、そのインスタンス、状態フォルダ、経路レコードとともに削除します。このネットワーク上のセッションは終了します。
usage-network-set-no-field = network set には少なくとも 1 つのフィールドが必要です: --name、--secret-stdin、--peer、--address、または --hostname
msg-network-changed = 変更しました: { $fields }
msg-network-peer-url = 相手: { $url }
msg-network-peer-status = 相手: { $url }（{ $status }）
msg-network-peer-cause = 相手: { $url }（{ $status }: { $cause }）
label-enabled = 有効
header-path = パス

# The login and the management of a Tailscale network
label-login-url = ログイン URL
label-control = 制御
label-health = 正常性
label-control-server = コントロールサーバー
msg-network-login-help = Tailscale ネットワークにノードをログインさせます。コマンドはログイン URL を表示し、ノードがネットワークに参加するまで待機します。
msg-network-logout-help = Tailscale ネットワークからノードをログアウトさせます。コントロールサーバーはノードキーを失効させます。ネットワーク上のセッションは終了します。
msg-network-login-key-help = 認証キーを標準入力から読み取ります。ノードはブラウザーを使用せずにネットワークに参加します。
msg-network-login-timeout-help = 待機時間の上限を秒単位で指定します。既定値の 0 は無制限です。上限を過ぎてもログイン処理は続きます。
msg-network-login-url = ログイン先: { $url }
msg-network-login-state = 「{ $name }」: { $state }
msg-network-login-done = 「{ $name }」は joined 状態です（{ $state }）: { $ips }
msg-network-login-joined = ネットワーク「{ $name }」は joined 状態です。変更はありません。再度ログインするには、`lptr network logout { $name }` を実行してから `lptr network login { $name }` を実行してください。
msg-network-login-hint = ログインするには `lptr network login { $name }` を実行してください。
msg-network-logout-done = 「{ $name }」からログアウトしました（{ $state }）
msg-network-logout-key-stays = マシン { $hostname } は有効なキーを持つ状態でコントロールサーバーに残ります。管理者はコントロールサーバーで削除できます。
msg-network-identity-changed = ノードの識別情報が変わりました。コントロールサーバーには新しいマシンが登録されています。古いマシンは、管理者が削除するまで失効した状態で残ります
error-login-failed = ログインに失敗しました: { $detail }
error-login-timeout = ログインは { $secs } 秒以内に完了しませんでした。ログイン処理は続きます。ログイン URL を確認するには `lptr network show { $name }` を実行してください。
error-logout-failed = ログアウトに失敗しました: { $detail }。ノードキーはコントロールサーバー上で有効なままです。
error-needs-auth = ネットワーク「{ $name }」は { $state } 状態です。ログインするには `lptr network login { $name }` を実行してください。
error-control-server-change = ネットワークのコントロールサーバーは変更できません。`lptr network logout` を実行してから `lptr network login` を実行するか、`lptr network remove` を実行してから `lptr network add` を実行してください。
msg-network-set-hostname-help = Tailscale ノードの新しいホスト名です。このホスト名はすぐに適用され、ノードのセッションは継続します。
msg-network-set-relay-help = Tailcat ネットワークの新しいリレーソースです。Tailscale の無料リレーサーバーを使う場合は "public"、独自のリレーサーバーを使う場合はその DNS 名を指定します。トンネルサーバーは再起動します。
msg-network-relay-changed =
    warning: このネットワークのトークンが変わりました。古いトークンしか持たないポイントには Tailcat パスがありません。
      リンク済みの各ポイントには同じリレーソースが必要です。それまでは、各ポイントが相手のオファーを原因 "relay_differs" で拒否します。
error-join-failed-relay-saved =
    参加に失敗しました: { $detail }。新しいリレーソースは保存されており、次回の起動時に使用します。
    { msg-network-relay-changed }
