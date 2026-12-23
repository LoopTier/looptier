# looptier-core

[English](README.md) | [简体中文](README.zh-Hans.md) | 繁體中文 | [日本語](README.ja.md) | [한국어](README.ko.md)

跨平台、去中心化的裝置連線與遠端控制工具。

LoopTier 讓同一位使用者的裝置之間可以存取終端機、檔案、剪貼簿與智慧體。
傳輸層讓裝置能夠互相連線。LoopTier 在應用層管理裝置身分、信任、授權與端對端加密。

## 狀態

LoopTier 正在開發中。`lptr` 命令可在 Linux 與 macOS 上執行。
目前的發行版本是預先發行版 `v0.1.0-rc.6`。它為下列各平台提供封存檔：

| 系統 | 處理器 | 需求 |
| --- | --- | --- |
| Linux | x86_64、aarch64、armv7 | glibc 2.35 或更新版本 |
| macOS | Apple silicon、Intel | macOS 13 或更新版本 |

## 安裝

以下命令會安裝預先發行版 `v0.1.0-rc.6`：

```
curl -fsSL https://github.com/LoopTier/looptier-core/releases/download/v0.1.0-rc.6/install.sh | sh
```

以下命令會安裝最新穩定版。首個穩定版發行後，才能使用此命令，因為預先發行版不會成為最新發行版：

```
curl -fsSL https://github.com/LoopTier/looptier-core/releases/latest/download/install.sh | sh
```

指令碼會下載適用於你所用平台的封存檔，並將其 SHA-256 值與發行版的 `SHA256SUMS` 檔案比對。
如果兩者不同，指令碼不會安裝任何內容。
它將 `lptr` 放入 `~/.local/bin`，並將自動完成指令碼與手冊頁放在你的主資料夾下。
它不需要 root 權限，也不會編輯任何 shell 設定檔。
如果安裝資料夾不在 `PATH` 中，指令碼會輸出需要加入的一行文字。
最後，指令碼會執行 `lptr service upgrade`。此命令會將已安裝的服務切換至新組建。

指令碼會讀取下列變數：

- `LPTR_INSTALL_DIR`：安裝資料夾。
- `LPTR_VERSION`：要安裝的版本，例如 `0.1.0-rc.6`。

請在管線字元後面，為 `sh` 設定變數：

```
curl -fsSL https://github.com/LoopTier/looptier-core/releases/download/v0.1.0-rc.6/install.sh | LPTR_INSTALL_DIR="$HOME/bin" sh
```

### Homebrew

儲存庫 `LoopTier/homebrew-tap` 提供 `lptr` 的 Homebrew 配方。
此配方支援表中除了 armv7 以外的各平台。預先發行版的配方放在 `prerelease` 分支。
預設分支會接收各穩定版的配方。Homebrew 不會啟動服務，也不會將服務切換至新組建。
首次安裝後，請執行下方的初始步驟。每次升級後，請執行 `lptr service upgrade`。

### 初始步驟

1. 顯示組建的版本與提交：

   ```
   lptr --version
   ```

2. 安裝並啟動服務。在 Linux 上，服務由 systemd 使用者管理器執行。在 macOS 上，服務由 launchd 執行。

   ```
   lptr service install
   ```

3. 顯示服務的狀態：

   ```
   lptr service status
   ```

4. 顯示此裝置的節點 ID：

   ```
   lptr point self
   ```

在 macOS 上，已安裝服務的內嵌網路會受到限制。
請閱讀 [macOS 區域網路權限](#macos-區域網路權限)。

## 使用方式

節點是使用者的一台裝置。一個節點要控制另一個節點，必須先連結這兩個節點。
在以下步驟中，控制方是取得控制權的節點。目標是另一個節點。兩個節點都必須執行服務。

1. 在控制方執行 `lptr point discover`。此命令會尋找區域網路上的節點。
   在 Linux 上，區域探索需要兩個節點都執行 Avahi 常駐程式。
2. 在控制方執行 `lptr control request k7qm`。將 `k7qm` 替換成目標的節點 ID 的前四個或更多字元。
3. 在目標執行 `lptr grant requests`。此命令會列出請求及其 ID。
4. 在目標執行 `lptr grant allow 3fa9c01b`。將 `3fa9c01b` 替換成請求 ID。
5. 控制方會顯示一列符號。在目標選擇具有相同符號的卡片。

下表為各命令群組提供一個範例。`k7qm` 代表已連結的節點：

| 範例 | 結果 |
| --- | --- |
| `lptr service logs` | 讀取服務的日誌。 |
| `lptr point ping k7qm` | 透過安全通道向節點傳送 ping 探測。 |
| `lptr control list` | 列出此節點控制的節點。 |
| `lptr grant list` | 列出控制此節點的節點。 |
| `lptr network list` | 列出網路設定檔。 |
| `lptr process list` | 列出此節點為控制方執行的處理程序。 |
| `lptr status` | 顯示狀態概覽。 |
| `lptr terminal exec k7qm -- uname -a` | 在節點執行一個命令，並輸出其結果。 |
| `lptr clipboard set k7qm hello` | 將節點的剪貼簿設為一段文字。 |
| `lptr file ls k7qm:~` | 列出節點使用者的主資料夾內容。 |
| `lptr agent list k7qm` | 列出節點上的程式設計智慧體。 |
| `lptr holder restart --dry-run` | 執行工作階段持有處理程序的重新啟動檢查，不做任何變更。 |
| `lptr completions bash` | 輸出 bash 的自動完成指令碼。 |

`lptr <group> --help` 列出命令群組的命令或選項。
`lptr <group> <command> --help` 顯示一個命令的說明。手冊頁 `lptr.1` 列出各命令群組。

## 從原始碼組建與測試

組建需要下列工具：

- Rust 1.95 或更新版本。發行組建使用 Rust 1.99.0。
- `PATH` 中的 Go。內嵌 Tailscale 節點的版本是 Tailscale v1.106.3，其組建需要 Go 1.27.4。
  如果你的 Go 版本不同，組建過程會下載 Go 1.27.4。
  `lptr` 支援的最低 macOS 版本是 macOS 13，這是 Go 1.27 的最低需求。
- C 編譯器。安全通道的 `aws-lc-rs` 加密提供者需要它。
  此提供者不需要 cmake，也不需要 bindgen。
- libclang。EasyTier 網路的組建使用 bindgen，而 bindgen 需要 libclang。
- `protoc`。發行組建使用版本 28.3。請將變數 `PROTOC` 設為此程式的路徑。
- Git 子模組 `third_party/libtailscale`。

取得原始碼並組建 `lptr`：

```
git clone --recurse-submodules https://github.com/LoopTier/looptier-core
cd looptier-core
cargo build --locked --release --package lptr
```

程式位於 `target/release/lptr`。

發行的組建都不使用 `--all-features`。`lptr-transport` 的三個功能僅供測試使用：
`tsnet-test-hooks`、`close-test-hooks` 與 `easytier-test-hooks`。
其他 crate 含有名為 `test-hooks` 與 `test-util` 的測試功能。
Cargo 沒有提供從 `--all-features` 排除功能的方法。因此，此旗標會將測試掛鉤加入二進位檔案。
請使用預設功能組建發行成品。留存證據的測試執行使用預設功能組合，以及停用功能的組合。

組建工作區並執行測試。測試需要 `cargo-nextest`：

```
cargo build --workspace
cargo nextest run
```

整合測試需要 headscale 測試 fixture。測試會先讀取 `HEADSCALE_PATH` 環境變數，
接著尋找 `~/.cache/looptier-test/net-env/headscale`。
缺少測試 fixture會使測試套件失敗。這是刻意設計的明確失敗，因為略過測試會掩蓋故障主機上的覆疊網路測試。

## 版本

0.x 發行版不保證通訊協定版本相容。使用不同 0.x 發行版的兩台裝置可能無法連線。
請在各裝置使用同一個發行版。`CHANGELOG.md` 列出各發行版的變更。

## 安全通道

每次連線都以 8 位元組的明文前導開始。前導包含魔術字 `LPTR`、協定版本 5，以及一個撥號意圖位元組。
此意圖表示連結撥號或已連結撥號。接聽端先讀取前導並選擇原則，之後才讀取 TLS 位元組。

前導之後是 TLS 1.3 交握。兩端皆提供裸公開金鑰（RFC 7250），而非 X.509 憑證。
應用協定名稱為 `lptr/2`，兩端皆要求使用此名稱。簽章方案為 `ecdsa_secp256r1_sha256`。
金鑰交換提供 X25519。若提供者包含後量子混合群組，就會優先選用該群組。

內部協定的訊框在 TLS 位元組串流上傳輸。TLS 記錄層負責加密、重播防護與金鑰更新。

## 裝置身分

裝置金鑰是 P-256 簽章金鑰。節點 ID 是公開金鑰文件的 SHA-256 雜湊值的 base32 形式。
私密金鑰保留在簽署者介面之後。此介面提供公開金鑰、簽章與金鑰的位置，不會傳回私密金鑰位元組。

身分檔案位於資料目錄的 `identity/identity.toml`。
它包含結構描述版本 2 與簽署者名稱，也包含公開金鑰、顯示名稱與建立時間。
軟體簽署者將其私密金鑰儲存在此檔案中。其他簽署者自行持有金鑰，不會將金鑰寫入此檔案。

## 資料目錄

LoopTier 將裝置身分儲存在 Linux 的 `$XDG_DATA_HOME/looptier/identity/` 下，
以及 macOS 的 `~/Library/Application Support/LoopTier/identity/` 下。

在 Linux 上，請將 `looptier/identity/` 目錄排除在系統備份之外。
此目錄含有不得複製的私密金鑰資料。在 macOS 上，服務會自動設定 Time Machine 排除屬性。

## 內嵌網路的狀態與日誌

各內嵌網路在資料目錄下保留各自的狀態目錄。內嵌 Tailscale 節點會將自己的目錄設為私有。
權限模式是 0700。只有執行服務的使用者可以讀取此目錄。

節點將自己的日誌環形緩衝區寫入此目錄。此緩衝區保留有限的文字，並留在裝置上。
LoopTier 會關閉日誌上傳，因此節點不會將日誌傳送至 Tailscale 的日誌服務。

節點也會將每行日誌傳送給服務。服務會從日誌行移除驗證金鑰與加入密鑰。
它將最後幾行保留在記憶體中，並以 debug 層級將日誌行寫入自己的 tracing。
它不會另行寫入節點日誌檔案。

服務上的 `TS_DEBUG_*` 環境變數會增加節點日誌的詳細程度。這是操作人員的偵錯選擇。
額外細節會寫入狀態目錄中的本機環形緩衝區。偵錯工作階段結束後，請移除此變數。

## macOS 區域網路權限

內嵌網路在區域網路上傳送單點傳播流量。macOS 要求取得「區域網路」權限才能傳送此流量。
macOS 會將權限授予應用程式。服務二進位檔案沒有自己的套件身分。
因此，它會在啟動它的應用程式的權限下執行。

請透過以下兩種方式之一啟動服務：

1. 在 Terminal.app 中執行 `lptr service run`。Terminal.app 持有授權。服務在該授權下運作。
2. 將二進位檔案放入應用程式套件中發行。套件在其 `Info.plist` 中宣告 `NSLocalNetworkUsageDescription`。
   macOS 隨後會向使用者要求權限。

ssh 工作階段與啟動代理程式沒有授權。在這種情況下，macOS 不會顯示提示。
它會直接丟棄服務的 LAN 單點傳播流量，不顯示訊息。因此，內嵌網路無法連上區域網路的控制伺服器。
加入作業會回報連線失敗。

## 安全性

如需回報弱點，請閱讀 [SECURITY.md](SECURITY.md)。

## 授權條款

LoopTier 採用 [Apache 授權條款 2.0 版](LICENSE-APACHE)。
