# looptier-core

[English](README.md) | [简体中文](README.zh-Hans.md) | [繁體中文](README.zh-Hant.md) | [日本語](README.ja.md) | 한국어

여러 플랫폼을 지원하는 분산형 장치 연결 및 원격 제어 도구입니다.

LoopTier는 한 사용자의 장치 사이에서 터미널, 파일, 클립보드, 에이전트에 접근할 수 있게 합니다.
전송 계층은 장치가 서로 연결될 수 있게 합니다.
LoopTier는 애플리케이션 계층에서 장치 ID, 신뢰, 인가, 종단 간 암호화를 관리합니다.

## 상태

LoopTier는 개발 중입니다. `lptr` 명령은 Linux와 macOS에서 실행됩니다.
현재 릴리스는 사전 릴리스인 `v0.1.0-rc.6`입니다. 다음 각 플랫폼용 아카이브가 있습니다.

| 시스템 | 프로세서 | 요구 사항 |
| --- | --- | --- |
| Linux | x86_64, aarch64, armv7 | glibc 2.35 이상 |
| macOS | Apple silicon, Intel | macOS 13 이상 |

## 설치

다음 명령은 사전 릴리스인 `v0.1.0-rc.6`를 설치합니다.

```
curl -fsSL https://github.com/LoopTier/looptier-core/releases/download/v0.1.0-rc.6/install.sh | sh
```

다음 명령은 최신 안정 릴리스를 설치합니다. 첫 안정 릴리스가 나온 뒤부터 사용할 수 있습니다.
사전 릴리스는 최신 릴리스로 취급되지 않기 때문입니다.

```
curl -fsSL https://github.com/LoopTier/looptier-core/releases/latest/download/install.sh | sh
```

스크립트는 사용자의 플랫폼용 아카이브를 다운로드합니다.
아카이브의 SHA-256 값을 릴리스의 `SHA256SUMS` 파일과 비교합니다. 값이 다르면 아무것도 설치하지 않습니다.
`lptr`을 `~/.local/bin`에 넣습니다. 자동 완성 스크립트와 매뉴얼 페이지는 사용자의 홈 폴더 아래에 넣습니다.
root 권한이 필요하지 않으며 셸 설정 파일을 편집하지 않습니다.
설치 폴더가 `PATH`에 없으면 추가할 줄을 출력합니다.
마지막으로 `lptr service upgrade`를 실행합니다. 이 명령은 설치된 서비스를 새 빌드로 전환합니다.

스크립트는 다음 변수를 읽습니다.

- `LPTR_INSTALL_DIR`: 설치 폴더.
- `LPTR_VERSION`: 설치할 버전. 예: `0.1.0-rc.6`.

파이프 문자 뒤에서 `sh`에 변수를 설정하세요.

```
curl -fsSL https://github.com/LoopTier/looptier-core/releases/download/v0.1.0-rc.6/install.sh | LPTR_INSTALL_DIR="$HOME/bin" sh
```

### Homebrew

`LoopTier/homebrew-tap` 저장소에는 `lptr`의 Homebrew 포뮬러가 있습니다.
포뮬러는 표의 플랫폼 중 armv7을 제외한 모든 플랫폼을 지원합니다.
사전 릴리스의 포뮬러는 `prerelease` 브랜치에 있습니다. 기본 브랜치에는 각 안정 릴리스의 포뮬러가 들어갑니다.
Homebrew는 서비스를 시작하거나 새 빌드로 전환하지 않습니다.
처음 설치한 뒤에는 아래의 첫 단계를 따르세요. 업그레이드할 때마다 `lptr service upgrade`를 실행하세요.

### 첫 단계

1. 빌드의 버전과 커밋을 표시합니다.

   ```
   lptr --version
   ```

2. 서비스를 설치하고 시작합니다. Linux에서는 systemd 사용자 관리자가 서비스를 실행합니다.
   macOS에서는 launchd가 서비스를 실행합니다.

   ```
   lptr service install
   ```

3. 서비스 상태를 표시합니다.

   ```
   lptr service status
   ```

4. 이 장치의 포인트 ID를 표시합니다.

   ```
   lptr point self
   ```

macOS에서는 설치된 서비스의 내장 네트워크에 제한이 적용됩니다.
[macOS 로컬 네트워크 권한](#macos-로컬-네트워크-권한)을 읽으세요.

## 사용법

포인트는 사용자의 장치 한 대입니다. 한 포인트에서 다른 포인트를 제어하려면 먼저 두 포인트를 링크하세요.
다음 단계에서 제어 포인트는 제어 권한을 얻는 포인트입니다. 대상은 다른 포인트입니다.
양쪽 모두에서 서비스가 실행되어야 합니다.

1. 제어 포인트에서 `lptr point discover`를 실행합니다. 로컬 네트워크의 포인트를 찾습니다.
   Linux에서 로컬 검색을 사용하려면 양쪽 포인트에 Avahi 데몬이 필요합니다.
2. 제어 포인트에서 `lptr control request k7qm`을 실행합니다.
   `k7qm`을 대상의 포인트 ID의 앞 네 글자 이상으로 바꾸세요.
3. 대상에서 `lptr grant requests`를 실행합니다. 요청과 해당 ID를 목록으로 표시합니다.
4. 대상에서 `lptr grant allow 3fa9c01b`를 실행합니다. `3fa9c01b`를 요청 ID로 바꾸세요.
5. 제어 포인트에 기호가 한 줄로 표시됩니다. 대상에서 같은 기호가 있는 카드를 고르세요.

다음 표는 각 명령 그룹의 예를 하나씩 보여 줍니다. `k7qm`은 링크된 포인트를 나타냅니다.

| 예 | 결과 |
| --- | --- |
| `lptr service logs` | 서비스의 로그를 읽습니다. |
| `lptr point ping k7qm` | 보안 채널을 통해 포인트에 ping 프로브를 보냅니다. |
| `lptr control list` | 이 포인트가 제어하는 포인트를 목록으로 표시합니다. |
| `lptr grant list` | 이 포인트를 제어하는 포인트를 목록으로 표시합니다. |
| `lptr network list` | 네트워크 프로필을 목록으로 표시합니다. |
| `lptr process list` | 이 포인트가 제어 포인트를 위해 실행하는 프로세스를 목록으로 표시합니다. |
| `lptr status` | 상태 개요를 표시합니다. |
| `lptr terminal exec k7qm -- uname -a` | 포인트에서 명령 하나를 실행하고 그 출력을 표시합니다. |
| `lptr clipboard set k7qm hello` | 포인트의 클립보드를 텍스트로 설정합니다. |
| `lptr file ls k7qm:~` | 포인트 사용자의 홈 폴더 내용을 목록으로 표시합니다. |
| `lptr agent list k7qm` | 포인트의 코딩 에이전트를 목록으로 표시합니다. |
| `lptr holder restart --dry-run` | 세션 유지 프로세스의 다시 시작 검사를 실행하고 아무것도 변경하지 않습니다. |
| `lptr completions bash` | bash용 자동 완성 스크립트를 출력합니다. |

`lptr <group> --help`는 그룹의 명령이나 옵션을 목록으로 표시합니다.
`lptr <group> <command> --help`는 명령 하나의 설명을 표시합니다. 매뉴얼 페이지 `lptr.1`은 명령 그룹을 나열합니다.

## 소스에서 빌드 및 테스트

빌드에는 다음 도구가 필요합니다.

- Rust 1.95 이상. 릴리스 빌드는 Rust 1.99.0을 사용합니다.
- `PATH`에 있는 Go. 내장 Tailscale 노드는 Tailscale v1.106.3이며, 빌드에는 Go 1.27.4가 필요합니다.
  Go 버전이 다르면 빌드 과정에서 Go 1.27.4를 다운로드합니다.
  `lptr`이 지원하는 가장 오래된 macOS는 macOS 13입니다. 이는 Go 1.27의 최소 요구 버전입니다.
- C 컴파일러. 보안 채널의 `aws-lc-rs` 암호화 공급자에 필요합니다.
  이 공급자에는 cmake와 bindgen이 필요하지 않습니다.
- libclang. EasyTier 네트워크 빌드는 bindgen을 사용하며, bindgen에는 libclang이 필요합니다.
- `protoc`. 릴리스 빌드는 버전 28.3을 사용합니다. 변수 `PROTOC`를 프로그램의 경로로 설정하세요.
- Git 하위 모듈 `third_party/libtailscale`.

소스를 받아 `lptr`을 빌드합니다.

```
git clone --recurse-submodules https://github.com/LoopTier/looptier-core
cd looptier-core
cargo build --locked --release --package lptr
```

프로그램은 `target/release/lptr`에 있습니다.

배포하는 빌드는 `--all-features`를 사용하지 않습니다. `lptr-transport`의 기능 세 가지는 테스트 전용입니다.
`tsnet-test-hooks`, `close-test-hooks`, `easytier-test-hooks`입니다.
다른 crate에는 `test-hooks`와 `test-util`이라는 테스트 기능이 있습니다.
Cargo는 `--all-features`에서 기능을 제외하는 방법을 제공하지 않습니다.
따라서 이 플래그는 테스트 훅을 바이너리에 넣습니다. 릴리스 산출물은 기본 기능으로 빌드하세요.
증거 수집용 테스트 실행은 기본 기능 구성과 기능을 끈 구성을 사용합니다.

작업 공간을 빌드하고 테스트를 실행합니다. 테스트에는 `cargo-nextest`가 필요합니다.

```
cargo build --workspace
cargo nextest run
```

통합 테스트에는 headscale 테스트 픽스처가 필요합니다.
테스트는 먼저 `HEADSCALE_PATH` 환경 변수를 읽습니다. 그다음 `~/.cache/looptier-test/net-env/headscale`을 찾습니다.
픽스처가 없으면 테스트 모음이 실패합니다. 이처럼 명확한 실패는 의도한 동작입니다.
테스트를 건너뛰면 문제가 있는 호스트에서 오버레이 테스트가 실행되지 않는 사실이 숨겨지기 때문입니다.

## 버전

0.x 릴리스는 통신 프로토콜 버전의 호환성을 보장하지 않습니다.
서로 다른 0.x 릴리스를 사용하는 두 장치는 연결되지 않을 수 있습니다.
각 장치에서 같은 릴리스를 사용하세요. `CHANGELOG.md`는 각 릴리스의 변경 사항을 나열합니다.

## 보안 채널

모든 연결은 8바이트 평문 프리앰블로 시작합니다.
프리앰블에는 매직 워드 `LPTR`, 프로토콜 버전 5, 다이얼 의도 바이트 하나가 들어갑니다.
의도는 링크 다이얼 또는 링크된 다이얼입니다.
리스너는 TLS 바이트를 읽기 전에 프리앰블을 읽고 정책을 선택합니다.

프리앰블 다음에는 TLS 1.3 핸드셰이크가 이어집니다.
양쪽은 X.509 인증서 대신 원시 공개 키(RFC 7250)를 제시합니다.
애플리케이션 프로토콜 이름은 `lptr/2`이며, 양쪽 모두 이 이름을 요구합니다.
서명 방식은 `ecdsa_secp256r1_sha256`입니다. 키 교환은 X25519를 제공합니다.
공급자가 양자 내성 하이브리드 그룹을 제공하면 이를 우선합니다.

내부 프로토콜의 프레임은 TLS 바이트 스트림을 통해 전달됩니다.
TLS 레코드 계층이 암호화, 재전송 공격 방지, 키 갱신을 담당합니다.

## 장치 ID

장치 키는 P-256 서명 키입니다. 포인트 ID는 공개 키 문서의 SHA-256 해시를 base32로 나타낸 값입니다.
개인 키는 서명자 인터페이스 뒤에 유지됩니다.
인터페이스는 공개 키, 서명, 키의 위치를 제공합니다. 개인 키 바이트는 반환하지 않습니다.

ID 파일은 데이터 디렉터리의 `identity/identity.toml`입니다.
스키마 버전 2와 서명자 이름을 저장합니다. 공개 키, 표시 이름, 생성 시각도 저장합니다.
소프트웨어 서명자는 개인 키를 이 파일에 저장합니다. 다른 서명자는 직접 키를 보유하며 파일에 키를 쓰지 않습니다.

## 데이터 디렉터리

LoopTier는 Linux에서 장치 ID를 `$XDG_DATA_HOME/looptier/identity/` 아래에 저장합니다.
macOS에서는 `~/Library/Application Support/LoopTier/identity/` 아래에 저장합니다.

Linux에서는 `looptier/identity/` 디렉터리를 시스템 백업에서 제외하세요.
이 디렉터리에는 복제하면 안 되는 개인 키 자료가 들어 있습니다.
macOS에서는 서비스가 Time Machine 제외 속성을 자동으로 설정합니다.

## 내장 네트워크 상태 및 로그

각 내장 네트워크는 데이터 디렉터리 아래에 자체 상태 디렉터리를 둡니다.
내장 Tailscale 노드는 자체 디렉터리를 비공개로 설정합니다. 모드는 0700입니다.
서비스를 실행하는 사용자만 이 디렉터리를 읽을 수 있습니다.

노드는 자체 로그 링을 해당 디렉터리에 씁니다. 링에 저장하는 텍스트 양에는 한도가 있으며, 텍스트는 장치에 남습니다.
LoopTier는 로그 업로드를 끄므로 어떤 노드도 Tailscale 로그 서비스에 로그를 보내지 않습니다.

노드는 로그의 각 줄을 서비스에도 보냅니다. 서비스는 해당 줄에서 인증 키와 참여 비밀 값을 제거합니다.
마지막 줄들을 메모리에 보관합니다. 해당 줄을 자체 tracing에 debug 수준으로 기록합니다.
별도의 노드 로그 파일은 쓰지 않습니다.

서비스의 `TS_DEBUG_*` 환경 변수는 노드 로그의 상세 수준을 높입니다.
운영자가 디버깅을 위해 선택하는 설정입니다. 추가 세부 정보는 상태 디렉터리의 로컬 링에 들어갑니다.
디버깅 세션이 끝나면 변수를 제거하세요.

## macOS 로컬 네트워크 권한

내장 네트워크는 로컬 네트워크에서 유니캐스트 트래픽을 보냅니다.
macOS는 이 트래픽에 로컬 네트워크 권한을 요구합니다. macOS는 애플리케이션에 권한을 부여합니다.
서비스 바이너리는 자체 번들 ID가 없습니다. 따라서 서비스를 시작하는 애플리케이션의 권한으로 실행됩니다.

다음 두 방법 중 하나로 서비스를 시작하세요.

1. Terminal.app에서 `lptr service run`을 실행합니다. Terminal.app이 권한을 가집니다.
   서비스는 이 권한으로 작동합니다.
2. 바이너리를 애플리케이션 번들에 넣어 배포합니다.
   번들은 `Info.plist`에 `NSLocalNetworkUsageDescription`을 선언합니다. 그러면 macOS가 사용자에게 권한을 요청합니다.

ssh 세션과 실행 에이전트에는 권한이 없습니다. 이 경우 macOS는 권한 요청을 표시하지 않습니다.
서비스의 LAN 유니캐스트 트래픽을 알림 없이 버립니다.
따라서 내장 네트워크가 로컬 네트워크의 제어 서버에 연결되지 못합니다. 참여 과정에서 연결 실패를 보고합니다.

## 보안

취약점을 보고하려면 [SECURITY.md](SECURITY.md)를 읽으세요.

## 라이선스

LoopTier는 [Apache 라이선스 버전 2.0](LICENSE-APACHE)에 따라 배포됩니다.
