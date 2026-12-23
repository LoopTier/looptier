# Korean catalog for LoopTier CLI. Mirrors en/lptr.ftl key for key.

# -- Field labels --
label-point-id = 포인트 ID
label-name = 이름
label-public-key = 공개 키
label-key-residency = 키 상주 유형
label-can-control = 제어 가능
label-can-be-controlled = 제어될 수 있음
label-capabilities = 기능
bool-yes = 예
bool-no = 아니요
capabilities-none = 없음
residency-software = 소프트웨어
residency-secure-enclave = Secure Enclave

# -- Error prefix --
error-prefix = 오류

# -- Daemon and identity errors --
error-trust-store = 신뢰 저장소 오류: { $detail }
error-lock-held = 이 데이터 디렉터리에서 다른 서비스 인스턴스가 이미 실행 중입니다
error-io = { $context }: { $detail }
error-corrupt-identity = ID 파일이 손상되었습니다: { $path }: { $detail }
error-missing-key-with-trust = 키 파일을 찾을 수 없습니다: { $path }. 신뢰 파일이 존재하므로 서비스는 새 ID를 생성하지 않습니다. 키 파일을 복원하거나 신뢰 파일을 삭제한 후 다시 시작하세요.
error-loose-permissions = 키 파일 { $path }의 모드가 { $mode }입니다. 그룹 및 기타 사용자의 접근 권한을 제거해야 합니다. 실행: chmod go= { $path }
error-loose-dir-permissions = ID 디렉터리 { $path }의 모드가 { $mode }입니다. 그룹 및 기타 사용자의 접근 권한을 제거해야 합니다. 실행: chmod go= { $path }
error-identity-exists = ID 파일이 이미 존재합니다: { $path }
error-identity-v1 = ID가 사용이 중단된 버전 1 형식입니다. 다음 세 항목을 다른 위치로 옮긴 후 서비스를 다시 시작하세요: { $identity }, { $trust }, { $paths }. 네트워크 프로필은 그대로 유지됩니다. 항목을 옮긴 후 포인트를 다시 링크하세요.
error-identity-signer-unavailable = ID 파일 { $path }에 서명자 "{ $signer }"이(가) 지정되어 있습니다. 이 ID에는 해당 ID를 생성한 프로그램이 필요합니다. 서비스는 새 ID를 생성하지 않습니다.

# -- Informational messages --
error-no-data-dir = 데이터 디렉터리를 확인할 수 없습니다
error-unexpected-reply = 예상치 못한 응답

# -- Discovery output --
header-point = 포인트
header-address = 주소
header-port = 포트
msg-no-points-found = 포인트를 찾을 수 없습니다

# -- Ping output --
msg-ping-reply = 응답
msg-ping-timeout = 시간 초과
msg-ping-summary = 전송 { $sent }개, 수신 { $received }개
msg-ping-rtt-label = rtt
msg-ping-no-answer = 상대방이 응답하지 않았습니다

# -- Paths output --
header-network = 네트워크
header-latency = 지연 시간
msg-no-paths = 경로가 없습니다

# -- IPC errors --
error-no-link = 대상 포인트와의 링크가 없습니다. 먼저 `lptr control request <point>`를 실행하세요.
error-prefix-empty = 포인트 인수가 비어 있습니다
error-prefix-too-long = 포인트 인수가 너무 깁니다 ({ $len }자, 최대 { $max })
error-prefix-too-short = 포인트 접두사가 너무 짧습니다 ({ $len }자, 최소 { $min })
error-prefix-not-base32 = 포인트 인수에 base32 알파벳 이외의 문자가 포함되어 있습니다
error-already-pending = 링크 요청이 이미 대기 중입니다
error-link-exists = 대상과의 링크가 이미 있습니다
error-peer-link-exists = { $peer }이(가) 기존 링크를 보고했습니다. 해당 포인트에서 `lptr grant revoke`를 실행한 후 요청을 다시 보내세요.
error-cooldown-active = 대기 시간이 진행 중입니다: 다음 시도까지 { $remaining }초 남음
error-request-not-found = 요청을 찾을 수 없습니다: { $id }
error-wrong-state = 요청 { $id }의 상태가 { $state }입니다 (예상 상태: { $expected })
error-wrong-pick = 검증 선택이 잘못되었습니다. 링크가 완료되지 않았습니다.
error-verification-timeout = 검증 시간이 만료되었습니다
error-peer-binding-mismatch = 상대방의 ID가 대상과 일치하지 않습니다
error-target-not-found = 검색 결과에서 "{ $prefix }"와 일치하는 대상을 찾을 수 없습니다
error-version-mismatch = 버전이 일치하지 않습니다: 클라이언트 v{ $client_v }, 서버 v{ $server_v }. 업그레이드 후 서비스를 다시 시작하세요.
error-unknown-command = 알 수 없는 명령 "{ $cmd }"입니다. 서비스가 이전 버전일 수 있습니다. 업그레이드 후 다시 시작하세요.

# -- Transport errors --
error-transport = 전송 오류: { $detail }
error-transport-daemon-unavailable = DNS-SD 데몬을 사용할 수 없습니다: { $detail }
error-transport-registration-failed = DNS-SD 등록에 실패했습니다: { $detail }
error-transport-browse-failed = DNS-SD 검색에 실패했습니다: { $detail }
error-transport-all-unreachable = 상대방의 모든 주소에 연결할 수 없습니다
error-transport-bind-failed = 포트 { $port }에 바인딩하지 못했습니다: { $detail }
error-transport-bind-failed-no-port = 바인딩하지 못했습니다: { $detail }
error-transport-unknown-network = 알 수 없는 네트워크 "{ $detail }"입니다. 현재 "local"만 사용할 수 있습니다

# -- Link messages --
msg-overlay-peer-id = 상대방: { $peer }
msg-verification-emoji = { $emoji } - { $secs }초
header-status = 상태
header-last-seen = 마지막 접속
msg-no-control-links = 제어 링크가 없습니다
msg-no-grants = 부여한 제어 권한이 없습니다
msg-no-grant-requests = 대기 중인 요청이 없습니다
status-online = 온라인
status-offline = 오프라인
msg-link-complete = { $peer }와(과) 링크되었습니다
msg-link-failed = 링크에 실패했습니다: { $detail }
msg-point-removed = 포인트가 제거되었습니다
msg-point-removed-hint = 포인트를 다시 링크하려면 `lptr control request <point>` 또는 `lptr grant add <point>`를 실행하세요
msg-pick-prompt = 1, 2, 3 중에서 선택하세요:
msg-link-denied-or-failed = 대상이 요청을 거부했거나 검증에 실패했습니다
msg-link-cancelled = 링크 요청이 취소되었습니다
msg-link-cancelled-by-requester = 요청자가 링크 요청을 취소했습니다
error-ping-connection-failed = 상대방에 대한 연결이 실패했습니다

# -- Internal error codes --
error-internal = 내부 오류: { $detail }
error-handshake = 핸드셰이크 오류: { $detail }
error-invalid-params = 명령 매개변수가 유효하지 않습니다
error-invalid-params-detail = 명령 매개변수가 유효하지 않습니다: { $detail }

# -- Network output --
header-type = 유형
header-state = 상태
header-peer-name = 이름
header-presence = 접속 여부
label-state = 상태
label-type = 유형
label-interface-type = 인터페이스 유형
label-interface-name = 인터페이스 이름
label-local-ip = 로컬 IP
label-discovery = 검색
label-permission = 권한
label-settings-path = 설정
label-ips = IP
label-tailnet = Tailnet
label-auth-state = 인증 상태
label-virtual-ip = 가상 IP
label-hostname = 호스트 이름
label-network-name = 네트워크 이름
label-version = 버전
msg-network-peers-title = 네트워크 상대방
msg-no-network-peers = 네트워크 상대방이 없습니다
msg-network-added = "{ $name }" 네트워크를 추가했습니다 ({ $state })
error-unknown-network-name = 알 수 없는 네트워크 "{ $name }"입니다. 알려진 프로필: { $known }
error-peers-local = `network peers`는 local에 적용되지 않습니다. 대신 `point discover`를 사용하세요.
error-secret-empty = 비밀 값이 비어 있습니다. 표준 입력으로 전달하세요
error-duplicate-name = "{ $name }"이라는 이름의 프로필이 이미 존재합니다
error-join-failed = 참여에 실패했습니다: { $detail }

# -- SAS emoji names (64 entries, protocol v1) --
emoji-00 = 개
emoji-01 = 고양이
emoji-02 = 사자
emoji-03 = 말
emoji-04 = 유니콘
emoji-05 = 돼지
emoji-06 = 코끼리
emoji-07 = 토끼
emoji-08 = 판다
emoji-09 = 수탉
emoji-10 = 펭귄
emoji-11 = 거북이
emoji-12 = 물고기
emoji-13 = 문어
emoji-14 = 나비
emoji-15 = 꽃
emoji-16 = 나무
emoji-17 = 선인장
emoji-18 = 버섯
emoji-19 = 지구본
emoji-20 = 달
emoji-21 = 구름
emoji-22 = 불
emoji-23 = 바나나
emoji-24 = 사과
emoji-25 = 딸기
emoji-26 = 옥수수
emoji-27 = 피자
emoji-28 = 케이크
emoji-29 = 하트
emoji-30 = 스마일
emoji-31 = 로봇
emoji-32 = 모자
emoji-33 = 안경
emoji-34 = 렌치
emoji-35 = 산타
emoji-36 = 엄지척
emoji-37 = 우산
emoji-38 = 모래시계
emoji-39 = 시계
emoji-40 = 선물
emoji-41 = 전구
emoji-42 = 책
emoji-43 = 연필
emoji-44 = 클립
emoji-45 = 가위
emoji-46 = 자물쇠
emoji-47 = 열쇠
emoji-48 = 망치
emoji-49 = 전화기
emoji-50 = 깃발
emoji-51 = 기차
emoji-52 = 자전거
emoji-53 = 비행기
emoji-54 = 로켓
emoji-55 = 트로피
emoji-56 = 공
emoji-57 = 기타
emoji-58 = 트럼펫
emoji-59 = 종
emoji-60 = 닻
emoji-61 = 헤드폰
emoji-62 = 폴더
emoji-63 = 압정

# -- Status screen --
status-service-line = 서비스: { $state } (v{ $version }, 가동 시간 { $uptime }초)
status-links-line = 링크: 제어 { $control }개, 권한 부여 { $grant }개, 온라인 { $online }개
status-discovery-line = 검색: 광고 중 { $adv }
service-status-stopped = 서비스: 중지됨. 실행: lptr service run
service-status-not-responding = 서비스: 응답 없음
msg-wrong-pick = 잘못된 선택: 링크가 완료되지 않았습니다
msg-request-ended = 요청 { $id } { $state }

# -- Client connector errors --
error-no-service = 서비스가 실행되고 있지 않습니다. 실행: lptr service run
error-service-no-reply =
    { $secs ->
        [one] 서비스가 { $secs }초 안에 응답하지 않았습니다. 다시 실행: lptr service run
       *[other] 서비스가 { $secs }초 안에 응답하지 않았습니다. 다시 실행: lptr service run
    }
error-lost-connection = 서비스와의 연결이 끊어졌습니다
error-protocol = 프로토콜 오류: { $detail }
error-invalid-pick-number = 선택 번호가 유효하지 않습니다

error-wire-responder-exited = 링크 응답자가 교환이 완료되기 전에 종료되었습니다
error-expected-input = 선택 입력 메시지를 예상했습니다

error-peer-rejected = 상대방이 연결을 거부했습니다. 상대방이 이 기기를 제거했을 수 있습니다. `lptr point remove <point>`를 실행한 후 새 `lptr control request`를 보내세요.
error-dial-failed = 연결에 실패했습니다: { $detail }
error-dial-walk-timeout =
    { $secs ->
        [one] { $secs }초 안에 응답한 후보가 없습니다
       *[other] { $secs }초 안에 응답한 후보가 없습니다
    }
error-peer-version =
    { $upgrade ->
        [self] 상대방은 프로토콜 버전 { $theirs }을(를) 사용하고 이 포인트는 프로토콜 버전 { $ours }을(를) 사용합니다. 이 포인트의 lptr를 업그레이드하세요.
       *[peer] 상대방은 프로토콜 버전 { $theirs }을(를) 사용하고 이 포인트는 프로토콜 버전 { $ours }을(를) 사용합니다. 상대방의 lptr를 업그레이드하세요.
    }

# -- Link and grant output --
header-link = 링크
header-kind = 종류
header-request-id = ID
header-remaining = 남은 시간
header-since = 링크 시각
header-granted = 부여 시각
header-processes = 프로세스
link-none = -
link-control = 제어
link-grant = 권한 부여
link-both = 모두
kind-control = 제어
kind-grant = 권한 부여
error-no-grant = 해당 포인트에 부여한 제어 권한이 없습니다
error-no-provider = 대상 포인트가 { $capability } 기능을 제공하지 않습니다
msg-grant-exists = { $peer }이(가) 이미 이 포인트를 제어하고 있습니다
msg-grant-complete = 이제 { $peer }이(가) 이 포인트를 제어할 수 있습니다
msg-grant-revoked = { $peer } ({ $name })에게 부여한 제어 권한을 삭제했습니다
msg-grant-revoke-counts = 종료한 세션: { $sessions }개, 종료한 프로세스: { $processes }개
label-granted = 부여 시각
label-status = 상태
label-address = 주소
label-network = 네트워크
label-processes = 프로세스
status-requests-line = 요청: 대기 중 { $pending }개
status-sessions-line = 세션: { $sessions }개
status-processes-line = 프로세스: { $processes }개

# -- Removed commands --
usage-removed-use-control = 이 명령은 제거되었습니다. 대신 `control`을 사용하세요.
usage-removed-use-grant = 이 명령은 제거되었습니다. 대신 `grant`를 사용하세요.
usage-point-list-removed = `point list`는 제거되었습니다. `control list`, `grant list` 또는 `point discover`를 사용하세요.

msg-discovery-no-point = 근처에 포인트가 없습니다
msg-discovery-points-nearby = 근처에 포인트가 { $count }개 있습니다

# -- The terminal command --
error-cwd-missing = 작업 디렉터리가 대상 포인트에 존재하지 않습니다
error-cwd-unreadable = 대상 포인트가 그 작업 디렉터리를 읽을 수 없습니다
error-spawn-failed = 대상 포인트가 명령을 시작할 수 없었습니다
error-session-lost = 대상 포인트와의 연결이 끊어졌습니다
error-exec-no-words = `--` 뒤에 명령이 없습니다
error-service-stopped-mid-stream = 명령이 실행되는 동안 서비스가 중지되었습니다
msg-exec-ended-by-signal = 명령이 시그널 { $number } ({ $name })로 종료되었습니다
msg-exec-stopped = 명령이 중지되었습니다

# -- Terminal sessions --
header-shell = 셸
header-directory = 디렉터리
header-created = 생성 시각
header-attached = 연결 수
msg-terminal-list-empty = 대상 포인트에서 실행 중인 터미널 세션이 없습니다
msg-terminal-holder-needs-restart = 대상 포인트의 세션 유지 프로세스가 다른 버전으로 실행 중입니다. 해당 터미널 세션을 사용하려면 이 프로세스를 다시 시작하세요.
error-session-not-found = 대상 포인트에서 해당 이름 또는 ID의 터미널 세션이 실행 중이지 않습니다. ID를 지정하려면 '$3fa9c01b'처럼 '$'와 ID를 셸에서 따옴표로 묶어 입력하세요.
error-result-not-found = 해당 핸들의 결과가 대상 포인트에서 대기 중이지 않습니다. 결과는 한 번만 읽을 수 있으며 해당 터미널 세션이 종료되면 함께 사라집니다.
error-result-restarted = 대상 포인트의 세션 유지 프로세스가 다시 시작되어 결과 읽기가 끝났습니다. 결과를 읽으려면 명령을 다시 실행하세요.
error-name-in-use = 대상 포인트에서 해당 이름의 터미널 세션이 이미 실행 중입니다
error-shell-invalid = 대상 포인트에 해당 셸이 없거나 셸을 실행할 수 없습니다
error-pty-unavailable = 대상 포인트가 터미널 장치를 열 수 없었습니다
error-resource-exhausted = 대상 포인트가 세션에 사용할 프로세스 또는 파일 디스크립터를 확보할 수 없습니다
error-size-too-large = 터미널 크기가 제한을 벗어났습니다. 열과 행은 1~10000개이고 전체 셀 크기는 최대 16 MiB여야 합니다
error-holder-version = 대상 포인트의 세션 유지 프로세스가 다른 버전으로 실행 중입니다. 해당 터미널 세션을 사용하려면 이 프로세스를 다시 시작하세요.
error-holder-lost = 대상 포인트의 세션 유지 프로세스가 종료되어 해당 터미널 세션이 사라졌습니다
error-holder-lock = 포인트의 세션 유지 프로세스가 중지된 지 5초가 지나도 잠금을 유지합니다. 하위 프로세스는 계속 실행될 수 있습니다. 나중에 중지를 다시 실행하세요.
error-holder-unavailable = 대상 포인트의 세션 유지 프로세스가 시작되지 않았습니다. 대상 포인트의 서비스 로그에 원인이 나와 있습니다.
error-control-client = 제어 클라이언트는 키를 보내지 않습니다
error-not-a-terminal = 이 명령의 입력과 출력에는 터미널이 필요합니다. 터미널 없이 세션을 시작하려면 `terminal new -d`를 사용하세요.
error-detach-keys-invalid = 연결 해제 키 시퀀스 "{ $keys }"이(가) 올바르지 않습니다. ctrl-\,d와 같이 쉼표로 구분한 키 목록이나 값 none을 사용하세요.
error-config-invalid = 구성 파일 { $path }의 { $key }에 올바르지 않은 값이 있습니다
msg-attach-hint = 터미널 세션 { $name }에 연결했습니다. 연결을 해제하려면 { $keys }을(를) 누르세요.
msg-attach-hint-off = 터미널 세션 { $name }에 연결했습니다. 연결 해제 키는 꺼져 있습니다.
msg-detach-pending = 연결 해제 키: { $keys }을(를) 끝까지 입력하거나 다른 키를 눌러 둘 다 보내세요
msg-detached = 터미널 세션 { $name }에서 연결을 해제했습니다
msg-session-ended-code = 터미널 세션이 종료되었습니다. 셸이 코드 { $code }로 종료되었습니다
msg-session-ended-signal = 터미널 세션이 종료되었습니다. 셸이 시그널 { $signal }로 종료되었습니다
msg-session-stopped = 터미널 세션 { $name }을(를) 중지했습니다
msg-session-ended-still-running = 터미널 세션은 종료되었지만 셸은 프로세스 { $pid }로 계속 실행 중입니다
label-session-id = 터미널 세션 ID
label-shell = 셸
label-created = 생성 시각
label-attached = 연결 수
label-creator = 생성자
label-client = 클라이언트
kind-interactive = 대화형

# -- The process table --
header-id = ID
header-controller = 제어 포인트
header-started = 시작 시각
header-command = 명령
msg-no-processes = 프로세스가 없습니다
error-process-not-found = 이 서비스에는 해당 ID의 프로세스가 없습니다
state-starting = 시작
state-running = 실행
state-ending = 종료
kind-terminal = 터미널
kind-agent = 에이전트
label-process-id = 프로세스 ID
label-controller = 제어 포인트
label-started = 시작 시각
label-command = 명령
label-directory = 작업 디렉터리
label-pid = PID
msg-process-stopped = 프로세스 { $id }이(가) 시그널 { $number } ({ $name })로 종료되었습니다
msg-process-exited = 프로세스 { $id }이(가) 종료 코드 { $code }로 스스로 종료되었습니다
msg-process-still-running = 터미널 세션 { $id }은(는) 종료되었지만 셸은 프로세스 { $pid }로 계속 실행 중입니다
label-session = 터미널 세션

## The default Point and the network flag (English until the translation lands)
error-config-read = 구성 파일 { $path }을(를) 읽을 수 없습니다: { $detail }
error-config-syntax = 구성 파일 { $path }은(는) 올바른 TOML 문서가 아닙니다. 파일을 수정하거나 제거하세요.
error-config-write = 구성 파일 { $path }에 쓸 수 없습니다: { $detail }
error-no-config-dir = 구성 디렉터리를 확인할 수 없습니다. LPTR_CONFIG_DIR을(를) 디렉터리로 설정하세요.
error-no-default-point = 포인트가 지정되지 않았고 LPTR_POINT와 기본 포인트도 설정되지 않았습니다. 포인트를 지정하거나 `lptr point use <point>`로 기본 포인트를 설정하세요.
error-no-path-on-network = 네트워크 { $network }에 포인트로 가는 경로가 없습니다. 경로가 있는 네트워크: { $available }
error-point-ambiguous = "{ $prefix }"와(과) 일치하는 포인트가 둘 이상입니다: { $matches }. 장치 ID를 더 길게 지정하세요.
error-point-source-config = { $path }에 설정된 기본 포인트를 사용했습니다. `lptr point use <point>`를 실행하여 다른 기본 포인트를 설정하거나 `lptr point use --clear`를 실행하세요.
error-point-source-env = 포인트 "{ $value }"은(는) 환경 변수 LPTR_POINT에서 가져왔습니다. 환경 변수를 변경하거나 설정을 해제하세요.
error-point-unknown = 이 포인트가 제어하는 포인트 중 "{ $prefix }"와(과) 일치하는 포인트가 없습니다. `lptr control list`를 실행하여 목록을 확인하세요.
error-session-on-other-network = 포인트와의 세션은 네트워크 { $network }을(를) 통해 연결되어 있으며 열린 스트림이 있습니다. 먼저 해당 스트림을 종료하거나 --network 플래그를 생략하세요.
header-active = 활성
state-draining = 종료 대기
msg-default-point-cleared = 기본 포인트 { $name } ({ $short })의 설정을 해제했습니다. 현재 설정된 기본 포인트가 없습니다.
msg-default-point-none = 설정된 기본 포인트가 없습니다
msg-default-point-none-set = 기본 포인트가 설정되어 있지 않았습니다
msg-default-point-removed = 제거된 포인트가 기본 포인트였습니다. 현재 설정된 기본 포인트가 없습니다.
msg-default-point-set = 기본 포인트를 { $name } ({ $short })으(로) 설정했습니다
msg-default-point-show = 기본 포인트: { $name } ({ $short }), 출처: { $source }
msg-default-point-show-env = 기본 포인트: { $value }, 출처: { $source }
msg-point-from-config = 포인트: { $name } ({ $short })
msg-point-from-env = 포인트: { $value } (LPTR_POINT)

# Remote files
error-file-exists = { $path }이(가) 이미 있습니다
error-file-hash-mismatch = { $path }의 SHA-256이 양쪽 끝에서 다릅니다
error-file-io = { $path }에서 파일 작업이 실패했습니다 (오류 { $errno })
error-file-name-invalid = 대상 포인트에서 사용할 수 없는 이름입니다: { $path }
error-file-no-space = 디스크가 가득 찼습니다 (ENOSPC): { $path }
error-file-not-a-file = { $path }은(는) 파일이 아닙니다
error-file-not-a-folder = { $path }은(는) 폴더가 아닙니다
error-file-not-empty = 폴더 { $path }이(가) 비어 있지 않습니다
error-file-not-found = { $path }이(가) 대상 포인트에 없습니다
error-file-permission-denied = 권한이 거부되었습니다: { $path }
error-file-protected-folder = macOS가 { $path }을(를) 보호합니다. 대상 포인트에서 시스템 설정 > 개인정보 보호 및 보안 > 파일 및 폴더에서 LoopTier를 허용하세요
error-file-special = { $path }은(는) FIFO, 장치 또는 소켓입니다
error-file-target-silent = 대상 포인트가 10초 동안 아무것도 보내지 않아 명령이 중지되었습니다
header-modified = 수정일
header-size = 크기
kind-file = 파일
kind-folder = 폴더
kind-link = 링크
kind-other = 기타
label-children = 항목
label-kind = 종류
label-mode = 모드
label-modified = 수정일
label-path = 경로
label-size = 크기
label-target = 링크 대상
msg-file-moved = { $from }을(를) { $to }(으)로 이동했습니다
msg-file-plan-more = 그 외 { $count }개 경로
msg-file-plan-move = { $path }을(를) 이동합니다
msg-file-plan-remove = { $path }을(를) 제거합니다
msg-file-progress = { $bytes }바이트, { $rate }바이트/초, { $secs }초
msg-file-removed = { $path }을(를) 제거했습니다: 총 { $count }개 경로
msg-file-rm-stopped = { $path } 제거를 중지했습니다: 경로 { $count }개 제거됨, 나머지는 그대로입니다
msg-file-rm-stopped-no-count = 제거를 중지했습니다. 대상 포인트가 5초 안에 개수를 보내지 않았습니다.
msg-file-tree-skipped = { $status } { $rel }: { $reason }
usage-file-json-stdout = 로컬 파일로 -를 쓰면 --json을 사용할 수 없습니다. --json을 빼거나 로컬 파일을 지정하세요.
usage-file-mv-cross-point = file mv는 한 포인트에서 동작합니다. 원본과 대상이 두 포인트를 가리킵니다.
usage-file-mv-empty-path = file mv에는 양쪽에 경로가 필요합니다. 빈 경로는 파일을 가리키지 않습니다. 홈 폴더를 가리키려면 ~를 쓰세요.
usage-file-recursive-stdin = - (stdin)는 --recursive와 함께 사용할 수 없습니다. 로컬 폴더를 지정하세요.
usage-file-recursive-stdout = - (stdout)는 --recursive와 함께 사용할 수 없습니다. 로컬 폴더를 지정하세요.
usage-file-rm-empty-path = file rm에는 경로가 필요합니다. 빈 경로는 파일을 가리키지 않습니다. 홈 폴더를 가리키려면 ~를 쓰세요.

# Clipboard
error-clipboard-busy = 포인트의 클립보드가 사용 중입니다. 명령을 다시 실행하세요
error-clipboard-empty = 포인트의 클립보드가 비어 있습니다
error-clipboard-empty-text = 텍스트가 비어 있습니다. 클립보드를 비우는 것은 명령이 아닙니다
error-clipboard-hash-mismatch = 클립보드 항목이 전송 중에 바뀌어 해시가 일치하지 않습니다. 명령을 다시 실행하세요
error-clipboard-image-only = 포인트의 클립보드에 이미지가 있고 텍스트는 없습니다. 이미지를 저장하려면 --image <path>를 사용하세요
error-clipboard-image-stdout-json = --json과 --image -는 둘 다 표준 출력에 씁니다. --image에는 파일 경로를 지정하세요
error-clipboard-no-data-control = 포인트의 디스플레이 세션이 서비스에 클립보드 접근을 허용하지 않습니다. GNOME 세션은 data-control 프로토콜을 제공하지 않습니다
error-clipboard-no-display = 포인트에 디스플레이 세션이 없어 클립보드도 없습니다. 포인트의 데스크톱 세션에 로그인하세요
error-clipboard-no-text = 텍스트, --stdin 또는 --file <path>를 지정하세요
error-clipboard-not-png = 이미지가 PNG 파일이 아닙니다. 클립보드는 PNG 이미지만 받습니다
error-clipboard-not-text = 텍스트가 올바른 UTF-8이 아닙니다. 클립보드는 UTF-8 텍스트만 받습니다
error-clipboard-pasteboard-denied = macOS가 붙여넣기 보드 읽기를 거부했습니다. "다른 App에서 붙여넣기" 설정에서 서비스를 허용하세요
error-clipboard-text-and-input = --stdin 또는 --file을 사용할 때는 포인트만 지정하세요
error-clipboard-watch-image-folder = --watch를 사용할 때 --image에는 폴더를 지정합니다. -는 사용할 수 없습니다
msg-clipboard-progress = { $bytes } 바이트, { $rate } 바이트/초, { $secs } 초
msg-clipboard-watch-busy = 변경 1건을 건너뛰었습니다: 포인트의 클립보드가 계속 사용 중이었습니다
msg-clipboard-watch-item = seq { $seq }, 보낸 곳 { $origin }: { $type }, { $size } 바이트
msg-clipboard-watch-mixed = seq { $seq }, 보낸 곳 { $origin }: 텍스트 { $text } 바이트와 이미지 { $image } 바이트
msg-clipboard-watch-skipped = seq { $seq }, 보낸 곳 { $origin }: 숨김 또는 일시적 항목을 건너뛰었습니다. --include-concealed로 표시합니다

# The service commands and the watch form
error-service-older = 서비스가 이 명령줄보다 이전 버전으로 실행 중입니다. 업그레이드 후 서비스를 다시 시작하세요.
header-change = 변경
kind-change-added = 추가
kind-change-updated = 갱신
kind-change-removed = 제거
error-watch-lagged = 감시가 서비스의 변경 사항을 따라가지 못했습니다. 최신 상태를 받으려면 다시 시작하세요.
error-terminal-list-watch-point = terminal list --watch는 이 포인트의 세션만 추적합니다. 포인트와 --network를 지정하지 말고 실행하세요.
msg-terminal-holder-running = 이 포인트의 세션 유지 프로세스가 실행 중입니다
msg-terminal-holder-absent = 이 포인트에서 실행 중인 세션 유지 프로세스가 없습니다
msg-terminal-list-empty-here = 이 포인트에서 실행 중인 터미널 세션이 없습니다
msg-terminal-holder-needs-restart-here = 이 포인트의 세션 유지 프로세스가 다른 버전으로 실행 중입니다. 해당 터미널 세션을 사용하려면 이 프로세스를 다시 시작하세요.
msg-terminal-list-watch-help = 상태를 표시한 후 명령을 중지할 때까지 각 변경 사항을 표시합니다. 감시는 이 포인트만 따라가므로 LPTR_POINT와 기본 포인트는 적용되지 않습니다.

# -- The session holder --
msg-holder-help = 포인트의 세션 유지 프로세스를 다시 시작하거나 중지합니다.
msg-holder-restart-help = 포인트의 세션 유지 프로세스를 중단 없이 설치된 바이너리로 옮깁니다. 각 세션은 셸, 화면, 스크롤백을 유지합니다.
msg-holder-restart-force-help = 검사에 실패하면 이전 세션 유지 프로세스를 중지하고 해당 세션을 종료합니다. 다음 요청이 새 세션 유지 프로세스를 시작합니다.
msg-holder-restart-dry-run-help = 다시 시작 검사만 실행하고 아무것도 변경하지 않습니다.
msg-holder-stop-help = 포인트의 세션 유지 프로세스를 중지하고 모든 터미널 세션과 에이전트 세션을 종료합니다.
msg-holder-stop-force-help = 세션 유지 프로세스와 함께 열려 있는 세션을 종료합니다.
msg-holder-stop-dry-run-help = 중지하면 종료될 세션을 나열하고 아무것도 중지하지 않습니다.
msg-holder-restarted =
    { $count ->
        [one] 세션 유지 프로세스가 { $count }개 세션을 유지하면서 { $millis }ms 안에 { $before }에서 { $after }로 중단 없이 이동했습니다
       *[other] 세션 유지 프로세스가 { $count }개 세션을 유지하면서 { $millis }ms 안에 { $before }에서 { $after }로 중단 없이 이동했습니다
    }
msg-holder-restart-forced =
    { $count ->
        [one] 검사에 실패하여 이전 세션 유지 프로세스가 중지되고 세션 { $count }개가 종료되었습니다. 새 세션 유지 프로세스가 포인트를 담당합니다
       *[other] 검사에 실패하여 이전 세션 유지 프로세스가 중지되고 세션 { $count }개가 종료되었습니다. 새 세션 유지 프로세스가 포인트를 담당합니다
    }
msg-holder-none = 포인트에서 실행 중인 세션 유지 프로세스가 없습니다
msg-holder-stopped =
    { $count ->
        [one] 세션 유지 프로세스가 중지되고 세션 { $count }개가 종료되었습니다
       *[other] 세션 유지 프로세스가 중지되고 세션 { $count }개가 종료되었습니다
    }
msg-holder-stop-dry-run =
    { $count ->
        [0] 중지해도 종료되는 세션이 없습니다
        [one] 중지하면 세션 { $count }개가 종료됩니다:
       *[other] 중지하면 세션 { $count }개가 종료됩니다:
    }
msg-holder-session = { $name } (${ $id }), { $kind }
msg-holder-session-terminal = 터미널 세션
msg-holder-session-agent = 에이전트 세션
msg-holder-restart-dry-run =
    { $count ->
        [one] 검사를 통과했습니다. 세션 유지 프로세스가 { $before }에서 { $after }로 이동해도 세션 { $count }개가 유지됩니다
       *[other] 검사를 통과했습니다. 세션 유지 프로세스가 { $before }에서 { $after }로 이동해도 세션 { $count }개가 유지됩니다
    }
msg-holder-restart-dry-run-failed =
    { $count ->
        [0] 검사에 실패했습니다. holder restart --force를 실행해도 종료되는 세션이 없습니다
        [one] 검사에 실패했습니다. holder restart --force를 실행하면 세션 { $count }개가 종료됩니다:
       *[other] 검사에 실패했습니다. holder restart --force를 실행하면 세션 { $count }개가 종료됩니다:
    }
msg-holder-old-runs = 이전 세션 유지 프로세스가 모든 세션과 함께 계속 실행 중입니다. 세션을 종료하고 새 세션 유지 프로세스를 시작하려면 다음을 실행하세요: lptr holder restart --force
warn-install-holder-socket-kept = 경고: 세션 유지 프로세스가 실행 중이므로 소켓 유닛이 이전 텍스트를 유지하고 세션도 유지됩니다. 새 텍스트는 세션 유지 프로세스가 종료된 후 설치할 때 적용됩니다. 지금 프로세스와 세션을 종료하려면 다음을 실행하세요: lptr service install --force
warn-install-holder-check = 경고: 검사에 실패하여 세션 유지 프로세스가 이전 빌드를 유지하고 세션도 유지됩니다. 세션을 종료하고 새 빌드를 시작하려면 다음을 실행하세요: lptr holder restart --force
error-restart-unsupported = 포인트의 세션 유지 프로세스가 중단 없이 다시 시작할 수 없는 버전으로 실행 중입니다
error-state-version = 새 바이너리가 실행 중인 세션 유지 프로세스의 저장된 상태를 읽을 수 없습니다
error-restart-failed = 새 바이너리가 시작되기 전에 세션 유지 프로세스를 다시 시작하지 못했습니다. 포인트의 세션 유지 프로세스 로그에 실패한 단계가 나와 있습니다.
error-restart-running = 세션 유지 프로세스를 다시 시작하는 다른 작업이 실행 중입니다. 작업이 끝나면 다시 시도하세요.
error-restart-input-stalled = 세션의 프로그램이 5초 동안 입력을 읽지 않아 세션 유지 프로세스가 다시 시작되지 않았습니다
error-sessions-open = 세션 유지 프로세스에 열려 있는 세션이 있으며 중지하면 종료됩니다. --dry-run으로 나열하거나 --force로 종료하세요.
error-service-holder-lock = 이 포인트의 세션 유지 프로세스가 서비스 중지 후 5초가 지나도 실행 중입니다. 프로세스를 종료한 후 명령을 다시 실행하세요.
error-service-socket-path = 세션 유지 프로세스 소켓 경로 { $path }이(가) 107바이트보다 깁니다. 더 짧은 데이터 디렉터리를 사용하세요.

# -- The agent commands --
msg-agent-help = 포인트의 코딩 에이전트를 등록하고 상태를 확인합니다.
msg-agent-list-help = 포인트의 에이전트와 가용성을 나열합니다.
msg-agent-show-help = 포인트의 에이전트 하나와 해당 필드 및 가용성을 표시합니다.
msg-agent-add-help = 포인트의 에이전트 레지스트리에 에이전트를 추가합니다.
msg-agent-set-help = 포인트의 에이전트 하나에 있는 필드를 변경합니다. ID와 유형은 변경할 수 없습니다.
msg-agent-remove-help = 포인트의 에이전트 레지스트리에서 에이전트 하나를 제거합니다.
msg-agent-point-help = 포인트(접두사 또는 전체 장치 ID)입니다. 지정하지 않으면 명령은 LPTR_POINT, 기본 포인트 또는 이 포인트를 사용합니다.
msg-agent-id-help = 에이전트 ID입니다. 소문자, 숫자, 하이픈으로 구성된 1~64자이며, 처음과 끝에는 하이픈을 사용할 수 없습니다.
msg-agent-type-help = 에이전트 유형: codex, claude, pi, opencode 또는 custom.
msg-agent-name-help = 표시 이름입니다. 1~64자입니다. 한 포인트의 두 에이전트는 대소문자를 구분하지 않고 같은 이름을 사용할 수 없습니다.
msg-agent-exec-help = 실행 파일의 절대 경로입니다. custom 에이전트에는 이 경로가 필요합니다.
msg-agent-arg-help = 시작 인수 하나입니다. 각 인수에 이 플래그를 순서대로 반복하세요.
msg-agent-env-help = KEY=VALUE 형식의 시작 환경 변수 하나입니다. 각 변수에 이 플래그를 반복하세요.
msg-agent-no-args-help = 모든 시작 인수를 제거합니다.
msg-agent-no-env-help = 모든 환경 변수를 제거합니다.
msg-agent-json-help = 출력을 JSON으로 표시합니다.
msg-agent-network-help = 이 네트워크에서만 세션을 엽니다: local 또는 네트워크 프로필 이름.
msg-agent-codex-home-help = Codex 홈 폴더(유형 codex).
msg-agent-profile-help = Codex 프로필(유형 codex).
msg-agent-config-dir-help = Claude Code 구성 폴더(유형 claude).
msg-agent-permission-mode-help = Claude Code 권한 모드: default, acceptEdits, plan, auto 또는 dontAsk(유형 claude).
msg-agent-agent-dir-help = Pi 에이전트 폴더(유형 pi).
msg-agent-session-dir-help = Pi 세션 폴더(유형 pi).
msg-agent-provider-help = Pi 공급자(유형 pi).
msg-agent-pi-model-help = Pi 모델 패턴이며 최대 256바이트입니다. 공급자에는 이 값이 필요합니다(유형 pi).
msg-agent-thinking-help = Pi 사고 수준: default, off, minimal, low, medium, high, xhigh 또는 max(유형 pi).
msg-agent-config-file-help = OpenCode 구성 파일(유형 opencode).
msg-agent-added = "{ $id }"을(를) 추가했습니다 ({ $type }, { $state })
msg-agent-changed = 변경됨: { $fields }
msg-agent-removed = "{ $id }"을(를) 제거했습니다
msg-agent-none = 이 포인트에 등록된 에이전트가 없습니다. 다음 명령으로 추가하세요: lptr agent add
header-agent = 에이전트
header-agent-name = 이름
header-availability = 가용성
header-version = 버전
label-agent-id = 에이전트 ID
label-executable = 실행 파일
label-agent-codex-home = Codex 홈
label-agent-profile = 프로필
label-agent-config-dir = 구성 폴더
label-agent-permission-mode = 권한 모드
label-agent-agent-dir = 에이전트 폴더
label-agent-session-dir = 세션 폴더
label-agent-provider = 공급자
label-agent-pi-model = 모델
label-agent-thinking = 사고 수준
label-agent-config-file = 구성 파일
label-arguments = 인수
label-environment = 환경
label-availability = 가용성
error-agent-duplicate = ID가 "{ $id }"인 에이전트가 이 포인트에 이미 있습니다
error-agent-duplicate-name = 이름이 "{ $name }"인 에이전트가 이 포인트에 이미 있습니다. 두 에이전트는 대소문자를 구분하지 않고 같은 이름을 사용할 수 없습니다
error-agent-unknown = ID가 "{ $id }"인 에이전트가 없습니다. 알려진 ID: { $known }
error-agent-busy = 에이전트 "{ $id }"에 실행 중인 세션이 있습니다: { $sessions }. 먼저 중지하세요
error-agent-unknown-type = 에이전트 유형 "{ $type }"을(를) 포인트에서 인식하지 못합니다. 해당 포인트의 lptr을 업데이트하세요
error-agent-invalid-params = 에이전트 매개변수가 규칙을 위반합니다: { $detail }
error-agent-registry-invalid = 에이전트 레지스트리를 구문 분석할 수 없습니다: { $detail }. 파일을 복구하거나 다른 위치로 옮기세요
usage-agent-id = 에이전트 ID "{ $id }"이(가) 유효하지 않습니다. 소문자, 숫자, 하이픈으로 구성된 1~64자를 사용하고, 처음과 끝에는 하이픈을 사용하지 마세요
usage-agent-custom-exec = custom 에이전트에는 --exec <path>가 필요합니다
usage-agent-exec-absolute = --exec 경로 "{ $path }"은(는) 절대 경로가 아닙니다. 전체 경로를 지정하세요
usage-agent-foreign-field = 유형 { $type }에는 --{ $flag }을(를) 사용할 수 없습니다. 사용할 수 있는 필드: { $flags }
usage-agent-select = "{ $value }"은(는) --{ $flag }의 값이 아닙니다. 다음 중 하나를 사용하세요: { $values }
usage-agent-env-form = "{ $value }"은(는) KEY=VALUE 형식이 아닙니다. KEY는 문자 또는 "_"로 시작하며 문자, 숫자, "_"만 포함할 수 있습니다
usage-agent-env-repeat = 환경 키 { $key }이(가) 두 번 지정되었습니다
usage-agent-set-no-field = agent set에는 변경할 필드가 하나 이상 필요합니다
usage-agent-pi-model-needed = Pi 공급자에는 모델이 필요합니다. --pi-model <pattern>을(를) 지정하세요
usage-agent-size = 에이전트 항목이 전송 프레임 본문 하나에 들어가지 않습니다. 인수와 환경 값의 수 또는 길이를 줄이세요

# -- Agent sessions --
msg-agent-session-help = 포인트의 에이전트 세션을 시작하고, 연결하고, 나열하고, 중지합니다.
msg-agent-session-new-help = 포인트의 디렉터리에서 에이전트 세션을 시작하고 해당 세션에 연결합니다.
msg-agent-session-attach-help = 포인트의 에이전트 세션에 연결합니다. ended 상태인 세션은 해당 유형의 재개 형식으로 다시 시작합니다.
msg-agent-session-list-help = 포인트의 에이전트 세션을 나열합니다.
msg-agent-session-show-help = 포인트의 에이전트 세션 하나와 해당 프로세스 및 클라이언트를 표시합니다.
msg-agent-session-send-help = 에이전트 세션의 입력에 프롬프트를 쓰고 Enter를 보냅니다.
msg-agent-session-interrupt-help = 에이전트 유형의 인터럽트 키를 에이전트 세션에 보냅니다.
msg-agent-session-stop-help = 포인트의 에이전트 세션을 중지하고 해당 레코드를 제거합니다.
msg-agent-session-agent-help = 에이전트 ID입니다.
msg-agent-session-cwd-help = 포인트에 있는 세션 디렉터리의 절대 경로입니다.
msg-agent-session-branch-help = 시작 전에 체크아웃할 기존 브랜치입니다.
msg-agent-session-name-help = 세션 이름입니다. 1~64자이며, ':', '.', 제어 문자를 사용할 수 없고, 처음에 '-' 또는 '$'를 사용할 수 없습니다.
msg-agent-session-detached-help = 세션을 시작하고 연결하지 않은 채 즉시 돌아옵니다.
msg-agent-session-selector-help = 세션입니다. 이름 또는 셸에서 따옴표로 묶은 '$'와 ID입니다.
msg-agent-session-attach-selector-help = 세션입니다. 이름, '$'와 ID 또는 --agent와 함께 지정하는 '@'와 네이티브 세션 ID입니다.
msg-agent-session-all-help = 포인트의 에이전트 저장소에 있는 saved 세션을 추가합니다.
msg-agent-session-detach-keys-help = docker 형식의 연결 해제 키 시퀀스 또는 none입니다.
msg-agent-session-prompt-help = 줄 바꿈이 있는 프롬프트는 붙여넣기 형식으로 전송됩니다. '-'로 시작하는 프롬프트는 '--' 뒤에 쓰세요. 예: lptr agent session send task-1 -- "-v is a flag".
msg-agent-session-stdin-help = 표준 입력에서 전체 프롬프트를 읽고 붙여넣기 형식으로 보냅니다.
msg-agent-session-list-agent-help = 이 에이전트의 세션만 유지합니다.
msg-file-agent-help = 포인트의 한 폴더에서 에이전트 세션을 시작합니다. 경로가 없거나 파일이면 세션이 생기기 전에 실패합니다.
msg-file-agent-directory-help = 포인트의 폴더: [<point>:]<directory>. 폴더 링크를 따라갑니다.
header-branch = 브랜치
header-native = 네이티브
state-ended = ended
state-saved = saved
label-agent = 에이전트
label-branch = 브랜치
label-duration = 기간
label-holder-session = 유지 프로세스 세션
label-native-id = 네이티브 ID
msg-agent-session-started = { $name }
msg-agent-session-sent =
    { $bytes ->
       *[other] { $bytes }바이트를 보냈습니다
    }
msg-agent-session-interrupted = 인터럽트 키를 보냈습니다
msg-agent-session-stopped-signal = 에이전트가 시그널 { $signal }로 종료되었습니다
msg-agent-session-stopped-code = 에이전트가 스스로 코드 { $code }로 종료되었습니다
msg-agent-session-stopped-running = 세션은 닫혔지만 에이전트는 프로세스 { $pid }로 계속 실행 중입니다
msg-agent-session-stopped-ended = ended 상태인 세션의 레코드가 제거되었습니다
msg-agent-session-resumed = 세션 { $name }을(를) 해당 유형의 재개 형식으로 다시 시작했습니다
msg-agent-attach-hint = 에이전트 세션 { $name }에 연결했습니다. 연결을 해제하려면 { $keys }을(를) 누르세요.
msg-agent-attach-hint-off = 에이전트 세션 { $name }에 연결했습니다. 연결 해제 키는 꺼져 있습니다.
msg-agent-session-detached = 에이전트 세션 { $name }에서 연결을 해제했습니다
msg-agent-session-ended-code = 에이전트 세션이 종료되었습니다. 에이전트가 코드 { $code }로 종료되었습니다
msg-agent-session-ended-signal = 에이전트 세션이 종료되었습니다. 에이전트가 시그널 { $signal }로 종료되었습니다
msg-agent-session-ended-early = 세션 { $name }의 에이전트가 연결하기 전에 종료되었습니다. 다음 명령으로 종료 상태를 확인하세요: lptr agent session show { $args }
msg-agent-session-ended-early-resume = 세션 { $name }의 에이전트가 연결하기 전에 종료되었습니다. 다음 명령으로 종료 상태를 확인하세요: lptr agent session show { $args }. 다음 명령으로 다시 시작하세요: lptr agent session attach { $args }
msg-agent-session-closed = 에이전트 세션 { $name }을(를) 중지했습니다
msg-agent-session-list-empty = 대상 포인트에 에이전트 세션이 없습니다. 다음 명령으로 시작하세요: lptr agent session new
msg-agent-session-list-empty-here = 이 포인트에 에이전트 세션이 없습니다. 다음 명령으로 시작하세요: lptr agent session new
msg-agent-holder-needs-restart = 대상 포인트의 세션 유지 프로세스가 다른 버전으로 실행 중입니다. 에이전트 세션을 사용하려면 이 프로세스를 다시 시작하세요.
msg-agent-holder-needs-restart-here = 이 포인트의 세션 유지 프로세스가 다른 버전으로 실행 중입니다. 에이전트 세션을 사용하려면 이 프로세스를 다시 시작하세요.
msg-agent-store-warning = 에이전트 { $agent }의 saved 세션을 읽지 못했습니다: { $detail }
msg-agent-saved-left-out =
    { $count ->
       *[other] 목록에서 에이전트 { $agent }의 이전 saved 세션 { $count }개를 제외했습니다. 다음 명령으로 그중 하나에 연결하세요: lptr agent session attach '@<native-id>' --agent { $agent }
    }
error-agent-unavailable = 에이전트의 실행 파일을 실행할 수 없습니다: { $detail }. 다음 명령으로 확인하세요: lptr agent show
error-agent-not-a-terminal = 이 명령의 입력과 출력에는 터미널이 필요합니다. 터미널 없이 세션을 시작하려면 `agent session new -d`를 사용하세요.
error-agent-holder-version = 대상 포인트의 세션 유지 프로세스가 에이전트 세션을 지원하지 않는 버전으로 실행 중입니다. 에이전트 세션을 시작하려면 이 프로세스를 다시 시작하세요.
error-agent-holder-lost = 대상 포인트의 세션 유지 프로세스와 해당 에이전트 세션이 종료되었습니다. 다음 명령으로 ended 상태인 세션을 다시 시작하세요: lptr agent session attach
error-agent-input-stalled = 에이전트가 5초 동안 입력을 받지 않았습니다. 이전 입력은 에이전트에 남아 있습니다
error-agent-session-ended = 이 세션의 에이전트가 종료되었습니다. 다음 명령으로 다시 시작하세요: lptr agent session attach
error-agent-no-resume-form = custom 에이전트에는 재개 형식이 없으므로 해당 세션을 다시 시작할 수 없습니다. 다음 명령으로 새 세션을 시작하세요: lptr agent session new
error-agent-native-id-unknown = 이 세션의 네이티브 세션 ID를 알 수 없어 다시 시작할 수 없습니다. 다음 명령으로 새 세션을 시작하세요: lptr agent session new
error-agent-not-a-git-tree = 세션 디렉터리가 git 작업 트리가 아니므로 --branch가 적용되지 않습니다
error-agent-tree-dirty = 세션 디렉터리의 추적 파일에 변경 사항이 있습니다. --branch를 사용하기 전에 commit하거나 stash하세요
error-agent-branch-not-found = 브랜치가 없습니다. 사용할 수 있는 브랜치: { $detail }
error-agent-checkout-failed = git checkout에 실패했습니다: { $detail }
error-agent-checkout-timeout = git checkout이 60초 제한을 넘어서 서비스가 이를 중지했습니다. 세션 디렉터리가 두 브랜치 사이의 상태일 수 있습니다. 다음 명령으로 확인하세요: git status
error-agent-branch-name = '-'로 시작하는 브랜치 이름은 사용할 수 없습니다
error-agent-git-unavailable = 대상 포인트에서 서비스의 검색 경로에 git이 없습니다
error-agent-session-not-found = 대상 포인트에 해당 이름 또는 ID의 에이전트 세션이 없습니다. ID를 지정하려면 '$3fa9c01b'처럼 '$'와 ID를 셸에서 따옴표로 묶어 입력하세요.
error-agent-name-in-use = 대상 포인트에 해당 이름의 세션이 이미 있습니다. 에이전트 세션과 터미널 세션은 같은 이름 공간을 공유합니다
usage-agent-session-cwd-absolute = --cwd 경로 "{ $path }"은(는) 절대 경로가 아닙니다. 포인트의 전체 경로를 지정하세요
usage-agent-session-native-agent = @<native-id> 형식의 세션에는 --agent <agent>가 필요합니다
usage-agent-session-watch-point = agent session list --watch는 이 포인트의 세션만 따라갑니다. 포인트와 --network 없이 실행하세요.
usage-agent-session-watch-all = agent session list --watch는 에이전트 저장소의 saved 세션을 따라가지 않습니다. --all 없이 실행하세요.
usage-agent-session-prompt-both = 프롬프트를 인수 또는 --stdin 중 하나로만 지정하세요
usage-agent-session-prompt-none = 프롬프트를 인수 또는 --stdin으로 지정하세요
usage-agent-session-prompt-too-large = 프롬프트가 { $bytes }바이트입니다. 제한은 1000000바이트입니다
service-unit-written = 유닛 파일을 작성했습니다: { $path }
service-unit-rewritten = 유닛 파일을 다시 작성했습니다: { $path }. 서비스가 새 경로에서 다시 시작됩니다
service-plist-rewritten = plist를 다시 작성했습니다: { $path }. 서비스가 새 경로에서 다시 시작됩니다
service-linger-refused = 경고: 호스트가 linger를 거부했습니다. 마지막 로그아웃 시 서비스가 중지되므로 다음 명령을 실행하세요: loginctl enable-linger { $user }
service-uninstalled = 유닛 파일을 제거했습니다: { $path }. 데이터 디렉터리는 그대로 유지됩니다
service-manager-started = { $name }을(를) 활성화하고 시작했습니다
service-manager-stopped = { $name }을(를) 중지하고 비활성화했습니다. 재부팅 후에도 중지 상태로 유지됩니다
service-manager-restarted = { $name }을(를) 다시 시작했습니다
service-manager-line = 서비스 관리자: { $kind }, { $fields }
service-manager-unknown = 서비스 관리자: 알 수 없음 ({ $reason })
service-manager-not-installed = 설치되지 않음
service-manager-installed = 설치됨
service-manager-enabled = 활성화됨
service-manager-disabled = 비활성화됨
service-manager-pid = pid { $pid }
service-manager-restarts = 다시 시작한 횟수 { $count }
service-manager-last-exit = 마지막 종료 코드 { $code }
service-manager-last-signal = 마지막 종료 신호 { $signal }
service-binary-line = 바이너리: { $path }, 디스크의 버전 { $disk }, 실행 중 { $running }
service-binary-missing-line = binary: { $path }이(가) 없습니다. 실행 중인 빌드는 { $running }입니다
service-value-unknown = 알 수 없음
service-holder-line = holder: { $build }
msg-service-upgrade-help = 설치된 서비스와 해당 세션 유지 프로세스를 유닛에 지정된 경로의 빌드로 전환합니다. 모든 세션이 유지됩니다.
msg-service-upgrade-json-help = 결과를 JSON 형식으로 출력합니다.
msg-service-upgrade-not-installed = 설치된 서비스가 없습니다. 변경 사항이 없습니다. 서비스를 설치하려면 다음을 실행하세요: lptr service install
msg-service-upgrade-outside-manager = 서비스 관리자 밖에서 서비스가 실행 중입니다. 두 번째 서비스는 시작하지 않으며 변경 사항이 없습니다
msg-service-upgrade-other-binary = 유닛이 지정한 { $path }은(는) 이 프로그램이 아닙니다. 변경 사항이 없습니다
msg-service-upgrade-current = 빌드 { $build }이(가) 이미 적용되어 있습니다. 변경 사항이 없습니다
msg-service-upgraded =
    { $count ->
       *[other] 서비스를 { $before }에서 { $after }로 전환했습니다. 세션 { $count }개가 유지됩니다
    }
error-service-socket-not-started = { $error }. lptr-holder.socket을 중지한 후 다시 시작하는 작업도 실패했습니다: { $start }
error-service-upgrade-count-unknown = 세션 수를 알 수 없습니다: { $cause }
error-service-upgrade-sessions-open =
    { $count ->
       *[other] 이 포인트에 세션 { $count }개가 열려 있으며 이 업그레이드가 해당 세션을 종료합니다. 변경 사항이 없습니다
    }
service-count-doubt-other-process = 유닛의 주 프로세스가 아닌 프로세스가 응답했습니다
service-count-doubt-no-credential = 시스템이 서비스 연결에 해당하는 프로세스를 알려 주지 않았습니다
service-count-doubt-no-answer = 서비스가 사용할 수 있는 응답을 주지 않았습니다
service-count-doubt-holder-lock = 세션 유지 프로세스가 실행 중이지만 응답하는 서비스가 없습니다
service-count-doubt-holder-state = 서비스가 해당 세션 유지 프로세스의 세션 목록을 표시할 수 없습니다
msg-completions-help = 셸의 자동 완성 스크립트를 출력합니다. 그러면 Tab 키로 lptr의 명령, 하위 명령, 옵션을 자동 완성할 수 있습니다.
msg-completions-shell-help = 스크립트를 사용할 셸입니다.
msg-service-other-build-notice = notice: 서비스는 빌드 { $service }을(를) 사용하고 이 lptr는 빌드 { $client }을(를) 사용합니다. 서비스를 이 빌드로 전환하려면 다음을 실행하세요: lptr service upgrade
service-manual-setup = { $reason }. 수동 설치용 유닛 파일 텍스트가 이어서 표시됩니다
error-service-no-runtime-dir = XDG_RUNTIME_DIR이 설정되지 않아 이 세션에서 사용자 서비스 관리자에 연결할 수 없습니다
error-service-no-user-manager = 이 호스트에 systemd 사용자 서비스 관리자가 없습니다 ({ $condition })
service-condition-no-systemctl = PATH에 systemctl이 없습니다
service-condition-manager-state = systemctl --user is-system-running의 응답은 "{ $state }"입니다
error-service-foreground = 서비스 관리자 밖에서 서비스가 실행 중입니다. 먼저 그 서비스를 중지한 후 명령을 다시 실행하세요
error-service-not-installed = 서비스가 설치되지 않았습니다. 실행: lptr service install
error-service-manager-failed = { $tool }이(가) 코드 { $code }로 종료되었습니다
error-service-manager-failed-detail = { $tool }이(가) 코드 { $code }로 종료되었습니다: { $detail }
error-service-manager-unsupported = 이 플랫폼의 서비스 관리자는 아직 지원되지 않습니다. 실행: lptr service run
error-service-bootout-past-bound = launchctl bootout 후 { $secs }초가 지나도 launchd가 에이전트를 계속 보유하고 있습니다. launchd가 보고한 상태는 { $state }입니다
error-service-start-silent = 시작 후 { $secs }초 안에 서비스가 응답하지 않았습니다. 서비스 관리자가 보고한 상태는 { $state }입니다. 확인: lptr service status
error-service-sessions-open =
    { $count ->
        [one] 이 포인트에 세션 하나가 열려 있으며 이 명령이 해당 세션을 종료합니다. --force를 사용해 다시 실행하세요
       *[other] 이 포인트에 세션 { $count }개가 열려 있으며 이 명령이 해당 세션을 종료합니다. --force를 사용해 다시 실행하세요
    }
service-force-help = 이 포인트에서 열려 있는 세션을 종료합니다(Linux).
service-force-help-reinstall = 설치로 세션 유지 프로세스가 종료되는 경우 이 포인트에서 열려 있는 세션을 종료합니다(Linux).
service-help-example = 예: { $command }.
service-run-about = 포그라운드에서 서비스를 시작합니다.
service-run-log-level-help = 이 실행의 로그 수준: info, debug 또는 trace. RUST_LOG가 이 값을 덮어씁니다. service.toml의 log_level 키가 기본값입니다.
service-run-log-level-unknown = 알 수 없는 로그 수준 "{ $value }"입니다. info, debug 또는 trace를 사용하세요
service-logs-about = 시스템 로그에서 서비스 로그를 읽습니다.
service-logs-lines-help = 마지막 N개 줄을 표시합니다(기본값 100).
service-logs-follow-help = 새 줄을 계속 읽습니다.
service-logs-since-help = 기간(10m, 2h, 1d) 또는 타임스탬프(YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS) 이후의 줄을 표시합니다.
service-logs-since-invalid = "{ $value }"은(는) 기간(<N>m, <N>h, <N>d)이나 타임스탬프(YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS)가 아닙니다
service-logs-json-help = 한 줄에 JSON 객체 하나를 표시합니다.
error-service-sessions-unknown = 세션 수를 알 수 없습니다. 서비스가 { $secs }초 안에 수를 제공하지 않았거나 서비스 없이 세션 유지 프로세스가 실행 중입니다. 이 명령은 열려 있는 세션을 종료할 수 있습니다. --force를 사용해 다시 실행하세요
error-service-no-home = HOME이 설정되지 않아 유닛 폴더를 알 수 없습니다
error-service-io-run-tool = { $tool }을(를) 실행할 수 없습니다: { $error }
error-service-io-binary-path = 실행 중인 바이너리의 경로를 읽을 수 없습니다: { $error }
error-service-io-create-folder = { $path }을(를) 생성할 수 없습니다: { $error }
error-service-io-write-file = { $path }에 쓸 수 없습니다: { $error }
error-service-io-remove-file = { $path }을(를) 제거할 수 없습니다: { $error }
error-service-tool-missing = PATH에 { $tool }이(가) 없습니다. 서비스 로그는 해당 도구를 통해 읽습니다
error-service-busy = 서비스가 연결을 수락하지 않았습니다. 다음 명령으로 다시 시작하세요: lptr service run

# The management of an EasyTier network
usage-network-duplicate-peer = 상대방 URL { $url }이(가) 두 번 나타납니다
error-network-type-exists = 이 포인트에는 이미 { $type } 네트워크가 있습니다. 포인트는 이 유형의 네트워크를 하나만 가질 수 있습니다.
error-network-type-unsupported = 네트워크 { $name }은(는) Tailcat 네트워크이며 이 네트워크에서는 링크를 설정할 수 없습니다. Local, Tailscale 또는 EasyTier를 통해 포인트를 링크하세요.
usage-network-relay = 릴레이 값 "{ $value }"은(는) "public"도 DNS 이름도 아닙니다
msg-network-add-tailcat-help = Tailcat 네트워크를 추가합니다. 계정이나 제어 서버가 필요하지 않습니다.
msg-network-add-relay-help = 릴레이 소스입니다. Tailscale의 무료 릴레이 서버를 사용하려면 "public"을, 자체 릴레이 서버를 사용하려면 해당 DNS 이름을 지정합니다. 기본값은 "public"입니다.
msg-network-tailcat-notice =
    notice: 이 네트워크는 Tailscale의 무료 릴레이 서버(tailcat.dev)를 사용합니다.
      이 서버는 데이터 전송 속도를 제한하며 가동 시간을 보장하지 않습니다. Tailscale은 언제든지 접근을 종료할 수 있습니다.
      릴레이 서버는 포인트의 터널 키, 네트워크 주소 및 통신 시점을 볼 수 있습니다.
      데이터를 읽을 수는 없습니다. LoopTier는 모든 데이터를 종단 간 암호화합니다.
      자체 릴레이 서버 사용: lptr network set <name> --relay <host>
label-cause = 원인
label-tunnel-address = 터널 주소
label-relay = 릴레이
label-relay-region = 릴레이 지역
msg-network-state = "{ $name }": { $state }
msg-network-restarted = "{ $name }"을(를) 다시 시작했습니다 ({ $state })
msg-network-sessions-closed = 종료한 세션: { $count }개
error-network-stopped = 네트워크 "{ $name }"이(가) stopped 상태입니다. 시작하려면 `lptr network up { $name }`를 실행하세요.
msg-network-up-help = stopped 상태인 네트워크 프로필의 인스턴스를 시작합니다.
msg-network-down-help = 네트워크 프로필의 인스턴스를 중지하고 stopped 상태로 유지합니다. 이 네트워크를 통한 세션은 종료됩니다.
msg-network-reconnect-help = 네트워크 프로필의 인스턴스를 다시 시작합니다. 이 네트워크를 통한 세션은 종료됩니다.
msg-network-add-peer-help = 연결할 상대방 URL입니다. 상대방을 더 추가하려면 플래그를 반복하세요. 상대방을 지정하지 않으면 이 프로필이 네트워크의 첫 노드가 됩니다.
msg-network-set-help = 네트워크 프로필의 필드를 변경합니다. 실행 중인 인스턴스가 다시 시작되고 해당 세션이 종료됩니다.
msg-network-set-name-help = 프로필의 새 표시 이름입니다.
msg-network-set-secret-help = 새 네트워크 비밀 값을 표준 입력에서 읽습니다.
msg-network-set-peer-help = 새 목록에 포함할 상대방 URL입니다. 상대방을 더 추가하려면 플래그를 반복하세요. 이 목록이 저장된 목록을 대체합니다.
msg-network-set-address-help = 새 가상 주소입니다: "auto" 또는 CIDR.
msg-network-remove-help = 네트워크 프로필, 해당 인스턴스, 상태 폴더 및 경로 레코드를 제거합니다. 이 네트워크를 통한 세션은 종료됩니다.
usage-network-set-no-field = network set에는 최소한 하나의 필드가 필요합니다: --name, --secret-stdin, --peer, --address 또는 --hostname
msg-network-changed = 변경됨: { $fields }
msg-network-peer-url = 상대방: { $url }
msg-network-peer-status = 상대방: { $url } ({ $status })
msg-network-peer-cause = 상대방: { $url } ({ $status }: { $cause })
label-enabled = 활성화됨
header-path = 경로

# The login and the management of a Tailscale network
label-login-url = 로그인 URL
label-control = 제어
label-health = 상태
label-control-server = 제어 서버
msg-network-login-help = Tailscale 네트워크에 노드로 로그인합니다. 이 명령은 로그인 URL을 표시하고 노드가 네트워크에 참여할 때까지 기다립니다.
msg-network-logout-help = Tailscale 네트워크에서 노드를 로그아웃합니다. 제어 서버에서 노드 키를 만료시킵니다. 이 네트워크를 통한 세션은 종료됩니다.
msg-network-login-key-help = 표준 입력에서 인증 키를 읽습니다. 노드는 브라우저 없이 네트워크에 참여합니다.
msg-network-login-timeout-help = 최대 대기 시간(초)입니다. 기본값 0은 제한이 없음을 의미합니다. 제한 시간을 지나도 로그인은 계속 진행됩니다.
msg-network-login-url = 로그인 위치: { $url }
msg-network-login-state = "{ $name }": { $state }
msg-network-login-done = "{ $name }"이(가) joined 상태입니다 ({ $state }): { $ips }
msg-network-login-joined = 네트워크 "{ $name }"이(가) joined 상태입니다. 변경된 사항이 없습니다. 다시 로그인하려면 `lptr network logout { $name }`를 실행한 후 `lptr network login { $name }`를 실행하세요.
msg-network-login-hint = 로그인하려면 `lptr network login { $name }`를 실행하세요.
msg-network-logout-done = "{ $name }"에서 로그아웃했습니다 ({ $state })
msg-network-logout-key-stays = 머신 { $hostname }은(는) 유효한 키를 가진 상태로 제어 서버에 남습니다. 관리자가 제어 서버에서 제거할 수 있습니다.
msg-network-identity-changed = 노드 식별 정보가 변경되었습니다. 제어 서버에 새 머신이 등록되었습니다. 이전 머신은 관리자가 제거할 때까지 만료된 상태로 남습니다
error-login-failed = 로그인 실패: { $detail }
error-login-timeout = 로그인이 { $secs }초 안에 끝나지 않았습니다. 로그인은 계속 진행됩니다. 로그인 URL을 확인하려면 `lptr network show { $name }`를 실행하세요.
error-logout-failed = 로그아웃 실패: { $detail }. 노드 키는 제어 서버에서 유효한 상태로 유지됩니다.
error-needs-auth = 네트워크 "{ $name }"이(가) { $state } 상태입니다. 로그인하려면 `lptr network login { $name }`를 실행하세요.
error-control-server-change = 네트워크의 제어 서버는 변경할 수 없습니다. `lptr network logout`을 실행한 후 `lptr network login`을 실행하거나, `lptr network remove`를 실행한 후 `lptr network add`를 실행하세요.
msg-network-set-hostname-help = Tailscale 노드의 새 호스트 이름입니다. 노드에 즉시 적용되며 해당 세션은 유지됩니다.
msg-network-set-relay-help = Tailcat 네트워크의 새 릴레이 소스입니다. Tailscale의 무료 릴레이 서버를 사용하려면 "public"을, 자체 릴레이 서버를 사용하려면 해당 DNS 이름을 지정합니다. 터널 서버가 다시 시작됩니다.
msg-network-relay-changed =
    warning: 이 네트워크의 토큰이 변경되었습니다. 이전 토큰만 가진 포인트에는 Tailcat 경로가 없습니다.
      링크된 각 포인트에는 동일한 릴레이 소스가 필요합니다. 그때까지 각 포인트는 상대방의 제안을 "relay_differs" 원인으로 거부합니다.
error-join-failed-relay-saved =
    참여에 실패했습니다: { $detail }. 새 릴레이 소스가 저장되었으며 다음 시작 시 사용됩니다.
    { msg-network-relay-changed }
