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
error-accept = 연결 수락 중 오류가 발생했습니다: { $detail }
warn-discovery-unavailable = { $detail }. 이번 실행에서는 검색 기능을 사용할 수 없습니다. 서비스는 검색 기능 없이 계속 실행됩니다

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
msg-handshake-rejections-one = 지난 1초 동안 핸드셰이크 1건이 거부되었습니다
msg-handshake-rejections = 지난 1초 동안 핸드셰이크 { $count }건이 거부되었습니다
error-ping-connection-failed = 상대방에 대한 연결이 실패했습니다

# -- Internal error codes --
error-internal = 내부 오류: { $detail }
error-handshake = 핸드셰이크 오류: { $detail }
error-invalid-params = 명령 매개변수가 유효하지 않습니다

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
msg-process-exited = the process { $id } ended by itself with code { $code }
msg-process-still-running = the terminal session { $id } ended, and its shell still runs as process { $pid }
label-session = Session
