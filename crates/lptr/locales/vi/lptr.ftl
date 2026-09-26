# Vietnamese catalog for LoopTier CLI. Mirrors en/lptr.ftl key for key.

# -- Field labels --
label-point-id = ID điểm
label-name = Tên
label-public-key = Khóa công khai
label-key-residency = Nơi lưu khóa
label-can-control = Có thể điều khiển
label-can-be-controlled = Có thể bị điều khiển
label-capabilities = Khả năng
bool-yes = có
bool-no = không
capabilities-none = không có
residency-software = phần mềm
residency-secure-enclave = Secure Enclave

# -- Error prefix --
error-prefix = lỗi

# -- Daemon and identity errors --
error-trust-store = lỗi kho tin cậy: { $detail }
error-lock-held = một phiên bản dịch vụ khác đang chạy trong thư mục dữ liệu này
error-io = { $context }: { $detail }
error-corrupt-identity = tệp danh tính bị hỏng: { $path }: { $detail }
error-missing-key-with-trust = tệp khóa bị thiếu: { $path }. Tệp tin cậy đã tồn tại, nên dịch vụ sẽ không tạo danh tính mới. Khôi phục tệp khóa hoặc xóa tệp tin cậy để bắt đầu lại.
error-loose-permissions = tệp khóa { $path } có chế độ { $mode }; phải gỡ bỏ quyền truy cập của nhóm và người khác. Chạy: chmod go= { $path }
error-loose-dir-permissions = thư mục danh tính { $path } có chế độ { $mode }; phải gỡ bỏ quyền truy cập của nhóm và người khác. Chạy: chmod go= { $path }
error-identity-exists = tệp danh tính đã tồn tại: { $path }
error-identity-v1 = danh tính có dạng phiên bản 1 đã ngừng sử dụng. Di chuyển ba mục này sang vị trí khác, rồi khởi động lại dịch vụ: { $identity }, { $trust }, { $paths }. Các hồ sơ mạng được giữ nguyên. Liên kết lại các thiết bị sau khi di chuyển.
error-identity-signer-unavailable = tệp danh tính { $path } nêu trình ký "{ $signer }". Danh tính này cần chương trình đã tạo ra nó. Dịch vụ sẽ không tạo danh tính mới.

# -- Informational messages --
error-no-data-dir = không thể xác định thư mục dữ liệu
error-unexpected-reply = phản hồi không mong đợi
error-accept = lỗi chấp nhận kết nối: { $detail }
warn-discovery-unavailable = { $detail }; khám phá không khả dụng cho lần chạy này, dịch vụ vẫn tiếp tục mà không có nó

# -- Discovery output --
header-point = ĐIỂM
header-address = ĐỊA CHỈ
header-port = CỔNG
msg-no-points-found = không tìm thấy điểm nào

# -- Ping output --
msg-ping-reply = phản hồi
msg-ping-timeout = hết thời gian chờ
msg-ping-summary = đã gửi { $sent } gói thăm dò, đã nhận { $received }
msg-ping-rtt-label = rtt
msg-ping-no-answer = thiết bị ngang hàng không phản hồi

# -- Paths output --
header-network = MẠNG
header-latency = ĐỘ TRỄ
msg-no-paths = không có đường dẫn nào

# -- IPC errors --
error-no-link = không có liên kết với điểm đích. Trước tiên, hãy chạy `lptr control request <point>`.
error-prefix-empty = đối số điểm bị trống
error-prefix-too-long = đối số điểm quá dài ({ $len } ký tự, tối đa { $max })
error-prefix-too-short = tiền tố điểm quá ngắn ({ $len } ký tự, tối thiểu { $min })
error-prefix-not-base32 = đối số điểm chứa ký tự ngoài bảng chữ cái base32
error-already-pending = đã có một yêu cầu liên kết đang chờ xử lý
error-link-exists = đã có liên kết với đích
error-peer-link-exists = { $peer } báo đã có liên kết. Hãy chạy `lptr grant revoke` trên điểm đó, rồi gửi lại yêu cầu.
error-cooldown-active = đang trong thời gian chờ: còn { $remaining } giây nữa mới đến lần thử tiếp theo
error-request-not-found = không tìm thấy yêu cầu: { $id }
error-wrong-state = yêu cầu { $id } đang ở trạng thái { $state }, trạng thái mong đợi là { $expected }
error-wrong-pick = lựa chọn xác minh sai. Liên kết chưa hoàn tất.
error-verification-timeout = cửa sổ xác minh đã hết hạn
error-peer-binding-mismatch = danh tính của thiết bị ngang hàng không khớp với đích
error-target-not-found = không tìm thấy đích nào cho "{ $prefix }" trong kết quả khám phá
error-version-mismatch = phiên bản không khớp: máy khách v{ $client_v }, máy chủ v{ $server_v }. Khởi động lại dịch vụ sau khi nâng cấp.
error-unknown-command = lệnh không xác định "{ $cmd }". Dịch vụ có thể đang chạy phiên bản cũ hơn. Khởi động lại dịch vụ sau khi nâng cấp.

# -- Transport errors --
error-transport = lỗi truyền tải: { $detail }
error-transport-daemon-unavailable = dịch vụ nền DNS-SD không khả dụng: { $detail }
error-transport-registration-failed = đăng ký DNS-SD thất bại: { $detail }
error-transport-browse-failed = duyệt DNS-SD thất bại: { $detail }
error-transport-all-unreachable = mọi địa chỉ của thiết bị ngang hàng đều không thể truy cập
error-transport-bind-failed = gắn kết cổng { $port } thất bại: { $detail }
error-transport-bind-failed-no-port = gắn kết thất bại: { $detail }
error-transport-unknown-network = mạng không xác định "{ $detail }"; chỉ có "local" khả dụng

# -- Link messages --
msg-overlay-peer-id = thiết bị ngang hàng: { $peer }
msg-verification-emoji = { $emoji } - { $secs } giây
header-status = TRẠNG THÁI
header-last-seen = LẦN CUỐI THẤY
msg-no-control-links = không có liên kết điều khiển nào
msg-no-grants = không có quyền điều khiển nào đã cấp
msg-no-grant-requests = không có yêu cầu nào đang chờ xử lý
status-online = trực tuyến
status-offline = ngoại tuyến
msg-link-complete = đã liên kết với { $peer }
msg-link-failed = liên kết thất bại: { $detail }
msg-point-removed = đã xóa điểm
msg-point-removed-hint = để liên kết lại điểm, hãy chạy `lptr control request <point>` hoặc `lptr grant add <point>`
msg-pick-prompt = Chọn 1, 2 hoặc 3:
msg-link-denied-or-failed = đích đã từ chối hoặc xác minh thất bại
msg-handshake-rejections-one = đã từ chối 1 lần bắt tay trong giây vừa qua
msg-handshake-rejections = đã từ chối { $count } lần bắt tay trong giây vừa qua
error-ping-connection-failed = kết nối đến thiết bị ngang hàng thất bại

# -- Internal error codes --
error-internal = lỗi nội bộ: { $detail }
error-handshake = lỗi bắt tay: { $detail }
error-invalid-params = tham số lệnh không hợp lệ

# -- Network output --
header-type = LOẠI
header-state = TRẠNG THÁI
header-peer-name = TÊN
header-presence = HIỆN DIỆN
label-state = Trạng thái
label-type = Loại
label-interface-type = Loại giao diện
label-interface-name = Tên giao diện
label-local-ip = IP cục bộ
label-discovery = Khám phá
label-permission = Quyền
label-settings-path = Cài đặt
label-ips = Các IP
label-tailnet = Tailnet
label-auth-state = Trạng thái xác thực
label-virtual-ip = IP ảo
label-hostname = Tên máy chủ
label-network-name = Tên mạng
label-version = Phiên bản
msg-network-peers-title = Thiết bị ngang hàng trong mạng
msg-no-network-peers = không có thiết bị ngang hàng trong mạng
msg-network-added = đã thêm "{ $name }" ({ $state })
error-unknown-network-name = mạng không xác định "{ $name }"; các hồ sơ đã biết: { $known }
error-peers-local = `network peers` không áp dụng cho local. Thay vào đó, hãy dùng `point discover`.
error-secret-empty = bí mật bị trống; hãy chuyển nó đến đầu vào chuẩn
error-duplicate-name = hồ sơ có tên "{ $name }" đã tồn tại
error-join-failed = tham gia thất bại: { $detail }

# -- SAS emoji names (64 entries, protocol v1) --
emoji-00 = chó
emoji-01 = mèo
emoji-02 = sư tử
emoji-03 = ngựa
emoji-04 = kỳ lân
emoji-05 = heo
emoji-06 = voi
emoji-07 = thỏ
emoji-08 = gấu trúc
emoji-09 = gà trống
emoji-10 = chim cánh cụt
emoji-11 = rùa
emoji-12 = cá
emoji-13 = bạch tuộc
emoji-14 = bướm
emoji-15 = hoa
emoji-16 = cây
emoji-17 = xương rồng
emoji-18 = nấm
emoji-19 = địa cầu
emoji-20 = mặt trăng
emoji-21 = mây
emoji-22 = lửa
emoji-23 = chuối
emoji-24 = táo
emoji-25 = dâu tây
emoji-26 = bắp
emoji-27 = pizza
emoji-28 = bánh
emoji-29 = tim
emoji-30 = mặt cười
emoji-31 = rô-bô
emoji-32 = mũ
emoji-33 = kính mắt
emoji-34 = cờ-lê
emoji-35 = ông già nô-en
emoji-36 = thích
emoji-37 = cái ô
emoji-38 = đồng hồ cát
emoji-39 = đồng hồ
emoji-40 = quà tặng
emoji-41 = bóng đèn tròn
emoji-42 = sách
emoji-43 = viết chì
emoji-44 = kẹp giấy
emoji-45 = cái kéo
emoji-46 = ổ khóa
emoji-47 = chìa khóa
emoji-48 = búa
emoji-49 = điện thoại
emoji-50 = lá cờ
emoji-51 = xe lửa
emoji-52 = xe đạp
emoji-53 = máy bay
emoji-54 = tên lửa
emoji-55 = cúp
emoji-56 = banh
emoji-57 = ghi-ta
emoji-58 = kèn
emoji-59 = chuông
emoji-60 = mỏ neo
emoji-61 = tai nghe
emoji-62 = thư mục
emoji-63 = ghim

# -- Status screen --
status-service-line = dịch vụ: { $state } (v{ $version }, thời gian hoạt động { $uptime } giây)
status-links-line = liên kết: { $control } điều khiển, { $grant } cấp quyền, { $online } trực tuyến
status-discovery-line = khám phá: quảng bá { $adv }
service-status-stopped = dịch vụ: đã dừng. Bắt đầu bằng: lptr service run
service-status-not-responding = dịch vụ: không phản hồi
msg-wrong-pick = lựa chọn sai: liên kết chưa hoàn tất
msg-request-ended = yêu cầu { $id } { $state }

# -- Client connector errors --
error-no-service = không có dịch vụ nào đang chạy. Bắt đầu bằng: lptr service run
error-service-no-reply =
    { $secs ->
        [one] dịch vụ không trả lời trong { $secs } giây. Khởi động lại bằng: lptr service run
       *[other] dịch vụ không trả lời trong { $secs } giây. Khởi động lại bằng: lptr service run
    }
error-lost-connection = mất kết nối đến dịch vụ
error-protocol = lỗi giao thức: { $detail }
error-invalid-pick-number = số lựa chọn không hợp lệ

error-wire-responder-exited = bên phản hồi liên kết đã thoát trước khi trao đổi hoàn tất
error-expected-input = mong đợi một thông báo nhập lựa chọn
msg-link-cancelled = yêu cầu liên kết đã bị hủy
msg-link-cancelled-by-requester = bên yêu cầu đã hủy yêu cầu liên kết

error-peer-rejected = thiết bị ngang hàng đã từ chối kết nối. Thiết bị ngang hàng có thể đã xóa thiết bị này. Hãy chạy `lptr point remove <point>` rồi gửi `lptr control request` mới.
error-dial-failed = kết nối thất bại: { $detail }
error-dial-walk-timeout =
    { $secs ->
        [one] không có ứng viên nào trả lời trong { $secs } giây
       *[other] không có ứng viên nào trả lời trong { $secs } giây
    }
# -- Link and grant output --
header-link = LIÊN KẾT
header-kind = LOẠI
header-request-id = ID
header-remaining = CÒN LẠI
header-since = TỪ
header-granted = ĐÃ CẤP
header-processes = TIẾN TRÌNH
link-none = -
link-control = điều khiển
link-grant = cấp quyền
link-both = cả hai
kind-control = điều khiển
kind-grant = cấp quyền
error-no-grant = không có quyền điều khiển nào được cấp cho điểm đó
error-no-provider = điểm đích không cung cấp { $capability }
msg-grant-exists = { $peer } đã điều khiển điểm này
msg-grant-complete = { $peer } giờ có thể điều khiển điểm này
msg-grant-revoked = quyền điều khiển của { $peer } ({ $name }) đã bị thu hồi
msg-grant-revoke-counts = phiên đã đóng: { $sessions }, tiến trình đã kết thúc: { $processes }
label-granted = Đã cấp
label-status = Trạng thái
label-address = Địa chỉ
label-network = Mạng
label-processes = Tiến trình
status-requests-line = yêu cầu: { $pending } đang chờ
status-sessions-line = phiên: { $sessions }
status-processes-line = tiến trình: { $processes }

# -- Removed commands --
usage-removed-use-control = lệnh này đã bị xóa. Hãy dùng `control`.
usage-removed-use-grant = lệnh này đã bị xóa. Hãy dùng `grant`.
usage-point-list-removed = `point list` đã bị xóa. Hãy dùng `control list`, `grant list` hoặc `point discover`.

msg-discovery-no-point = không có điểm nào ở gần
msg-discovery-points-nearby = { $count } điểm ở gần

# -- The terminal command --
error-cwd-missing = thư mục làm việc không tồn tại trên điểm đích
error-cwd-unreadable = điểm đích không thể đọc thư mục làm việc đó
error-spawn-failed = điểm đích không thể khởi động lệnh
error-session-lost = kết nối đến điểm đích đã kết thúc
error-exec-no-words = không có lệnh nào theo sau `--`
error-service-stopped-mid-stream = dịch vụ đã dừng trong khi lệnh đang chạy
msg-exec-ended-by-signal = lệnh đã kết thúc bởi tín hiệu { $number } ({ $name })
msg-exec-stopped = lệnh đã dừng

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
header-controller = ĐIỀU KHIỂN
header-started = BẮT ĐẦU
header-command = LỆNH
msg-no-processes = không có tiến trình nào
error-process-not-found = không có tiến trình nào của dịch vụ này có ID đó
state-starting = khởi động
state-running = chạy
state-ending = kết thúc
kind-terminal = đầu cuối
kind-agent = tác nhân
label-process-id = ID tiến trình
label-controller = Điều khiển
label-started = Bắt đầu
label-command = Lệnh
label-directory = Thư mục
label-pid = PID
msg-process-stopped = tiến trình { $id } đã kết thúc bởi tín hiệu { $number } ({ $name })
msg-process-exited = the process { $id } ended by itself with code { $code }
msg-process-still-running = the terminal session { $id } ended, and its shell still runs as process { $pid }
label-session = Session
