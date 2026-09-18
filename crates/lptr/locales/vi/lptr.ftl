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
error-identity-v1 = danh tính có dạng phiên bản 1 đã ngừng sử dụng. Di chuyển ba mục này sang vị trí khác, rồi khởi động lại dịch vụ: { $identity }, { $trust }, { $paths }. Các hồ sơ mạng được giữ nguyên. Ghép cặp lại các thiết bị sau khi di chuyển.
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
error-no-link = điểm đích chưa được ghép cặp. Trước tiên, hãy chạy `lptr control request <point>`.
error-prefix-empty = đối số điểm bị trống
error-prefix-too-long = đối số điểm quá dài ({ $len } ký tự, tối đa { $max })
error-prefix-too-short = tiền tố điểm quá ngắn ({ $len } ký tự, tối thiểu { $min })
error-prefix-not-base32 = đối số điểm chứa ký tự ngoài bảng chữ cái base32
error-already-pending = đã có một yêu cầu ghép cặp đang chờ xử lý
error-link-exists = đích đã được ghép cặp
error-cooldown-active = đang trong thời gian chờ: còn { $remaining } giây nữa mới đến lần thử tiếp theo
error-request-not-found = không tìm thấy yêu cầu: { $id }
error-wrong-state = yêu cầu { $id } đang ở trạng thái { $state }, trạng thái mong đợi là { $expected }
error-wrong-pick = lựa chọn xác minh sai. Việc ghép cặp chưa hoàn tất.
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
msg-no-control-links = không có điểm nào đã ghép cặp
msg-no-grant-requests = không có yêu cầu nào đang chờ xử lý
status-online = trực tuyến
status-offline = ngoại tuyến
msg-link-complete = đã ghép cặp với { $peer }
msg-link-failed = ghép cặp thất bại: { $detail }
msg-point-removed = đã xóa điểm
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
status-links-line = links: { $control } control, { $grant } grant, { $online } online
status-discovery-line = khám phá: quảng bá { $adv }
service-status-stopped = dịch vụ: đã dừng. Bắt đầu bằng: lptr service run
service-status-not-responding = dịch vụ: không phản hồi
msg-wrong-pick = lựa chọn sai: việc ghép cặp chưa hoàn tất
msg-request-ended = yêu cầu { $id } { $state }

# -- Client connector errors --
error-no-service = không có dịch vụ nào đang chạy. Bắt đầu bằng: lptr service run
error-service-no-reply = dịch vụ không trả lời trong { $secs } giây. Khởi động lại bằng: lptr service run
error-lost-connection = mất kết nối đến dịch vụ
error-protocol = lỗi giao thức: { $detail }
error-invalid-pick-number = số lựa chọn không hợp lệ

error-wire-responder-exited = bên phản hồi ghép cặp đã thoát trước khi trao đổi hoàn tất
error-expected-input = mong đợi một thông báo nhập lựa chọn
msg-link-cancelled = yêu cầu ghép cặp đã bị hủy
msg-link-cancelled-by-requester = bên yêu cầu đã hủy yêu cầu ghép cặp

error-peer-rejected = thiết bị ngang hàng đã từ chối kết nối. Thiết bị ngang hàng có thể đã xóa thiết bị này. Hãy chạy `lptr point remove <point>` rồi gửi `lptr control request` mới.
error-dial-failed = kết nối thất bại: { $detail }
error-dial-walk-timeout = không có ứng viên nào trả lời trong { $secs } giây
msg-discovery-no-point = không có điểm nào ở gần
msg-discovery-points-nearby = { $count } điểm ở gần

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
