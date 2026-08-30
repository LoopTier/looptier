# Vietnamese catalog for LoopTier CLI. Mirrors en/lptr.ftl key for key.

# -- Field labels --
label-point-id = ID điểm
label-name = Tên
label-public-key = Khóa công khai
label-can-control = Có thể điều khiển
label-can-be-controlled = Có thể bị điều khiển
label-capabilities = Khả năng
bool-yes = có
bool-no = không
capabilities-none = không có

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
error-no-identity = không có danh tính nào. Chạy `lptr service run` để tạo một danh tính.

# -- Informational messages --
msg-service-started = dịch vụ đã khởi động: { $id } ({ $name })
service-ready = dịch vụ đã sẵn sàng: { $id }, cổng { $port }
error-no-data-dir = không thể xác định thư mục dữ liệu
error-service = lỗi dịch vụ: { $detail }
error-unexpected-reply = phản hồi không mong đợi
error-create-runtime = tạo môi trường chạy bất đồng bộ: { $detail }
error-signal-handler = bộ xử lý tín hiệu: { $detail }
error-accept = lỗi chấp nhận kết nối: { $detail }
warn-registration-unavailable = { $detail }; dịch vụ sẽ thử lại trong nền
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

# -- Paths output --
header-network = MẠNG
header-latency = ĐỘ TRỄ
msg-no-paths = không có đường dẫn nào

# -- IPC errors --
error-not-paired = điểm đích chưa được ghép cặp. Trước tiên, hãy chạy `lptr pair request <point>`.
error-prefix-empty = đối số điểm bị trống
error-prefix-too-long = đối số điểm quá dài ({ $len } ký tự, tối đa { $max })
error-prefix-too-short = tiền tố điểm quá ngắn ({ $len } ký tự, tối thiểu { $min })
error-prefix-not-base32 = đối số điểm chứa ký tự ngoài bảng chữ cái base32
error-already-pending = đã có một yêu cầu ghép cặp đang chờ xử lý
error-already-paired = đích đã được ghép cặp
error-cooldown-active = đang trong thời gian chờ: còn { $remaining } giây nữa mới đến lần thử tiếp theo
error-request-not-found = không tìm thấy yêu cầu: { $id }
error-wrong-state = yêu cầu { $id } đang ở trạng thái { $state }, trạng thái mong đợi là { $expected }
error-wrong-pick = lựa chọn xác minh sai. Việc ghép cặp chưa hoàn tất.
error-verification-timeout = cửa sổ xác minh đã hết hạn
error-peer-binding-mismatch = danh tính của thiết bị ngang hàng không khớp với đích
error-peer-rejected-ik = thiết bị ngang hàng đã từ chối kết nối. Có thể thiết bị đó đã gỡ bỏ thiết bị này. Chạy `lptr point remove <point>` rồi gửi một `lptr pair request` mới.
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
error-transport-generic = lỗi truyền tải: { $detail }

# -- Pairing messages --
msg-pair-request-created = yêu cầu ghép cặp { $id } đã gửi đến { $target } ({ $secs } giây)
msg-verification-emoji = { $emoji } - { $secs } giây
header-status = TRẠNG THÁI
header-last-seen = LẦN CUỐI THẤY
msg-no-paired-points = không có điểm nào đã ghép cặp
msg-no-access-requests = không có yêu cầu nào đang chờ xử lý
status-online = trực tuyến
status-offline = ngoại tuyến
msg-pair-complete = đã ghép cặp với { $peer }
msg-pair-failed = ghép cặp thất bại: { $detail }
msg-pair-pending = yêu cầu { $id }: đang chờ đích phản hồi ({ $secs } giây)
msg-point-removed = đã xóa điểm
msg-pick-prompt = Chọn 1, 2 hoặc 3:
msg-pair-denied-or-failed = đích đã từ chối hoặc xác minh thất bại
error-needs-service-ipc = lệnh này cần socket IPC của dịch vụ, hiện chưa khả dụng
msg-inbound-request-created = yêu cầu ghép cặp đến { $id } từ { $peer }
msg-inbound-expired = yêu cầu đến { $id } đã hết hạn (không nhận được quyết định)
msg-handshake-rejections-one = đã từ chối 1 lần bắt tay trong giây vừa qua
msg-handshake-rejections = đã từ chối { $count } lần bắt tay trong giây vừa qua
error-ping-connection-failed = kết nối đến thiết bị ngang hàng thất bại

# -- Internal error codes --
error-internal = lỗi nội bộ: { $detail }
error-no-session = thiết bị ngang hàng đã ghép cặp nhưng không có phiên nào đang hoạt động
error-handshake = lỗi bắt tay: { $detail }
error-invalid-params = tham số lệnh không hợp lệ
error-pair-request-not-implemented = yêu cầu ghép cặp không khả dụng qua IPC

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
status-peers-line = thiết bị ngang hàng: { $paired } đã ghép cặp, { $online } trực tuyến
status-discovery-line = khám phá: quảng bá { $adv }
service-status-stopped = dịch vụ: đã dừng. Bắt đầu bằng: lptr service run
service-status-not-responding = dịch vụ: không phản hồi
msg-wrong-pick = lựa chọn sai: việc ghép cặp chưa hoàn tất
msg-request-ended = yêu cầu { $id } { $state }

# -- Client connector errors --
error-no-service = không có dịch vụ nào đang chạy. Bắt đầu bằng: lptr service run
error-lost-connection = mất kết nối đến dịch vụ
error-protocol = lỗi giao thức: { $detail }
error-invalid-pick-number = số lựa chọn không hợp lệ
