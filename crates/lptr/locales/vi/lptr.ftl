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
error-ping-connection-failed = kết nối đến thiết bị ngang hàng thất bại

# -- Internal error codes --
error-internal = lỗi nội bộ: { $detail }
error-handshake = lỗi bắt tay: { $detail }
error-invalid-params = tham số lệnh không hợp lệ
error-invalid-params-detail = tham số lệnh không hợp lệ: { $detail }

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
error-peer-version =
    { $upgrade ->
        [self] thiết bị ngang hàng dùng phiên bản giao thức { $theirs }, còn điểm này dùng phiên bản giao thức { $ours }. Hãy nâng cấp lptr trên điểm này.
       *[peer] thiết bị ngang hàng dùng phiên bản giao thức { $theirs }, còn điểm này dùng phiên bản giao thức { $ours }. Hãy nâng cấp lptr trên thiết bị ngang hàng.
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
header-shell = VỎ LỆNH
header-directory = THƯ MỤC
header-created = ĐÃ TẠO
header-attached = KẾT NỐI
msg-terminal-list-empty = không có phiên đầu cuối nào đang chạy trên điểm đích
msg-terminal-holder-needs-restart = tiến trình giữ phiên trên điểm đích đang chạy một phiên bản khác. Khởi động lại tiến trình này để dùng các phiên đầu cuối của nó.
error-session-not-found = không có phiên đầu cuối nào với tên hoặc ID đó đang chạy trên điểm đích. Đối với ID, hãy đặt '$' và ID trong dấu nháy của vỏ lệnh, ví dụ '$3fa9c01b'.
error-result-not-found = không có kết quả nào cho định danh kết quả đó đang chờ trên điểm đích. Mỗi kết quả chỉ được đọc một lần và kết thúc cùng phiên đầu cuối của nó.
error-result-restarted = lần đọc kết quả này đã kết thúc vì tiến trình giữ phiên của điểm đích đã khởi động lại. Để đọc kết quả, hãy chạy lại lệnh.
error-name-in-use = đã có một phiên đầu cuối với tên đó đang chạy trên điểm đích
error-shell-invalid = vỏ lệnh không tồn tại trên điểm đích hoặc không thể chạy
error-pty-unavailable = điểm đích không thể mở thiết bị đầu cuối
error-resource-exhausted = điểm đích không có tiến trình hoặc bộ mô tả tệp nào khả dụng cho phiên
error-size-too-large = kích thước đầu cuối nằm ngoài giới hạn: từ 1 đến 10000 cột và hàng, và các ô chiếm tối đa 16 MiB
error-holder-version = tiến trình giữ phiên trên điểm đích đang chạy một phiên bản khác. Khởi động lại tiến trình này để dùng các phiên đầu cuối của nó.
error-holder-lost = tiến trình giữ phiên trên điểm đích đã kết thúc và các phiên đầu cuối của nó đã mất
error-holder-lock = tiến trình giữ phiên của điểm vẫn giữ khóa sau 5 giây kể từ khi dừng. Các tiến trình của nó có thể vẫn chạy; hãy chạy lại thao tác dừng sau.
error-holder-unavailable = tiến trình giữ phiên trên điểm đích không khởi động. Nhật ký của dịch vụ trên điểm đích nêu nguyên nhân.
error-control-client = máy khách điều khiển không gửi phím nào
error-not-a-terminal = lệnh này cần đầu cuối cho cả đầu vào và đầu ra. Dùng `terminal new -d` để bắt đầu phiên đầu cuối mà không cần đầu cuối.
error-detach-keys-invalid = chuỗi phím ngắt kết nối "{ $keys }" không hợp lệ. Dùng danh sách phím phân tách bằng dấu phẩy, như ctrl-\,d, hoặc giá trị none.
error-config-invalid = tệp cấu hình { $path } chứa giá trị không hợp lệ cho { $key }
msg-attach-hint = đã kết nối với phiên đầu cuối { $name }. Nhấn { $keys } để ngắt kết nối.
msg-attach-hint-off = đã kết nối với phiên đầu cuối { $name }. Phím ngắt kết nối đã tắt.
msg-detach-pending = phím ngắt kết nối: hoàn tất { $keys } hoặc nhấn phím khác để gửi cả hai phím
msg-detached = đã ngắt kết nối khỏi phiên đầu cuối { $name }
msg-session-ended-code = phiên đầu cuối đã kết thúc: vỏ lệnh của phiên đã thoát với mã { $code }
msg-session-ended-signal = phiên đầu cuối đã kết thúc: vỏ lệnh của phiên đã kết thúc bởi tín hiệu { $signal }
msg-session-stopped = phiên đầu cuối { $name } đã dừng
msg-session-ended-still-running = phiên đầu cuối đã kết thúc: vỏ lệnh của phiên vẫn chạy dưới dạng tiến trình { $pid }
label-session-id = ID phiên
label-shell = Vỏ lệnh
label-created = Đã tạo
label-attached = Đã kết nối
label-creator = Người tạo
label-client = Máy khách
kind-interactive = tương tác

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
msg-process-exited = tiến trình { $id } tự kết thúc với mã { $code }
msg-process-still-running = phiên đầu cuối { $id } đã kết thúc và vỏ lệnh của phiên vẫn chạy dưới dạng tiến trình { $pid }
label-session = Phiên

## The default Point and the network flag (English until the translation lands)
error-config-read = không thể đọc tệp cấu hình { $path }: { $detail }
error-config-syntax = tệp cấu hình { $path } không phải là tài liệu TOML hợp lệ. Hãy sửa hoặc xóa tệp.
error-config-write = không thể ghi tệp cấu hình { $path }: { $detail }
error-no-config-dir = không thể xác định thư mục cấu hình. Hãy đặt LPTR_CONFIG_DIR thành đường dẫn đến một thư mục.
error-no-default-point = chưa chỉ định điểm, LPTR_POINT chưa được đặt và chưa đặt điểm mặc định. Hãy chỉ định điểm hoặc đặt điểm mặc định bằng `lptr point use <point>`.
error-no-path-on-network = không có đường dẫn đến điểm qua mạng { $network }. Các mạng có đường dẫn: { $available }
error-point-ambiguous = "{ $prefix }" khớp với nhiều điểm: { $matches }. Hãy nhập thêm ký tự của ID thiết bị.
error-point-source-config = điểm được lấy từ điểm mặc định trong { $path }. Hãy chạy `lptr point use <point>` để đặt điểm mặc định khác hoặc chạy `lptr point use --clear`.
error-point-source-env = điểm "{ $value }" được lấy từ biến LPTR_POINT. Hãy thay đổi hoặc xóa biến này.
error-point-unknown = không có điểm nào do điểm này điều khiển khớp với "{ $prefix }". Hãy chạy `lptr control list` để xem các điểm đó.
error-session-on-other-network = phiên kết nối với điểm đang chạy qua mạng { $network } và có một luồng đang mở. Trước tiên, hãy kết thúc luồng đó hoặc không dùng --network.
header-active = HOẠT ĐỘNG
state-draining = xả
msg-default-point-cleared = điểm mặc định { $name } ({ $short }) đã bị xóa. Hiện không có điểm mặc định nào được đặt.
msg-default-point-none = chưa đặt điểm mặc định
msg-default-point-none-set = trước đó chưa đặt điểm mặc định
msg-default-point-removed = điểm đã xóa là điểm mặc định. Hiện không có điểm mặc định nào được đặt.
msg-default-point-set = điểm mặc định hiện là { $name } ({ $short })
msg-default-point-show = điểm mặc định: { $name } ({ $short }), nguồn: { $source }
msg-default-point-show-env = điểm mặc định: { $value }, nguồn: { $source }
msg-point-from-config = Điểm: { $name } ({ $short })
msg-point-from-env = Điểm: { $value } (LPTR_POINT)

# Remote files
error-file-exists = { $path } đã tồn tại
error-file-hash-mismatch = SHA-256 của { $path } khác nhau giữa hai đầu
error-file-io = thao tác tệp thất bại tại { $path } (lỗi { $errno })
error-file-name-invalid = tên không hợp lệ trên điểm đích: { $path }
error-file-no-space = đĩa đã đầy (ENOSPC) tại { $path }
error-file-not-a-file = { $path } không phải là tệp
error-file-not-a-folder = { $path } không phải là thư mục
error-file-not-empty = thư mục { $path } không trống
error-file-not-found = { $path } không tồn tại trên điểm đích
error-file-permission-denied = bị từ chối quyền: { $path }
error-file-protected-folder = macOS bảo vệ { $path }. Trên điểm đích, hãy cho phép LoopTier trong Cài đặt hệ thống > Quyền riêng tư & Bảo mật > Tệp và thư mục
error-file-special = { $path } là FIFO, thiết bị hoặc socket
error-file-target-silent = điểm đích không gửi gì trong 10 giây, nên lệnh đã dừng
header-modified = ĐÃ SỬA
header-size = KÍCH THƯỚC
kind-file = tệp
kind-folder = thư mục
kind-link = liên kết
kind-other = khác
label-children = Mục
label-kind = Loại
label-mode = Chế độ
label-modified = Đã sửa
label-path = Đường dẫn
label-size = Kích thước
label-target = Đích của liên kết
msg-file-moved = đã di chuyển { $from } đến { $to }
msg-file-plan-more = và { $count } đường dẫn nữa
msg-file-plan-move = sẽ di chuyển { $path }
msg-file-plan-remove = sẽ xóa { $path }
msg-file-progress = { $bytes } byte, { $rate } byte/s, { $secs } s
msg-file-removed = đã xóa { $path }: tổng cộng { $count } đường dẫn
msg-file-rm-stopped = đã dừng việc xóa { $path }: đã xóa { $count } đường dẫn, phần còn lại giữ nguyên
msg-file-rm-stopped-no-count = đã dừng việc xóa. Điểm đích không gửi số lượng trong 5 giây.
msg-file-tree-skipped = { $status } { $rel }: { $reason }
usage-file-json-stdout = --json không dùng được khi tệp cục bộ là -. Hãy bỏ --json, hoặc chỉ định một tệp cục bộ.
usage-file-mv-cross-point = file mv chạy trên một điểm. Nguồn và đích chỉ đến hai điểm.
usage-file-mv-empty-path = file mv cần đường dẫn ở cả hai phía. Đường dẫn trống không chỉ đến tệp nào. Để chỉ đến thư mục chính, hãy viết ~.
usage-file-recursive-stdin = - (stdin) không dùng được với --recursive. Hãy chỉ định một thư mục cục bộ.
usage-file-recursive-stdout = - (stdout) không dùng được với --recursive. Hãy chỉ định một thư mục cục bộ.
usage-file-rm-empty-path = file rm cần một đường dẫn. Đường dẫn trống không chỉ đến tệp nào. Để chỉ đến thư mục chính, hãy viết ~.

# Clipboard
error-clipboard-busy = bảng nhớ tạm của điểm đang bận; hãy chạy lại lệnh
error-clipboard-empty = bảng nhớ tạm của điểm trống
error-clipboard-empty-text = văn bản trống; xóa bảng nhớ tạm không phải là một lệnh
error-clipboard-hash-mismatch = mục trong bảng nhớ tạm đã đổi trên đường truyền và hash của nó không khớp; hãy chạy lại lệnh
error-clipboard-image-only = bảng nhớ tạm của điểm có một hình ảnh và không có văn bản; dùng --image <path> để lưu hình ảnh
error-clipboard-image-stdout-json = --json và --image - đều ghi ra đầu ra chuẩn; hãy đưa cho --image một đường dẫn tệp
error-clipboard-no-data-control = phiên hiển thị của điểm không cho dịch vụ truy cập bảng nhớ tạm; phiên GNOME không có giao thức data-control
error-clipboard-no-display = điểm không có phiên hiển thị nên không có bảng nhớ tạm; hãy đăng nhập vào một phiên máy tính để bàn trên điểm
error-clipboard-no-text = hãy đưa văn bản, --stdin hoặc --file <path>
error-clipboard-not-png = hình ảnh không phải tệp PNG; bảng nhớ tạm chỉ nhận hình ảnh PNG
error-clipboard-not-text = văn bản không phải UTF-8 hợp lệ; bảng nhớ tạm chỉ nhận văn bản UTF-8
error-clipboard-pasteboard-denied = macOS đã từ chối việc đọc pasteboard; hãy cho phép dịch vụ trong cài đặt "Dán từ ứng dụng khác"
error-clipboard-text-and-input = với --stdin hoặc --file, chỉ đưa điểm
error-clipboard-watch-image-folder = với --watch, --image nhận một thư mục, không nhận -
msg-clipboard-progress = { $bytes } byte, { $rate } byte/giây, { $secs } giây
msg-clipboard-watch-busy = đã bỏ qua một thay đổi: bảng nhớ tạm của điểm vẫn bận
msg-clipboard-watch-item = seq { $seq } từ { $origin }: { $type }, { $size } byte
msg-clipboard-watch-mixed = seq { $seq } từ { $origin }: văn bản, { $text } byte, và hình ảnh, { $image } byte
msg-clipboard-watch-skipped = seq { $seq } từ { $origin }: đã bỏ qua một mục ẩn hoặc tạm thời; --include-concealed sẽ hiển thị mục đó

# The service commands and the watch form
error-service-older = dịch vụ đang chạy phiên bản cũ hơn dòng lệnh này. Hãy khởi động lại dịch vụ sau khi nâng cấp.
header-change = THAY ĐỔI
kind-change-added = thêm
kind-change-updated = cập nhật
kind-change-removed = xóa
error-watch-lagged = tiến trình theo dõi đã chậm hơn các thay đổi của dịch vụ. Hãy bắt đầu lại để nhận trạng thái mới.
error-terminal-list-watch-point = terminal list --watch chỉ theo dõi các phiên đầu cuối của điểm này. Hãy chạy lệnh mà không chỉ định điểm và không dùng --network.
msg-terminal-holder-running = tiến trình giữ phiên của điểm này đang chạy
msg-terminal-holder-absent = không có tiến trình giữ phiên nào đang chạy trên điểm này
msg-terminal-list-empty-here = không có phiên đầu cuối nào đang chạy trên điểm này
msg-terminal-holder-needs-restart-here = tiến trình giữ phiên của điểm này đang chạy một phiên bản khác. Hãy khởi động lại tiến trình này để dùng các phiên đầu cuối của nó.
msg-terminal-list-watch-help = In trạng thái rồi in từng thay đổi cho đến khi bạn dừng lệnh. Việc theo dõi chỉ áp dụng cho điểm này: LPTR_POINT và điểm mặc định không áp dụng.

# -- The session holder --
msg-holder-help = Khởi động lại hoặc dừng tiến trình giữ phiên của một điểm.
msg-holder-restart-help = Chuyển tại chỗ tiến trình giữ phiên của một điểm sang tệp nhị phân đã cài đặt. Mỗi phiên giữ nguyên vỏ lệnh, màn hình và vùng cuộn ngược.
msg-holder-restart-force-help = Khi một bước kiểm tra thất bại, hãy dừng tiến trình giữ cũ và kết thúc các phiên của nó. Yêu cầu tiếp theo sẽ khởi động tiến trình giữ mới.
msg-holder-restart-dry-run-help = Chỉ chạy các bước kiểm tra khởi động lại và không thay đổi gì.
msg-holder-stop-help = Dừng tiến trình giữ phiên của một điểm và kết thúc mọi phiên đầu cuối và phiên tác nhân của tiến trình đó.
msg-holder-stop-force-help = Kết thúc các phiên đang mở cùng tiến trình giữ.
msg-holder-stop-dry-run-help = Liệt kê các phiên mà thao tác dừng sẽ kết thúc, nhưng không thực hiện thao tác dừng.
msg-holder-restarted =
    { $count ->
        [one] tiến trình giữ phiên đã chuyển tại chỗ từ { $before } sang { $after } với { $count } phiên trong { $millis } ms
       *[other] tiến trình giữ phiên đã chuyển tại chỗ từ { $before } sang { $after } với { $count } phiên trong { $millis } ms
    }
msg-holder-restart-forced =
    { $count ->
        [one] bước kiểm tra thất bại, nên tiến trình giữ phiên cũ đã dừng và { $count } phiên đã kết thúc; tiến trình giữ mới đang phục vụ điểm
       *[other] bước kiểm tra thất bại, nên tiến trình giữ phiên cũ đã dừng và { $count } phiên đã kết thúc; tiến trình giữ mới đang phục vụ điểm
    }
msg-holder-none = không có tiến trình giữ phiên nào đang chạy trên điểm
msg-holder-stopped =
    { $count ->
        [one] tiến trình giữ phiên đã dừng và { $count } phiên đã kết thúc
       *[other] tiến trình giữ phiên đã dừng và { $count } phiên đã kết thúc
    }
msg-holder-stop-dry-run =
    { $count ->
        [0] thao tác dừng không kết thúc phiên nào
        [one] thao tác dừng sẽ kết thúc { $count } phiên:
       *[other] thao tác dừng sẽ kết thúc { $count } phiên:
    }
msg-holder-session = { $name } (${ $id }), { $kind }
msg-holder-session-terminal = một phiên đầu cuối
msg-holder-session-agent = một phiên tác nhân
msg-holder-restart-dry-run =
    { $count ->
        [one] kiểm tra đã đạt: { $count } phiên sẽ được giữ nguyên khi tiến trình giữ phiên chuyển từ { $before } sang { $after }
       *[other] kiểm tra đã đạt: { $count } phiên sẽ được giữ nguyên khi tiến trình giữ phiên chuyển từ { $before } sang { $after }
    }
msg-holder-restart-dry-run-failed =
    { $count ->
        [0] kiểm tra thất bại; holder restart --force sẽ không kết thúc phiên nào
        [one] kiểm tra thất bại; holder restart --force sẽ kết thúc { $count } phiên:
       *[other] kiểm tra thất bại; holder restart --force sẽ kết thúc { $count } phiên:
    }
msg-holder-old-runs = tiến trình giữ phiên cũ vẫn chạy cùng tất cả các phiên. Để kết thúc các phiên và khởi động tiến trình giữ mới, hãy chạy: lptr holder restart --force
warn-install-holder-socket-kept = cảnh báo: đơn vị socket của tiến trình giữ phiên giữ nguyên nội dung cũ vì tiến trình giữ đang chạy; các phiên vẫn còn. Nội dung mới sẽ áp dụng trong lần cài đặt sau khi tiến trình giữ kết thúc. Để kết thúc tiến trình giữ và các phiên ngay, hãy chạy: lptr service install --force
warn-install-holder-check = cảnh báo: tiến trình giữ phiên giữ nguyên bản dựng trước vì bước kiểm tra thất bại; các phiên vẫn còn. Để kết thúc chúng và khởi động bản dựng mới, hãy chạy: lptr holder restart --force
error-restart-unsupported = tiến trình giữ phiên của điểm đang chạy một phiên bản không thể khởi động lại tại chỗ
error-state-version = tệp nhị phân mới không thể đọc trạng thái đã lưu của tiến trình giữ phiên đang chạy
error-restart-failed = tiến trình giữ phiên không khởi động lại được trước khi tệp nhị phân mới bắt đầu. Nhật ký của tiến trình giữ phiên trên điểm nêu rõ bước lỗi.
error-restart-running = một lần khởi động lại khác của tiến trình giữ phiên đang chạy. Hãy thử lại khi lần đó kết thúc.
error-restart-input-stalled = một chương trình trong phiên không đọc dữ liệu đầu vào trong 5 giây, nên tiến trình giữ phiên không khởi động lại
error-sessions-open = tiến trình giữ phiên có các phiên đang mở và thao tác dừng sẽ kết thúc chúng. Liệt kê chúng bằng --dry-run hoặc kết thúc chúng bằng --force.
error-service-holder-lock = tiến trình giữ phiên của điểm này vẫn chạy sau 5 giây kể từ khi dịch vụ dừng. Hãy kết thúc tiến trình giữ rồi chạy lại lệnh.
error-service-socket-path = đường dẫn socket của tiến trình giữ { $path } dài hơn 107 byte. Hãy dùng thư mục dữ liệu ngắn hơn.

# -- The agent commands --
msg-agent-help = Đăng ký các tác nhân lập trình của một điểm và đọc trạng thái của chúng.
msg-agent-list-help = Liệt kê các tác nhân của một điểm cùng trạng thái khả dụng.
msg-agent-show-help = Hiển thị một tác nhân của một điểm cùng các trường và trạng thái khả dụng.
msg-agent-add-help = Thêm một tác nhân vào sổ đăng ký tác nhân của một điểm.
msg-agent-set-help = Thay đổi các trường của một tác nhân trên một điểm. ID và loại không bao giờ thay đổi.
msg-agent-remove-help = Xóa một tác nhân khỏi sổ đăng ký tác nhân của một điểm.
msg-agent-point-help = Điểm (tiền tố hoặc ID thiết bị đầy đủ). Nếu không chỉ định, lệnh dùng LPTR_POINT, điểm mặc định hoặc điểm này.
msg-agent-id-help = ID tác nhân: từ 1 đến 64 chữ cái thường, chữ số và dấu gạch nối, không có dấu gạch nối ở đầu hoặc cuối.
msg-agent-type-help = Loại tác nhân: codex, claude, pi, opencode hoặc custom.
msg-agent-name-help = Tên hiển thị: từ 1 đến 64 ký tự. Hai tác nhân của một điểm không được trùng tên khi không phân biệt chữ hoa và chữ thường.
msg-agent-exec-help = Đường dẫn tuyệt đối của tệp thực thi. Tác nhân custom cần đường dẫn này.
msg-agent-arg-help = Một đối số khởi chạy. Lặp lại cờ theo đúng thứ tự cho từng đối số.
msg-agent-env-help = Một biến môi trường khi khởi chạy, theo dạng KEY=VALUE. Lặp lại cờ cho từng biến.
msg-agent-no-args-help = Xóa mọi đối số khởi chạy.
msg-agent-no-env-help = Xóa mọi biến môi trường.
msg-agent-json-help = In kết quả dưới dạng JSON.
msg-agent-network-help = Chỉ mở phiên qua mạng này: local hoặc tên của một cấu hình mạng.
msg-agent-codex-home-help = Thư mục chính của Codex (loại codex).
msg-agent-profile-help = Cấu hình Codex (loại codex).
msg-agent-config-dir-help = Thư mục cấu hình Claude Code (loại claude).
msg-agent-permission-mode-help = Chế độ quyền của Claude Code: default, acceptEdits, plan, auto hoặc dontAsk (loại claude).
msg-agent-agent-dir-help = Thư mục tác nhân Pi (loại pi).
msg-agent-session-dir-help = Thư mục phiên Pi (loại pi).
msg-agent-provider-help = Nhà cung cấp Pi (loại pi).
msg-agent-pi-model-help = Mẫu mô hình Pi, tối đa 256 byte. Nhà cung cấp cần mẫu này (loại pi).
msg-agent-thinking-help = Mức suy nghĩ của Pi: default, off, minimal, low, medium, high, xhigh hoặc max (loại pi).
msg-agent-config-file-help = Tệp cấu hình OpenCode (loại opencode).
msg-agent-added = đã thêm "{ $id }" ({ $type }, { $state })
msg-agent-changed = đã thay đổi: { $fields }
msg-agent-removed = đã xóa "{ $id }"
msg-agent-none = chưa đăng ký tác nhân nào trên điểm này; thêm một tác nhân bằng lệnh: lptr agent add
header-agent = TÁC NHÂN
header-agent-name = TÊN
header-availability = KHẢ DỤNG
header-version = PHIÊN BẢN
label-agent-id = ID tác nhân
label-executable = Tệp thực thi
label-agent-codex-home = Thư mục chính Codex
label-agent-profile = Cấu hình
label-agent-config-dir = Thư mục cấu hình
label-agent-permission-mode = Chế độ quyền
label-agent-agent-dir = Thư mục tác nhân
label-agent-session-dir = Thư mục phiên
label-agent-provider = Nhà cung cấp
label-agent-pi-model = Mô hình
label-agent-thinking = Mức suy nghĩ
label-agent-config-file = Tệp cấu hình
label-arguments = Đối số
label-environment = Môi trường
label-availability = Trạng thái khả dụng
error-agent-duplicate = một tác nhân có ID "{ $id }" đã tồn tại trên điểm này
error-agent-duplicate-name = một tác nhân có tên "{ $name }" đã tồn tại trên điểm này; hai tác nhân không được trùng tên khi không phân biệt chữ hoa và chữ thường
error-agent-unknown = không có tác nhân nào có ID "{ $id }"; các ID đã biết: { $known }
error-agent-busy = tác nhân "{ $id }" có các phiên đang chạy: { $sessions }; hãy dừng chúng trước
error-agent-unknown-type = điểm không biết loại tác nhân "{ $type }"; hãy cập nhật lptr trên điểm đó
error-agent-invalid-params = một tham số tác nhân vi phạm quy tắc: { $detail }
error-agent-registry-invalid = không thể phân tích sổ đăng ký tác nhân: { $detail }; hãy sửa tệp hoặc chuyển tệp sang chỗ khác
usage-agent-id = ID tác nhân "{ $id }" không hợp lệ; hãy dùng từ 1 đến 64 chữ cái thường, chữ số và dấu gạch nối, không có dấu gạch nối ở đầu hoặc cuối
usage-agent-custom-exec = tác nhân custom cần --exec <path>
usage-agent-exec-absolute = đường dẫn --exec "{ $path }" không phải là đường dẫn tuyệt đối; hãy cung cấp đường dẫn đầy đủ
usage-agent-foreign-field = loại { $type } không nhận --{ $flag }; các trường của loại này là: { $flags }
usage-agent-select = "{ $value }" không phải là giá trị của --{ $flag }; hãy dùng một trong các giá trị sau: { $values }
usage-agent-env-form = "{ $value }" không có dạng KEY=VALUE; KEY bắt đầu bằng một chữ cái hoặc "_" và chỉ chứa chữ cái, chữ số cùng "_"
usage-agent-env-repeat = khóa môi trường { $key } được cung cấp hai lần
usage-agent-set-no-field = agent set cần ít nhất một trường để thay đổi
usage-agent-pi-model-needed = nhà cung cấp Pi cần một mô hình; hãy chỉ định --pi-model <pattern>
usage-agent-size = mục tác nhân không vừa với phần thân của một khung truyền; hãy dùng ít đối số và giá trị môi trường hơn hoặc rút ngắn chúng

# -- Agent sessions --
msg-agent-session-help = Khởi động, kết nối, liệt kê và dừng các phiên tác nhân của một điểm.
msg-agent-session-new-help = Khởi động một phiên tác nhân trong thư mục của một điểm và kết nối với phiên đó.
msg-agent-session-attach-help = Kết nối với một phiên tác nhân của một điểm. Phiên ở trạng thái ended sẽ khởi động lại bằng dạng tiếp tục của loại phiên đó.
msg-agent-session-list-help = Liệt kê các phiên tác nhân của một điểm.
msg-agent-session-show-help = Hiển thị một phiên tác nhân của một điểm cùng tiến trình và các máy khách của phiên.
msg-agent-session-send-help = Ghi một lời nhắc vào đầu vào của phiên tác nhân, sau đó gửi Enter.
msg-agent-session-interrupt-help = Gửi phím ngắt của loại tác nhân đến một phiên tác nhân.
msg-agent-session-stop-help = Dừng một phiên tác nhân của một điểm và xóa bản ghi của phiên.
msg-agent-session-agent-help = ID tác nhân.
msg-agent-session-cwd-help = Thư mục phiên tuyệt đối trên điểm.
msg-agent-session-branch-help = Nhánh hiện có để chuyển sang trước khi khởi động.
msg-agent-session-name-help = Tên phiên: từ 1 đến 64 ký tự, không có ':', '.', ký tự điều khiển và không bắt đầu bằng '-' hoặc '$'.
msg-agent-session-detached-help = Khởi động phiên và trả về ngay mà không kết nối.
msg-agent-session-selector-help = Phiên: tên của phiên, hoặc '$' và ID của phiên trong dấu nháy của vỏ lệnh.
msg-agent-session-attach-selector-help = Phiên: tên của phiên; '$' và ID của phiên; hoặc '@' và ID phiên gốc kèm --agent.
msg-agent-session-all-help = Thêm các phiên saved từ kho tác nhân trên điểm.
msg-agent-session-detach-keys-help = Chuỗi phím ngắt kết nối theo định dạng docker hoặc none.
msg-agent-session-prompt-help = Lời nhắc có ký tự xuống dòng sẽ được đưa vào theo dạng dán. Hãy viết lời nhắc bắt đầu bằng '-' sau '--'. Ví dụ: lptr agent session send task-1 -- "-v is a flag".
msg-agent-session-stdin-help = Đọc toàn bộ lời nhắc từ đầu vào chuẩn và gửi theo dạng dán.
msg-agent-session-list-agent-help = Chỉ giữ các phiên của tác nhân này.
msg-file-agent-help = Khởi động một phiên tác nhân trong một thư mục của điểm. Đường dẫn không tồn tại hoặc tệp sẽ gây lỗi trước khi có phiên.
msg-file-agent-directory-help = Thư mục trên điểm: [<point>:]<directory>. Liên kết đến thư mục sẽ được đi theo.
header-branch = NHÁNH
header-native = GỐC
state-ended = ended
state-saved = saved
label-agent = Tác nhân
label-branch = Nhánh
label-duration = Thời lượng
label-holder-session = Phiên của tiến trình giữ
label-native-id = ID gốc
msg-agent-session-started = { $name }
msg-agent-session-sent =
    { $bytes ->
        [one] đã gửi { $bytes } byte
       *[other] đã gửi { $bytes } byte
    }
msg-agent-session-interrupted = đã gửi phím ngắt
msg-agent-session-stopped-signal = tác nhân đã kết thúc bởi tín hiệu { $signal }
msg-agent-session-stopped-code = tác nhân tự kết thúc với mã { $code }
msg-agent-session-stopped-running = phiên đã đóng và tác nhân vẫn chạy dưới dạng tiến trình { $pid }
msg-agent-session-stopped-ended = bản ghi của phiên ở trạng thái ended đã bị xóa
msg-agent-session-resumed = phiên { $name } đã khởi động lại bằng dạng tiếp tục của loại phiên đó
msg-agent-attach-hint = đã kết nối với phiên tác nhân { $name }. Nhấn { $keys } để ngắt kết nối.
msg-agent-attach-hint-off = đã kết nối với phiên tác nhân { $name }. Phím ngắt kết nối đang tắt.
msg-agent-session-detached = đã ngắt kết nối khỏi phiên tác nhân { $name }
msg-agent-session-ended-code = phiên tác nhân đã kết thúc: tác nhân đã thoát với mã { $code }
msg-agent-session-ended-signal = phiên tác nhân đã kết thúc: tác nhân đã kết thúc bởi tín hiệu { $signal }
msg-agent-session-ended-early = tác nhân của phiên { $name } đã kết thúc trước khi có kết nối; hãy xem trạng thái thoát bằng: lptr agent session show { $args }
msg-agent-session-ended-early-resume = tác nhân của phiên { $name } đã kết thúc trước khi có kết nối; hãy xem trạng thái thoát bằng: lptr agent session show { $args }; hãy khởi động lại bằng: lptr agent session attach { $args }
msg-agent-session-closed = phiên tác nhân { $name } đã bị dừng
msg-agent-session-list-empty = không có phiên tác nhân nào trên điểm đích; hãy khởi động bằng: lptr agent session new
msg-agent-session-list-empty-here = không có phiên tác nhân nào trên điểm này; hãy khởi động bằng: lptr agent session new
msg-agent-holder-needs-restart = tiến trình giữ phiên của điểm đích đang chạy phiên bản khác. Hãy khởi động lại tiến trình giữ để dùng các phiên tác nhân.
msg-agent-holder-needs-restart-here = tiến trình giữ phiên của điểm này đang chạy phiên bản khác. Hãy khởi động lại tiến trình giữ để dùng các phiên tác nhân.
msg-agent-store-warning = không thể đọc các phiên saved của tác nhân { $agent }: { $detail }
msg-agent-saved-left-out =
    { $count ->
        [one] danh sách bỏ qua { $count } phiên saved cũ hơn của tác nhân { $agent }; hãy kết nối với phiên đó bằng: lptr agent session attach '@<native-id>' --agent { $agent }
       *[other] danh sách bỏ qua { $count } phiên saved cũ hơn của tác nhân { $agent }; hãy kết nối với một phiên bằng: lptr agent session attach '@<native-id>' --agent { $agent }
    }
error-agent-unavailable = tệp thực thi của tác nhân không chạy: { $detail }; hãy kiểm tra bằng: lptr agent show
error-agent-not-a-terminal = lệnh này cần một đầu cuối ở đầu vào và đầu ra. Dùng `agent session new -d` để khởi động phiên mà không cần đầu cuối.
error-agent-holder-version = tiến trình giữ phiên của điểm đích chạy phiên bản không có phiên tác nhân. Hãy khởi động lại tiến trình giữ để khởi động một phiên tác nhân.
error-agent-holder-lost = tiến trình giữ phiên của điểm đích đã kết thúc và các phiên tác nhân cũng kết thúc theo; hãy khởi động lại phiên ở trạng thái ended bằng: lptr agent session attach
error-agent-input-stalled = tác nhân không nhận đầu vào trong 5 giây; đầu vào trước đó vẫn ở trong tác nhân
error-agent-session-ended = tác nhân của phiên này đã kết thúc; hãy khởi động lại bằng: lptr agent session attach
error-agent-no-resume-form = tác nhân custom không có dạng tiếp tục nên không thể khởi động lại phiên; hãy khởi động phiên mới bằng: lptr agent session new
error-agent-native-id-unknown = không xác định được ID phiên gốc của phiên này nên không thể khởi động lại; hãy khởi động phiên mới bằng: lptr agent session new
error-agent-not-a-git-tree = thư mục phiên không phải là cây làm việc git nên --branch không áp dụng
error-agent-tree-dirty = thư mục phiên có thay đổi trong các tệp được theo dõi; hãy commit hoặc stash chúng trước --branch
error-agent-branch-not-found = nhánh không tồn tại; các nhánh hiện có: { $detail }
error-agent-checkout-failed = git checkout thất bại: { $detail }
error-agent-checkout-timeout = git checkout đã vượt quá giới hạn 60 giây và dịch vụ đã dừng thao tác. Thư mục phiên có thể nằm giữa hai nhánh; hãy kiểm tra bằng: git status
error-agent-branch-name = không chấp nhận tên nhánh bắt đầu bằng '-'
error-agent-git-unavailable = không có git trong đường dẫn tìm kiếm của dịch vụ trên điểm đích
error-agent-session-not-found = không có phiên tác nhân nào mang tên hoặc ID đó trên điểm đích. Với ID, hãy viết '$' và ID trong dấu nháy của vỏ lệnh. Ví dụ: '$3fa9c01b'.
error-agent-name-in-use = một phiên mang tên đó đã tồn tại trên điểm đích; phiên tác nhân và phiên đầu cuối dùng chung một không gian tên
usage-agent-session-cwd-absolute = đường dẫn --cwd "{ $path }" không phải là đường dẫn tuyệt đối; hãy cung cấp đường dẫn đầy đủ trên điểm
usage-agent-session-native-agent = phiên có dạng @<native-id> cần --agent <agent>
usage-agent-session-watch-point = agent session list --watch chỉ theo dõi các phiên của điểm này. Hãy chạy mà không chỉ định điểm và không có --network.
usage-agent-session-watch-all = agent session list --watch không theo dõi các phiên saved trong kho tác nhân. Hãy chạy mà không có --all.
usage-agent-session-prompt-both = hãy cung cấp lời nhắc dưới dạng đối số hoặc bằng --stdin, không dùng cả hai
usage-agent-session-prompt-none = hãy cung cấp lời nhắc dưới dạng đối số hoặc bằng --stdin
usage-agent-session-prompt-too-large = lời nhắc chứa { $bytes } byte; giới hạn là 1000000 byte
service-unit-written = đã ghi tệp đơn vị: { $path }
service-unit-rewritten = đã ghi lại tệp đơn vị: { $path }; dịch vụ sẽ khởi động lại từ đường dẫn mới
service-plist-rewritten = đã ghi lại plist: { $path }; dịch vụ sẽ khởi động lại từ đường dẫn mới
service-linger-refused = cảnh báo: máy chủ đã từ chối chế độ duy trì; dịch vụ sẽ dừng khi đăng xuất lần cuối cho đến khi chạy lệnh này: loginctl enable-linger { $user }
service-uninstalled = đã xóa tệp đơn vị: { $path }; thư mục dữ liệu vẫn còn
service-manager-started = đã bật và khởi động { $name }
service-manager-stopped = đã dừng và tắt { $name }; dịch vụ vẫn dừng sau khi khởi động lại hệ thống
service-manager-restarted = đã khởi động lại { $name }
service-manager-line = trình quản lý dịch vụ: { $kind }, { $fields }
service-manager-unknown = trình quản lý dịch vụ: không xác định ({ $reason })
service-manager-not-installed = chưa cài đặt
service-manager-installed = đã cài đặt
service-manager-enabled = đã bật
service-manager-disabled = đã tắt
service-manager-pid = pid { $pid }
service-manager-restarts = số lần khởi động lại { $count }
service-manager-last-exit = mã thoát gần nhất { $code }
service-manager-last-signal = tín hiệu thoát gần nhất { $signal }
service-binary-line = tệp nhị phân: { $path }, phiên bản trên đĩa { $disk }, phiên bản đang chạy { $running }
service-binary-missing-line = binary: không có tệp { $path }, bản dựng đang chạy là { $running }
service-value-unknown = không xác định
service-holder-line = holder: { $build }
msg-service-upgrade-help = Chuyển dịch vụ đã cài đặt và tiến trình giữ phiên của dịch vụ sang bản dựng tại đường dẫn mà đơn vị chỉ định. Tất cả các phiên vẫn hoạt động.
msg-service-upgrade-json-help = In kết quả ở định dạng JSON.
msg-service-upgrade-not-installed = chưa cài đặt dịch vụ nào; không có gì thay đổi. Để cài đặt dịch vụ, hãy chạy: lptr service install
msg-service-upgrade-outside-manager = một dịch vụ đang chạy bên ngoài trình quản lý dịch vụ; không khởi động dịch vụ thứ hai và không có gì thay đổi
msg-service-upgrade-other-binary = đơn vị chỉ đến { $path }, không phải chương trình này; không có gì thay đổi
msg-service-upgrade-current = bản dựng { $build } đã được dùng; không có gì thay đổi
msg-service-upgraded =
    { $count ->
       *[other] dịch vụ đã chuyển từ { $before } sang { $after }; { $count } phiên vẫn hoạt động
    }
error-service-socket-not-started = { $error }; việc khởi động lptr-holder.socket sau khi dừng cũng thất bại: { $start }
error-service-upgrade-count-unknown = không xác định được số phiên: { $cause }
error-service-upgrade-sessions-open =
    { $count ->
       *[other] { $count } phiên đang mở trên điểm này và lần nâng cấp này sẽ kết thúc chúng; không có gì thay đổi
    }
service-count-doubt-other-process = một tiến trình không phải tiến trình chính của đơn vị đã trả lời
service-count-doubt-no-credential = hệ thống không chỉ ra tiến trình nào cho kết nối đến dịch vụ
service-count-doubt-no-answer = dịch vụ không đưa ra câu trả lời có thể dùng được
service-count-doubt-holder-lock = một tiến trình giữ phiên đang chạy nhưng không có dịch vụ nào trả lời
service-count-doubt-holder-state = dịch vụ không thể liệt kê các phiên của tiến trình giữ phiên của dịch vụ
msg-completions-help = In tập lệnh tự động hoàn thành cho một vỏ lệnh. Sau đó, phím Tab sẽ hoàn thành các lệnh, lệnh con và tùy chọn của lptr.
msg-completions-shell-help = Vỏ lệnh dùng tập lệnh.
msg-service-other-build-notice = notice: dịch vụ dùng bản dựng { $service }, còn lptr này dùng bản dựng { $client }. Để chuyển dịch vụ sang bản dựng này, hãy chạy: lptr service upgrade
service-manual-setup = { $reason }; nội dung tệp đơn vị để thiết lập thủ công ở bên dưới
error-service-no-runtime-dir = XDG_RUNTIME_DIR chưa được đặt; không thể truy cập trình quản lý dịch vụ người dùng từ phiên này
error-service-no-user-manager = máy chủ này không có trình quản lý người dùng systemd ({ $condition })
service-condition-no-systemctl = systemctl không có trong PATH
service-condition-manager-state = systemctl --user is-system-running đã trả lời "{ $state }"
error-service-foreground = một dịch vụ đang chạy bên ngoài trình quản lý dịch vụ; trước tiên hãy dừng dịch vụ đó rồi chạy lại lệnh
error-service-not-installed = dịch vụ chưa được cài đặt; hãy chạy: lptr service install
error-service-manager-failed = { $tool } đã thoát với mã { $code }
error-service-manager-failed-detail = { $tool } đã thoát với mã { $code }: { $detail }
error-service-manager-unsupported = trình quản lý dịch vụ của nền tảng này chưa được hỗ trợ; hãy chạy: lptr service run
error-service-bootout-past-bound = launchd vẫn giữ tác nhân sau { $secs } giây kể từ launchctl bootout; launchd báo cáo { $state }
error-service-start-silent = dịch vụ không trả lời trong { $secs } giây sau khi khởi động; trình quản lý dịch vụ báo trạng thái { $state }; hãy xem: lptr service status
error-service-sessions-open =
    { $count ->
        [one] một phiên đang mở trên điểm này và lệnh này sẽ kết thúc phiên đó; hãy chạy lại lệnh với --force
       *[other] { $count } phiên đang mở trên điểm này và lệnh này sẽ kết thúc chúng; hãy chạy lại lệnh với --force
    }
service-force-help = Kết thúc các phiên đang mở của điểm này (Linux).
service-force-help-reinstall = Kết thúc các phiên đang mở của điểm này khi việc cài đặt kết thúc tiến trình giữ phiên (Linux).
service-help-example = Ví dụ: { $command }.
service-run-about = Khởi động dịch vụ ở tiền cảnh.
service-run-log-level-help = Mức nhật ký của lần chạy này: info, debug hoặc trace. RUST_LOG sẽ ghi đè mức này; khóa log_level trong service.toml là giá trị mặc định.
service-run-log-level-unknown = mức nhật ký không xác định "{ $value }"; hãy dùng info, debug hoặc trace
service-logs-about = Đọc nhật ký dịch vụ từ nhật ký hệ thống.
service-logs-lines-help = Hiển thị N dòng cuối (mặc định là 100).
service-logs-follow-help = Tiếp tục đọc các dòng mới.
service-logs-since-help = Hiển thị các dòng sau một khoảng thời gian (10m, 2h, 1d) hoặc một dấu thời gian (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS).
service-logs-since-invalid = "{ $value }" không phải là một khoảng thời gian (<N>m, <N>h, <N>d) hoặc một dấu thời gian (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS)
service-logs-json-help = In một đối tượng JSON trên mỗi dòng.
error-service-sessions-unknown = không xác định được số phiên: dịch vụ không cung cấp số lượng trong { $secs } giây hoặc tiến trình giữ phiên chạy mà không có dịch vụ; lệnh này có thể kết thúc các phiên đang mở; hãy chạy lại lệnh với --force
error-service-no-home = HOME chưa được đặt; không xác định được thư mục đơn vị
error-service-io-run-tool = không thể chạy { $tool }: { $error }
error-service-io-binary-path = không thể đọc đường dẫn của tệp nhị phân đang chạy: { $error }
error-service-io-create-folder = không thể tạo { $path }: { $error }
error-service-io-write-file = không thể ghi { $path }: { $error }
error-service-io-remove-file = không thể xóa { $path }: { $error }
error-service-tool-missing = { $tool } không có trong PATH; nhật ký dịch vụ được đọc qua công cụ đó
error-service-busy = dịch vụ không chấp nhận kết nối. Hãy khởi động lại bằng: lptr service run

# The management of an EasyTier network
usage-network-duplicate-peer = URL thiết bị ngang hàng { $url } xuất hiện hai lần
error-network-type-exists = điểm này đã có một mạng loại { $type }. Một điểm chỉ có thể có một mạng thuộc loại này.
error-network-type-unsupported = mạng { $name } là mạng Tailcat và không cho phép thiết lập liên kết qua mạng này. Hãy liên kết các điểm qua Local, Tailscale hoặc EasyTier.
usage-network-relay = giá trị chuyển tiếp "{ $value }" không phải là "public" hay tên DNS
msg-network-add-tailcat-help = Thêm mạng Tailcat. Mạng này không cần tài khoản hay máy chủ điều khiển.
msg-network-add-relay-help = Nguồn chuyển tiếp: "public" cho các máy chủ chuyển tiếp miễn phí của Tailscale, hoặc tên DNS của máy chủ chuyển tiếp riêng. Mặc định là "public".
msg-network-tailcat-notice =
    notice: mạng này dùng các máy chủ chuyển tiếp miễn phí của Tailscale (tailcat.dev).
      Các máy chủ này giới hạn tốc độ dữ liệu và không bảo đảm thời gian hoạt động. Tailscale có thể ngừng cho phép truy cập bất cứ lúc nào.
      Máy chủ chuyển tiếp thấy khóa đường hầm, địa chỉ mạng và thời điểm truyền dữ liệu của các điểm của bạn.
      Máy chủ không thể đọc dữ liệu của bạn: LoopTier mã hóa đầu cuối tất cả dữ liệu.
      Máy chủ chuyển tiếp riêng: lptr network set <name> --relay <host>
label-cause = Nguyên nhân
label-tunnel-address = Địa chỉ đường hầm
label-relay = Chuyển tiếp
label-relay-region = Vùng chuyển tiếp
msg-network-state = "{ $name }": { $state }
msg-network-restarted = đã khởi động lại "{ $name }" ({ $state })
msg-network-sessions-closed = số phiên đã kết thúc: { $count }
error-network-stopped = mạng "{ $name }" đang ở trạng thái stopped. Hãy chạy `lptr network up { $name }` để khởi động mạng.
msg-network-up-help = Khởi động thực thể của hồ sơ mạng đang ở trạng thái stopped.
msg-network-down-help = Dừng thực thể của hồ sơ mạng và giữ nó ở trạng thái stopped. Các phiên qua mạng sẽ kết thúc.
msg-network-reconnect-help = Khởi động lại thực thể của hồ sơ mạng. Các phiên qua mạng sẽ kết thúc.
msg-network-add-peer-help = Một URL thiết bị ngang hàng để kết nối. Lặp lại cờ để thêm thiết bị ngang hàng. Nếu không có thiết bị ngang hàng, hồ sơ là nút đầu tiên của mạng.
msg-network-set-help = Thay đổi các trường của hồ sơ mạng. Thực thể đang chạy sẽ khởi động lại và các phiên của nó sẽ kết thúc.
msg-network-set-name-help = Tên hiển thị mới của hồ sơ.
msg-network-set-secret-help = Đọc bí mật mạng mới từ stdin.
msg-network-set-peer-help = Một URL thiết bị ngang hàng trong danh sách mới. Lặp lại cờ để thêm thiết bị ngang hàng. Danh sách mới thay thế danh sách đã lưu.
msg-network-set-address-help = Địa chỉ ảo mới: "auto" hoặc CIDR.
msg-network-remove-help = Xóa hồ sơ mạng cùng với thực thể, thư mục trạng thái và các bản ghi định tuyến. Các phiên qua mạng sẽ kết thúc.
usage-network-set-no-field = network set cần ít nhất một trường: --name, --secret-stdin, --peer, --address hoặc --hostname
msg-network-changed = đã thay đổi: { $fields }
msg-network-peer-url = Thiết bị ngang hàng: { $url }
msg-network-peer-status = Thiết bị ngang hàng: { $url } ({ $status })
msg-network-peer-cause = Thiết bị ngang hàng: { $url } ({ $status }: { $cause })
label-enabled = Đã bật
header-path = ĐƯỜNG DẪN

# The login and the management of a Tailscale network
label-login-url = URL đăng nhập
label-control = Điều khiển
label-health = Tình trạng
label-control-server = Máy chủ điều khiển
msg-network-login-help = Đăng nhập nút của mạng Tailscale. Lệnh in URL đăng nhập và chờ đến khi nút tham gia mạng.
msg-network-logout-help = Đăng xuất nút của mạng Tailscale. Máy chủ điều khiển làm hết hạn khóa của nút. Các phiên qua mạng sẽ kết thúc.
msg-network-login-key-help = Đọc khóa xác thực từ stdin. Nút tham gia mà không cần trình duyệt.
msg-network-login-timeout-help = Thời gian chờ tối đa, tính bằng giây. Mặc định là 0: không giới hạn. Quá trình đăng nhập tiếp tục sau khi hết giới hạn.
msg-network-login-url = Đăng nhập tại: { $url }
msg-network-login-state = "{ $name }": { $state }
msg-network-login-done = joined "{ $name }" ({ $state }): { $ips }
msg-network-login-joined = mạng "{ $name }" đang ở trạng thái joined; không có gì thay đổi. Để đăng nhập lại, hãy chạy `lptr network logout { $name }`, rồi chạy `lptr network login { $name }`.
msg-network-login-hint = Hãy chạy `lptr network login { $name }` để đăng nhập.
msg-network-logout-done = đã đăng xuất "{ $name }" ({ $state })
msg-network-logout-key-stays = máy { $hostname } vẫn còn trên máy chủ điều khiển với khóa còn hiệu lực. Quản trị viên có thể xóa máy ở đó.
msg-network-identity-changed = danh tính nút đã thay đổi: máy chủ điều khiển có một máy mới; máy cũ vẫn ở trạng thái hết hạn cho đến khi quản trị viên xóa máy
error-login-failed = đăng nhập thất bại: { $detail }
error-login-timeout = quá trình đăng nhập không kết thúc trong { $secs } giây. Quá trình này vẫn tiếp tục. Hãy chạy `lptr network show { $name }` để đọc URL đăng nhập.
error-logout-failed = đăng xuất thất bại: { $detail }. Khóa của nút vẫn còn hiệu lực trên máy chủ điều khiển.
error-needs-auth = mạng "{ $name }" đang ở trạng thái { $state }. Hãy chạy `lptr network login { $name }` để đăng nhập.
error-control-server-change = không thể thay đổi máy chủ điều khiển của mạng. Hãy chạy `lptr network logout` rồi chạy `lptr network login`, hoặc chạy `lptr network remove` rồi chạy `lptr network add`.
msg-network-set-hostname-help = Tên máy chủ mới của nút Tailscale. Nút áp dụng tên này khi đang chạy và các phiên của nút vẫn tiếp tục.
msg-network-set-relay-help = Nguồn chuyển tiếp mới của mạng Tailcat: "public" cho các máy chủ chuyển tiếp miễn phí của Tailscale, hoặc tên DNS của máy chủ chuyển tiếp riêng. Máy chủ đường hầm khởi động lại.
msg-network-relay-changed =
    warning: token của mạng này đã thay đổi. Điểm chỉ có token cũ sẽ không có đường dẫn Tailcat.
      Mỗi điểm đã liên kết cần có cùng nguồn chuyển tiếp. Cho đến lúc đó, mỗi điểm từ chối đề nghị của điểm kia với nguyên nhân "relay_differs".
error-join-failed-relay-saved =
    tham gia thất bại: { $detail }. Nguồn chuyển tiếp mới đã được lưu và sẽ được dùng trong lần khởi động tiếp theo.
    { msg-network-relay-changed }
