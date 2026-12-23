# Indonesian catalog for LoopTier CLI. Mirrors en/lptr.ftl key for key.

# -- Field labels --
label-point-id = ID Titik
label-name = Nama
label-public-key = Kunci publik
label-key-residency = Lokasi kunci
label-can-control = Dapat mengontrol
label-can-be-controlled = Dapat dikontrol
label-capabilities = Kemampuan
bool-yes = ya
bool-no = tidak
capabilities-none = tidak ada
residency-software = perangkat lunak
residency-secure-enclave = Secure Enclave

# -- Error prefix --
error-prefix = galat

# -- Daemon and identity errors --
error-trust-store = galat penyimpanan kepercayaan: { $detail }
error-lock-held = instans layanan lain sedang berjalan di direktori data ini
error-io = { $context }: { $detail }
error-corrupt-identity = berkas identitas rusak: { $path }: { $detail }
error-missing-key-with-trust = berkas kunci tidak ada: { $path }. Berkas kepercayaan sudah ada, sehingga layanan tidak akan membuat identitas baru. Pulihkan berkas kunci atau hapus berkas kepercayaan untuk memulai dari awal.
error-loose-permissions = berkas kunci { $path } memiliki mode { $mode }; akses grup dan lainnya harus dihapus. Jalankan: chmod go= { $path }
error-loose-dir-permissions = direktori identitas { $path } memiliki mode { $mode }; akses grup dan lainnya harus dihapus. Jalankan: chmod go= { $path }
error-identity-exists = berkas identitas sudah ada: { $path }
error-identity-v1 = identitas menggunakan format versi 1 yang sudah tidak digunakan. Pindahkan ketiga item ini ke tempat lain, lalu mulai ulang layanan: { $identity }, { $trust }, { $paths }. Profil jaringan tetap ada. Tautkan kembali perangkat setelah pemindahan tersebut.
error-identity-signer-unavailable = berkas identitas { $path } menentukan penanda tangan "{ $signer }". Identitas ini memerlukan program yang membuatnya. Layanan tidak akan membuat identitas baru.

# -- Informational messages --
error-no-data-dir = tidak dapat menentukan direktori data
error-unexpected-reply = balasan tak terduga

# -- Discovery output --
header-point = TITIK
header-address = ALAMAT
header-port = PORT
msg-no-points-found = tidak ada titik ditemukan

# -- Ping output --
msg-ping-reply = balasan
msg-ping-timeout = habis waktu
msg-ping-summary = { $sent } probe terkirim, { $received } diterima
msg-ping-rtt-label = rtt
msg-ping-no-answer = rekan tidak menjawab

# -- Paths output --
header-network = JARINGAN
header-latency = LATENSI
msg-no-paths = tidak ada jalur

# -- IPC errors --
error-no-link = tidak ada tautan dengan titik tujuan. Jalankan `lptr control request <point>` terlebih dahulu.
error-prefix-empty = argumen titik kosong
error-prefix-too-long = argumen titik terlalu panjang ({ $len } karakter, maksimum { $max })
error-prefix-too-short = awalan titik terlalu pendek ({ $len } karakter, minimum { $min })
error-prefix-not-base32 = argumen titik berisi karakter di luar alfabet base32
error-already-pending = permintaan tautan sudah tertunda
error-link-exists = tautan dengan tujuan sudah ada
error-peer-link-exists = { $peer } melaporkan bahwa tautan sudah ada. Jalankan `lptr grant revoke` pada titik tersebut, lalu kirim ulang permintaan.
error-cooldown-active = masa jeda aktif: { $remaining } detik lagi sebelum percobaan berikutnya
error-request-not-found = permintaan tidak ditemukan: { $id }
error-wrong-state = permintaan { $id } berada dalam status { $state }, seharusnya { $expected }
error-wrong-pick = pilihan verifikasi salah. Tautan tidak selesai.
error-verification-timeout = jendela waktu verifikasi habis
error-peer-binding-mismatch = identitas rekan tidak cocok dengan tujuan
error-target-not-found = tidak ada tujuan ditemukan untuk "{ $prefix }" pada hasil penemuan
error-version-mismatch = versi tidak cocok: klien v{ $client_v }, server v{ $server_v }. Mulai ulang layanan setelah pembaruan.
error-unknown-command = perintah tidak dikenal "{ $cmd }". Layanan mungkin memakai versi lama. Mulai ulang setelah pembaruan.

# -- Transport errors --
error-transport = galat transportasi: { $detail }
error-transport-daemon-unavailable = daemon DNS-SD tidak tersedia: { $detail }
error-transport-registration-failed = pendaftaran DNS-SD gagal: { $detail }
error-transport-browse-failed = penelusuran DNS-SD gagal: { $detail }
error-transport-all-unreachable = semua alamat rekan tidak dapat dijangkau
error-transport-bind-failed = bind gagal pada port { $port }: { $detail }
error-transport-bind-failed-no-port = bind gagal: { $detail }
error-transport-unknown-network = jaringan tidak dikenal "{ $detail }"; hanya "local" yang tersedia

# -- Link messages --
msg-overlay-peer-id = rekan: { $peer }
msg-verification-emoji = { $emoji } - { $secs }s
header-status = STATUS
header-last-seen = TERLIHAT TERAKHIR
msg-no-control-links = tidak ada tautan kontrol
msg-no-grants = tidak ada izin
msg-no-grant-requests = tidak ada permintaan tertunda
status-online = daring
status-offline = luring
msg-link-complete = ditautkan dengan { $peer }
msg-link-failed = tautan gagal: { $detail }
msg-point-removed = titik dihapus
msg-point-removed-hint = untuk menautkan titik lagi, jalankan `lptr control request <point>` atau `lptr grant add <point>`
msg-pick-prompt = Pilih 1, 2, atau 3:
msg-link-denied-or-failed = tujuan menolak atau verifikasi gagal
error-ping-connection-failed = koneksi ke rekan gagal

# -- Internal error codes --
error-internal = galat internal: { $detail }
error-handshake = galat jabat tangan: { $detail }
error-invalid-params = parameter perintah tidak valid
error-invalid-params-detail = parameter perintah tidak valid: { $detail }

# -- Network output --
header-type = TIPE
header-state = STATUS
header-peer-name = NAMA
header-presence = KEHADIRAN
label-state = Status
label-type = Jenis
label-interface-type = Jenis antarmuka
label-interface-name = Nama antarmuka
label-local-ip = IP lokal
label-discovery = Penemuan
label-permission = Izin
label-settings-path = Pengaturan
label-ips = IP
label-tailnet = Tailnet
label-auth-state = Status autentikasi
label-virtual-ip = IP virtual
label-hostname = Nama host
label-network-name = Nama jaringan
label-version = Versi
msg-network-peers-title = Rekan Jaringan
msg-no-network-peers = tidak ada rekan jaringan
msg-network-added = ditambahkan "{ $name }" ({ $state })
error-unknown-network-name = jaringan tidak dikenal "{ $name }"; profil yang dikenal: { $known }
error-peers-local = `network peers` tidak berlaku untuk local. Gunakan `point discover` sebagai gantinya.
error-secret-empty = rahasia kosong; salurkan ke stdin
error-duplicate-name = profil bernama "{ $name }" sudah ada
error-join-failed = gagal bergabung: { $detail }

# -- SAS emoji names (64 entries, protocol v1) --
emoji-00 = anjing
emoji-01 = kucing
emoji-02 = singa
emoji-03 = kuda
emoji-04 = unicorn
emoji-05 = babi
emoji-06 = gajah
emoji-07 = kelinci
emoji-08 = panda
emoji-09 = ayam
emoji-10 = penguin
emoji-11 = kura-kura
emoji-12 = ikan
emoji-13 = gurita
emoji-14 = kupu-kupu
emoji-15 = bunga
emoji-16 = pohon
emoji-17 = kaktus
emoji-18 = jamur
emoji-19 = bola dunia
emoji-20 = bulan
emoji-21 = awan
emoji-22 = api
emoji-23 = pisang
emoji-24 = apel
emoji-25 = stroberi
emoji-26 = jagung
emoji-27 = pizza
emoji-28 = kue
emoji-29 = hati
emoji-30 = senyuman
emoji-31 = robot
emoji-32 = topi
emoji-33 = kacamata
emoji-34 = kunci bengkel
emoji-35 = santa
emoji-36 = jempol
emoji-37 = payung
emoji-38 = jam pasir
emoji-39 = jam
emoji-40 = kado
emoji-41 = bohlam lampu
emoji-42 = buku
emoji-43 = pensil
emoji-44 = klip kertas
emoji-45 = gunting
emoji-46 = gembok
emoji-47 = kunci
emoji-48 = palu
emoji-49 = telepon
emoji-50 = bendera
emoji-51 = kereta api
emoji-52 = sepeda
emoji-53 = pesawat
emoji-54 = roket
emoji-55 = piala
emoji-56 = bola
emoji-57 = gitar
emoji-58 = terompet
emoji-59 = lonceng
emoji-60 = jangkar
emoji-61 = headphone
emoji-62 = map
emoji-63 = pin

# -- Status screen --
status-service-line = layanan: { $state } (v{ $version }, waktu aktif { $uptime }s)
status-links-line = tautan: { $control } kontrol, { $grant } izin, { $online } daring
status-discovery-line = penemuan: penyiaran { $adv }
service-status-stopped = layanan: berhenti. Mulai dengan: lptr service run
service-status-not-responding = layanan: tidak merespons
msg-wrong-pick = pilihan salah: tautan tidak selesai
msg-request-ended = permintaan { $id } { $state }

# -- Client connector errors --
error-no-service = tidak ada layanan yang berjalan. Mulai dengan: lptr service run
error-service-no-reply = layanan tidak menjawab dalam { $secs } detik. Mulai ulang dengan: lptr service run
error-lost-connection = koneksi ke layanan terputus
error-protocol = galat protokol: { $detail }
error-invalid-pick-number = nomor pilihan tidak valid

error-wire-responder-exited = penanggap tautan keluar sebelum pertukaran selesai
error-expected-input = pesan input pilihan seharusnya diterima
msg-link-cancelled = permintaan tautan dibatalkan
msg-link-cancelled-by-requester = pemohon membatalkan permintaan tautan

error-peer-rejected = rekan menolak koneksi. Rekan mungkin telah menghapus perangkat ini. Jalankan `lptr point remove <point>` lalu kirim `lptr control request` baru.
error-dial-failed = koneksi gagal: { $detail }
error-dial-walk-timeout = tidak ada kandidat yang menjawab dalam { $secs } detik
error-peer-version =
    { $upgrade ->
        [self] rekan menggunakan versi protokol { $theirs }, sedangkan titik ini menggunakan versi protokol { $ours }. Tingkatkan lptr di titik ini.
       *[peer] rekan menggunakan versi protokol { $theirs }, sedangkan titik ini menggunakan versi protokol { $ours }. Tingkatkan lptr di rekan.
    }
# -- Link and grant output --
header-link = TAUTAN
header-kind = JENIS
header-request-id = ID
header-remaining = SISA
header-since = SEJAK
header-granted = DIBERIKAN
header-processes = PROSES
link-none = -
link-control = kontrol
link-grant = izin
link-both = keduanya
kind-control = kontrol
kind-grant = izin
error-no-grant = tidak ada izin untuk titik tersebut
error-no-provider = titik tujuan tidak menyediakan { $capability }
msg-grant-exists = { $peer } sudah mengontrol titik ini
msg-grant-complete = { $peer } sekarang dapat mengontrol titik ini
msg-grant-revoked = izin untuk { $peer } ({ $name }) dihapus
msg-grant-revoke-counts = sesi ditutup: { $sessions }, proses diakhiri: { $processes }
label-granted = Diberikan
label-status = Status
label-address = Alamat
label-network = Jaringan
label-processes = Proses
status-requests-line = permintaan: { $pending } tertunda
status-sessions-line = sesi: { $sessions }
status-processes-line = proses: { $processes }

# -- Removed commands --
usage-removed-use-control = perintah ini sudah dihapus. Gunakan `control` sebagai gantinya.
usage-removed-use-grant = perintah ini sudah dihapus. Gunakan `grant` sebagai gantinya.
usage-point-list-removed = `point list` sudah dihapus. Gunakan `control list`, `grant list`, atau `point discover`.

msg-discovery-no-point = tidak ada titik di sekitar
msg-discovery-points-nearby = { $count } titik di sekitar

# -- The terminal command --
error-cwd-missing = direktori kerja tidak ada di titik tujuan
error-cwd-unreadable = titik tujuan tidak dapat membaca direktori kerja tersebut
error-spawn-failed = titik tujuan tidak dapat memulai perintah
error-session-lost = koneksi ke titik tujuan terputus
error-exec-no-words = tidak ada perintah setelah `--`
error-service-stopped-mid-stream = layanan berhenti saat perintah berjalan
msg-exec-ended-by-signal = perintah berakhir dengan sinyal { $number } ({ $name })
msg-exec-stopped = perintah berhenti

# -- Terminal sessions --
header-shell = SHELL
header-directory = DIREKTORI
header-created = DIBUAT
header-attached = TERHUBUNG
msg-terminal-list-empty = tidak ada sesi terminal yang berjalan di titik tujuan
msg-terminal-holder-needs-restart = proses yang mempertahankan sesi terminal di titik tujuan menggunakan versi lain. Mulai ulang proses tersebut untuk menggunakan sesi terminalnya.
error-session-not-found = tidak ada sesi terminal dengan nama atau ID tersebut yang berjalan di titik tujuan. Untuk ID, tulis '$' dan ID bersama-sama di dalam tanda petik tunggal, seperti '$3fa9c01b'.
error-result-not-found = tidak ada hasil tertunda untuk handle tersebut di titik tujuan. Hasil hanya dapat dibaca sekali dan berakhir bersama sesi terminalnya.
error-result-restarted = pembacaan hasil ini berakhir karena proses yang mempertahankan sesi di titik tujuan dimulai ulang. Jalankan lagi perintah untuk membaca hasilnya.
error-name-in-use = sesi terminal dengan nama tersebut sudah berjalan di titik tujuan
error-shell-invalid = shell tidak ada di titik tujuan atau tidak dapat dijalankan
error-pty-unavailable = titik tujuan tidak dapat membuka perangkat terminal
error-resource-exhausted = titik tujuan tidak memiliki proses atau deskriptor berkas yang bebas untuk sesi tersebut
error-size-too-large = ukuran terminal berada di luar batas: 1 hingga 10000 kolom, 1 hingga 10000 baris, dan paling banyak 16 MiB untuk sel
error-holder-version = proses yang mempertahankan sesi terminal di titik tujuan menggunakan versi lain. Mulai ulang proses tersebut untuk menggunakan sesi terminalnya.
error-holder-lost = proses yang mempertahankan sesi terminal di titik tujuan telah berakhir dan sesi terminalnya hilang
error-holder-lock = proses yang mempertahankan sesi di titik masih memegang kuncinya 5 detik setelah dihentikan. Prosesnya mungkin masih berjalan; hentikan lagi nanti.
error-holder-unavailable = proses yang mempertahankan sesi di titik tujuan tidak dimulai. Log layanan di titik tujuan menunjukkan penyebabnya.
error-control-client = klien kontrol tidak mengirim input tombol
error-not-a-terminal = perintah ini memerlukan terminal untuk input dan outputnya. Gunakan `terminal new -d` untuk memulai sesi tanpa terminal.
error-detach-keys-invalid = urutan tombol untuk memutus koneksi "{ $keys }" tidak valid. Gunakan daftar tombol yang dipisahkan koma, seperti ctrl-\,d, atau nilai none.
error-config-invalid = berkas konfigurasi { $path } berisi nilai yang tidak valid untuk { $key }
msg-attach-hint = terhubung ke sesi terminal { $name }. Tekan { $keys } untuk memutus koneksi.
msg-attach-hint-off = terhubung ke sesi terminal { $name }. Tombol pemutus koneksi dinonaktifkan.
msg-detach-pending = tombol pemutus koneksi: selesaikan { $keys } atau tekan tombol lain untuk mengirim keduanya
msg-detached = terputus dari sesi terminal { $name }
msg-session-ended-code = sesi terminal berakhir: shell-nya keluar dengan kode { $code }
msg-session-ended-signal = sesi terminal berakhir: shell-nya berakhir dengan sinyal { $signal }
msg-session-stopped = sesi terminal { $name } dihentikan
msg-session-ended-still-running = sesi terminal berakhir: shell-nya masih berjalan sebagai proses { $pid }
label-session-id = ID Sesi
label-shell = Shell
label-created = Dibuat
label-attached = Terhubung
label-creator = Pembuat
label-client = Klien
kind-interactive = interaktif

# -- The process table --
header-id = ID
header-controller = PENGONTROL
header-started = DIMULAI
header-command = PERINTAH
msg-no-processes = tidak ada proses
error-process-not-found = tidak ada proses dengan ID tersebut pada layanan ini
state-starting = dimulai
state-running = berjalan
state-ending = berakhir
kind-terminal = terminal
kind-agent = agen
label-process-id = ID Proses
label-controller = Pengontrol
label-started = Dimulai
label-command = Perintah
label-directory = Direktori
label-pid = PID
msg-process-stopped = proses { $id } berakhir dengan sinyal { $number } ({ $name })
msg-process-exited = proses { $id } berakhir dengan sendirinya dengan kode { $code }
msg-process-still-running = sesi terminal { $id } berakhir dan shell-nya masih berjalan sebagai proses { $pid }
label-session = Sesi

## The default Point and the network flag (English until the translation lands)
error-config-read = berkas konfigurasi { $path } tidak dapat dibaca: { $detail }
error-config-syntax = berkas konfigurasi { $path } bukan dokumen TOML yang valid. Perbaiki atau hapus berkas tersebut.
error-config-write = berkas konfigurasi { $path } tidak dapat ditulis: { $detail }
error-no-config-dir = direktori konfigurasi tidak dapat ditentukan. Tetapkan LPTR_CONFIG_DIR ke sebuah direktori.
error-no-default-point = tidak ada titik yang ditentukan, LPTR_POINT tidak ditetapkan, dan tidak ada titik default yang ditetapkan. Tentukan titik atau tetapkan titik default dengan `lptr point use <point>`.
error-no-path-on-network = tidak ada jalur ke titik melalui jaringan { $network }. Jaringan yang memiliki jalur: { $available }
error-point-ambiguous = "{ $prefix }" cocok dengan lebih dari satu titik: { $matches }. Tambahkan karakter dari ID Titik.
error-point-source-config = titik berasal dari titik default dalam { $path }. Jalankan `lptr point use <point>` untuk menetapkan titik default lain, atau `lptr point use --clear`.
error-point-source-env = titik "{ $value }" berasal dari variabel LPTR_POINT. Ubah variabel tersebut atau hapus dari lingkungan.
error-point-unknown = tidak ada titik yang dikontrol oleh titik ini yang cocok dengan "{ $prefix }". Jalankan `lptr control list` untuk melihat titik tersebut.
error-session-on-other-network = sesi dengan titik berjalan melalui jaringan { $network } dan memiliki aliran terbuka. Akhiri aliran tersebut terlebih dahulu atau jangan gunakan --network.
header-active = AKTIF
state-draining = mengosongkan
msg-default-point-cleared = titik default { $name } ({ $short }) telah dihapus. Kini tidak ada titik default yang ditetapkan.
msg-default-point-none = tidak ada titik default yang ditetapkan
msg-default-point-none-set = sebelumnya tidak ada titik default yang ditetapkan
msg-default-point-removed = titik yang dihapus adalah titik default. Kini tidak ada titik default yang ditetapkan.
msg-default-point-set = titik default sekarang adalah { $name } ({ $short })
msg-default-point-show = titik default: { $name } ({ $short }), sumber: { $source }
msg-default-point-show-env = titik default: { $value }, sumber: { $source }
msg-point-from-config = Titik: { $name } ({ $short })
msg-point-from-env = Titik: { $value } (LPTR_POINT)

# Remote files
error-file-exists = { $path } sudah ada
error-file-hash-mismatch = SHA-256 dari { $path } berbeda antara kedua ujung
error-file-io = operasi file gagal di { $path } (error { $errno })
error-file-name-invalid = nama tidak valid di titik tujuan: { $path }
error-file-no-space = disk penuh (ENOSPC) di { $path }
error-file-not-a-file = { $path } bukan file
error-file-not-a-folder = { $path } bukan folder
error-file-not-empty = folder { $path } tidak kosong
error-file-not-found = { $path } tidak ada di titik tujuan
error-file-permission-denied = izin ditolak: { $path }
error-file-protected-folder = macOS melindungi { $path }. Di titik tujuan, izinkan LoopTier di Pengaturan Sistem > Privasi & Keamanan > File dan Folder
error-file-special = { $path } adalah FIFO, perangkat, atau soket
error-file-target-silent = titik tujuan tidak mengirim apa pun selama 10 detik, sehingga perintah berhenti
header-modified = DIUBAH
header-size = UKURAN
kind-file = file
kind-folder = folder
kind-link = tautan
kind-other = lainnya
label-children = Item
label-kind = Jenis
label-mode = Mode
label-modified = Diubah
label-path = Jalur
label-size = Ukuran
label-target = Target tautan
msg-file-moved = { $from } dipindahkan ke { $to }
msg-file-plan-more = dan { $count } jalur lagi
msg-file-plan-move = akan memindahkan { $path }
msg-file-plan-remove = akan menghapus { $path }
msg-file-progress = { $bytes } byte, { $rate } byte/dtk, { $secs } dtk
msg-file-removed = { $path } dihapus: total { $count } jalur
msg-file-rm-stopped = penghapusan { $path } dihentikan: { $count } jalur dihapus, sisanya tetap ada
msg-file-rm-stopped-no-count = penghapusan dihentikan. Titik tujuan tidak mengirim jumlah dalam 5 detik.
msg-file-tree-skipped = { $status } { $rel }: { $reason }
usage-file-json-stdout = --json tidak berfungsi dengan - sebagai file lokal. Hapus --json, atau sebutkan file lokal.
usage-file-mv-cross-point = file mv bekerja pada satu titik. Sumber dan tujuan menyebut dua titik.
usage-file-mv-empty-path = file mv memerlukan jalur di kedua sisi. Jalur kosong tidak menyebut file apa pun. Untuk menyebut folder home, tulis ~.
usage-file-recursive-stdin = - (stdin) tidak berfungsi dengan --recursive. Sebutkan folder lokal.
usage-file-recursive-stdout = - (stdout) tidak berfungsi dengan --recursive. Sebutkan folder lokal.
usage-file-rm-empty-path = file rm memerlukan jalur. Jalur kosong tidak menyebut file apa pun. Untuk menyebut folder home, tulis ~.

# Clipboard
error-clipboard-busy = papan klip titik sedang sibuk; jalankan perintah lagi
error-clipboard-empty = papan klip titik kosong
error-clipboard-empty-text = teks kosong; mengosongkan papan klip bukan sebuah perintah
error-clipboard-hash-mismatch = item papan klip berubah di tengah jalan dan hash-nya tidak cocok; jalankan perintah lagi
error-clipboard-image-only = papan klip titik berisi gambar dan tidak ada teks; gunakan --image <path> untuk menyimpan gambar
error-clipboard-image-stdout-json = --json dan --image - sama-sama menulis ke output standar; beri --image jalur file
error-clipboard-no-data-control = sesi tampilan titik tidak memberi layanan akses ke papan klip; sesi GNOME tidak menyediakan protokol data-control
error-clipboard-no-display = titik tidak punya sesi tampilan, jadi tidak punya papan klip; masuk ke sesi desktop di titik
error-clipboard-no-text = berikan teks, --stdin, atau --file <path>
error-clipboard-not-png = gambar bukan file PNG; papan klip hanya menerima gambar PNG
error-clipboard-not-text = teks bukan UTF-8 yang valid; papan klip hanya menerima teks UTF-8
error-clipboard-pasteboard-denied = macOS menolak pembacaan pasteboard; izinkan layanan di pengaturan "Tempel dari App Lain"
error-clipboard-text-and-input = dengan --stdin atau --file, berikan titik saja
error-clipboard-watch-image-folder = dengan --watch, --image menerima folder, bukan -
msg-clipboard-progress = { $bytes } byte, { $rate } byte/dtk, { $secs } dtk
msg-clipboard-watch-busy = satu perubahan dilewati: papan klip titik tetap sibuk
msg-clipboard-watch-item = seq { $seq } dari { $origin }: { $type }, { $size } byte
msg-clipboard-watch-mixed = seq { $seq } dari { $origin }: teks, { $text } byte, dan gambar, { $image } byte
msg-clipboard-watch-skipped = seq { $seq } dari { $origin }: satu item tersembunyi atau sementara dilewati; --include-concealed menampilkannya

# The service commands and the watch form
error-service-older = layanan menjalankan versi yang lebih lama daripada baris perintah ini. Mulai ulang layanan setelah pembaruan.
header-change = PERUBAHAN
kind-change-added = ditambahkan
kind-change-updated = diperbarui
kind-change-removed = dihapus
error-watch-lagged = pemantauan tertinggal dari perubahan layanan. Mulai lagi untuk mendapatkan status terkini.
error-terminal-list-watch-point = terminal list --watch hanya mengikuti sesi di titik ini. Jalankan tanpa titik dan tanpa --network.
msg-terminal-holder-running = proses yang mempertahankan sesi terminal di titik ini sedang berjalan
msg-terminal-holder-absent = tidak ada proses yang mempertahankan sesi terminal di titik ini
msg-terminal-list-empty-here = tidak ada sesi terminal yang berjalan di titik ini
msg-terminal-holder-needs-restart-here = proses yang mempertahankan sesi terminal di titik ini menggunakan versi lain. Mulai ulang proses tersebut untuk menggunakan sesi terminalnya.
msg-terminal-list-watch-help = Tampilkan status, lalu setiap perubahan, sampai Anda menghentikan perintah. Pemantauan hanya mengikuti titik ini: LPTR_POINT dan titik default tidak berlaku.

# -- The session holder --
msg-holder-help = Mulai ulang atau hentikan proses yang mempertahankan sesi pada sebuah titik.
msg-holder-restart-help = Pindahkan proses yang mempertahankan sesi pada sebuah titik ke biner terinstal tanpa menghentikannya. Setiap sesi mempertahankan shell, layar, dan riwayat gulirnya.
msg-holder-restart-force-help = Jika pemeriksaan gagal, hentikan proses lama dan akhiri sesinya. Permintaan berikutnya kemudian memulai proses baru.
msg-holder-restart-dry-run-help = Jalankan hanya pemeriksaan mulai ulang dan jangan ubah apa pun.
msg-holder-stop-help = Hentikan proses yang mempertahankan sesi pada sebuah titik, lalu akhiri setiap sesi terminal dan sesi agennya.
msg-holder-stop-force-help = Akhiri sesi yang terbuka bersama proses yang mempertahankannya.
msg-holder-stop-dry-run-help = Tampilkan sesi yang diakhiri oleh penghentian, dan jangan hentikan apa pun.
msg-holder-restarted =
    { $count ->
        [one] proses yang mempertahankan sesi berpindah dari { $before } ke { $after } tanpa berhenti dengan { $count } sesi dalam { $millis } ms
       *[other] proses yang mempertahankan sesi berpindah dari { $before } ke { $after } tanpa berhenti dengan { $count } sesi dalam { $millis } ms
    }
msg-holder-restart-forced =
    { $count ->
        [one] pemeriksaan gagal, sehingga proses lama berhenti dan { $count } sesi berakhir; proses baru melayani titik
       *[other] pemeriksaan gagal, sehingga proses lama berhenti dan { $count } sesi berakhir; proses baru melayani titik
    }
msg-holder-none = tidak ada proses yang mempertahankan sesi yang berjalan di titik
msg-holder-stopped =
    { $count ->
        [one] proses yang mempertahankan sesi berhenti dan { $count } sesi berakhir
       *[other] proses yang mempertahankan sesi berhenti dan { $count } sesi berakhir
    }
msg-holder-stop-dry-run =
    { $count ->
        [0] penghentian tidak mengakhiri sesi
        [one] penghentian mengakhiri { $count } sesi:
       *[other] penghentian mengakhiri { $count } sesi:
    }
msg-holder-session = { $name } (${ $id }), { $kind }
msg-holder-session-terminal = sesi terminal
msg-holder-session-agent = sesi agen
msg-holder-restart-dry-run =
    { $count ->
        [one] pemeriksaan berhasil: { $count } sesi akan tetap ada ketika proses yang mempertahankan sesi berpindah dari { $before } ke { $after }
       *[other] pemeriksaan berhasil: { $count } sesi akan tetap ada ketika proses yang mempertahankan sesi berpindah dari { $before } ke { $after }
    }
msg-holder-restart-dry-run-failed =
    { $count ->
        [0] pemeriksaan gagal; holder restart --force tidak akan mengakhiri sesi
        [one] pemeriksaan gagal; holder restart --force akan mengakhiri { $count } sesi:
       *[other] pemeriksaan gagal; holder restart --force akan mengakhiri { $count } sesi:
    }
msg-holder-old-runs = proses lama masih berjalan bersama semua sesi. Akhiri sesi dan mulai proses baru dengan: lptr holder restart --force
warn-install-holder-socket-kept = peringatan: unit soket proses yang mempertahankan sesi tetap memakai teks lama karena proses berjalan; sesi tetap ada. Teks baru berlaku pada instalasi setelah proses berakhir. Untuk mengakhiri proses dan sesinya sekarang, jalankan: lptr service install --force
warn-install-holder-check = peringatan: proses yang mempertahankan sesi tetap memakai build sebelumnya karena pemeriksaannya gagal; sesi tetap ada. Untuk mengakhirinya dan memulai build baru, jalankan: lptr holder restart --force
error-restart-unsupported = proses yang mempertahankan sesi di titik menjalankan versi yang tidak dapat dimulai ulang tanpa dihentikan
error-state-version = biner baru tidak dapat membaca status tersimpan dari proses yang mempertahankan sesi yang sedang berjalan
error-restart-failed = proses yang mempertahankan sesi gagal dimulai ulang sebelum biner baru dimulai. Log proses tersebut di titik menunjukkan langkahnya.
error-restart-running = proses yang mempertahankan sesi sedang dimulai ulang oleh operasi lain. Coba lagi setelah operasi itu berakhir.
error-restart-input-stalled = program dalam sebuah sesi tidak membaca masukan selama 5 detik, sehingga proses yang mempertahankan sesi tidak dimulai ulang
error-sessions-open = ada sesi yang terbuka dalam proses yang mempertahankannya, dan penghentian akan mengakhirinya. Tampilkan dengan --dry-run atau akhiri dengan --force.
error-service-holder-lock = proses yang mempertahankan sesi di titik ini masih berjalan 5 detik setelah layanan dihentikan. Akhiri proses, lalu jalankan lagi perintahnya.
error-service-socket-path = jalur soket proses yang mempertahankan sesi, { $path }, lebih panjang dari 107 byte. Gunakan direktori data yang lebih pendek.

# -- The agent commands --
msg-agent-help = Daftarkan agen pemrograman pada sebuah titik dan baca statusnya.
msg-agent-list-help = Tampilkan agen pada sebuah titik beserta ketersediaannya.
msg-agent-show-help = Tampilkan satu agen pada sebuah titik beserta bidang dan ketersediaannya.
msg-agent-add-help = Tambahkan agen ke registri sebuah titik.
msg-agent-set-help = Ubah bidang satu agen pada sebuah titik. ID dan jenisnya tidak pernah berubah.
msg-agent-remove-help = Hapus satu agen dari registri sebuah titik.
msg-agent-point-help = Titik (awalan atau ID Perangkat lengkap). Tanpanya, perintah menggunakan LPTR_POINT, titik default, atau titik ini.
msg-agent-id-help = ID agen: 1 sampai 64 huruf kecil, angka, dan tanda hubung, tanpa tanda hubung di kedua ujungnya.
msg-agent-type-help = Jenis agen: codex, claude, pi, opencode, atau custom.
msg-agent-name-help = Nama tampilan: 1 sampai 64 karakter. Dua agen pada satu titik tidak boleh memiliki nama yang sama, tanpa membedakan huruf besar dan kecil.
msg-agent-exec-help = Jalur absolut berkas yang dapat dijalankan. Agen custom memerlukannya.
msg-agent-arg-help = Satu argumen peluncuran. Ulangi opsi untuk setiap argumen sesuai urutan.
msg-agent-env-help = Satu variabel lingkungan peluncuran dalam bentuk KEY=VALUE. Ulangi opsi untuk setiap variabel.
msg-agent-no-args-help = Hapus semua argumen peluncuran.
msg-agent-no-env-help = Hapus semua variabel lingkungan.
msg-agent-json-help = Tampilkan keluaran sebagai JSON.
msg-agent-network-help = Buka sesi hanya melalui jaringan ini: local atau nama profil jaringan.
msg-agent-codex-home-help = Folder home Codex (jenis codex).
msg-agent-profile-help = Profil Codex (jenis codex).
msg-agent-config-dir-help = Folder konfigurasi Claude Code (jenis claude).
msg-agent-permission-mode-help = Mode izin Claude Code: default, acceptEdits, plan, auto, atau dontAsk (jenis claude).
msg-agent-agent-dir-help = Folder agen Pi (jenis pi).
msg-agent-session-dir-help = Folder sesi Pi (jenis pi).
msg-agent-provider-help = Penyedia Pi (jenis pi).
msg-agent-pi-model-help = Pola model Pi, paling banyak 256 byte. Penyedia memerlukannya (jenis pi).
msg-agent-thinking-help = Tingkat pemikiran Pi: default, off, minimal, low, medium, high, xhigh, atau max (jenis pi).
msg-agent-config-file-help = Berkas konfigurasi OpenCode (jenis opencode).
msg-agent-added = ditambahkan "{ $id }" ({ $type }, { $state })
msg-agent-changed = diubah: { $fields }
msg-agent-removed = dihapus "{ $id }"
msg-agent-none = tidak ada agen yang terdaftar pada titik ini; tambahkan satu dengan: lptr agent add
header-agent = AGEN
header-agent-name = NAMA
header-availability = KETERSEDIAAN
header-version = VERSI
label-agent-id = ID agen
label-executable = Berkas yang dapat dijalankan
label-agent-codex-home = Home Codex
label-agent-profile = Profil
label-agent-config-dir = Folder konfigurasi
label-agent-permission-mode = Mode izin
label-agent-agent-dir = Folder agen
label-agent-session-dir = Folder sesi
label-agent-provider = Penyedia
label-agent-pi-model = Model
label-agent-thinking = Pemikiran
label-agent-config-file = Berkas konfigurasi
label-arguments = Argumen
label-environment = Lingkungan
label-availability = Ketersediaan
error-agent-duplicate = agen dengan ID "{ $id }" sudah ada pada titik ini
error-agent-duplicate-name = agen bernama "{ $name }" sudah ada pada titik ini; dua agen tidak boleh memiliki nama yang sama, tanpa membedakan huruf besar dan kecil
error-agent-unknown = tidak ada agen dengan ID "{ $id }"; ID yang dikenal: { $known }
error-agent-busy = agen "{ $id }" memiliki sesi yang berjalan: { $sessions }; hentikan sesi tersebut terlebih dahulu
error-agent-unknown-type = jenis agen "{ $type }" tidak dikenal oleh titik; perbarui lptr pada titik tersebut
error-agent-invalid-params = parameter agen melanggar aturannya: { $detail }
error-agent-registry-invalid = registri agen tidak dapat diurai: { $detail }; perbaiki atau pindahkan berkas tersebut
usage-agent-id = ID agen "{ $id }" tidak valid; gunakan 1 sampai 64 huruf kecil, angka, dan tanda hubung, tanpa tanda hubung di kedua ujungnya
usage-agent-custom-exec = agen custom memerlukan --exec <path>
usage-agent-exec-absolute = jalur --exec "{ $path }" bukan jalur absolut; berikan jalur lengkap
usage-agent-foreign-field = jenis { $type } tidak menerima --{ $flag }; bidangnya: { $flags }
usage-agent-select = "{ $value }" bukan nilai untuk --{ $flag }; gunakan salah satu: { $values }
usage-agent-env-form = "{ $value }" tidak berbentuk KEY=VALUE; KEY dimulai dengan huruf atau "_" dan hanya berisi huruf, angka, dan "_"
usage-agent-env-repeat = kunci lingkungan { $key } diberikan dua kali
usage-agent-set-no-field = agent set memerlukan setidaknya satu bidang untuk diubah
usage-agent-pi-model-needed = penyedia Pi memerlukan model; berikan --pi-model <pattern>
usage-agent-size = entri agen tidak muat dalam badan satu frame protokol; gunakan lebih sedikit argumen dan nilai lingkungan atau yang lebih pendek

# -- Agent sessions --
msg-agent-session-help = Mulai, hubungkan, tampilkan, dan hentikan sesi agen pada sebuah titik.
msg-agent-session-new-help = Mulai sesi agen di sebuah direktori pada titik dan hubungkan ke sesi tersebut.
msg-agent-session-attach-help = Hubungkan ke sesi agen pada sebuah titik. Sesi yang berakhir dimulai lagi dengan bentuk pelanjutannya.
msg-agent-session-list-help = Tampilkan sesi agen pada sebuah titik.
msg-agent-session-show-help = Tampilkan satu sesi agen pada sebuah titik beserta proses dan kliennya.
msg-agent-session-send-help = Tulis prompt ke masukan sesi agen, lalu kirim Enter.
msg-agent-session-interrupt-help = Kirim tombol interupsi jenis agen ke sesi agen.
msg-agent-session-stop-help = Hentikan sesi agen pada sebuah titik dan hapus catatannya.
msg-agent-session-agent-help = ID agen.
msg-agent-session-cwd-help = Direktori sesi absolut pada titik.
msg-agent-session-branch-help = Cabang yang sudah ada untuk dipilih sebelum dimulai.
msg-agent-session-name-help = Nama sesi: 1 sampai 64 karakter, tanpa ':', tanpa '.', tanpa karakter kontrol, dan tidak diawali '-' atau '$'.
msg-agent-session-detached-help = Mulai sesi dan langsung kembali, tanpa menghubungkan.
msg-agent-session-selector-help = Sesi: namanya, atau '$' dan ID-nya dalam tanda petik shell.
msg-agent-session-attach-selector-help = Sesi: namanya, '$' dan ID-nya, atau '@' dan ID sesi native dengan --agent.
msg-agent-session-all-help = Tambahkan sesi tersimpan dari penyimpanan agen pada titik.
msg-agent-session-detach-keys-help = Urutan tombol pemutusan dalam format docker, atau none.
msg-agent-session-prompt-help = Prompt dengan baris baru dimasukkan dalam bentuk tempelan. Tulis prompt yang diawali '-' setelah '--', seperti: lptr agent session send task-1 -- "-v is a flag".
msg-agent-session-stdin-help = Baca seluruh prompt dari masukan standar dan kirim dalam bentuk tempelan.
msg-agent-session-list-agent-help = Sisakan hanya sesi agen ini.
msg-file-agent-help = Mulai sesi agen dalam satu folder pada titik. Jalur yang tidak ada atau sebuah berkas menyebabkan kegagalan sebelum sesi dibuat.
msg-file-agent-directory-help = Folder pada titik: [<point>:]<directory>. Tautan ke folder akan diikuti.
header-branch = CABANG
header-native = NATIVE
state-ended = ended
state-saved = saved
label-agent = Agen
label-branch = Cabang
label-duration = Durasi
label-holder-session = Sesi pemegang
label-native-id = ID native
msg-agent-session-started = { $name }
msg-agent-session-sent =
    { $bytes ->
        [one] { $bytes } byte dikirim
       *[other] { $bytes } byte dikirim
    }
msg-agent-session-interrupted = tombol interupsi dikirim
msg-agent-session-stopped-signal = agen berakhir karena sinyal { $signal }
msg-agent-session-stopped-code = agen berakhir sendiri dengan kode { $code }
msg-agent-session-stopped-running = sesi ditutup dan agen masih berjalan sebagai proses { $pid }
msg-agent-session-stopped-ended = catatan sesi yang berakhir telah dihapus
msg-agent-session-resumed = sesi { $name } dimulai lagi dengan bentuk pelanjutan jenisnya
msg-agent-attach-hint = terhubung ke sesi agen { $name }. Tekan { $keys } untuk memutuskan.
msg-agent-attach-hint-off = terhubung ke sesi agen { $name }. Tombol pemutusan dinonaktifkan.
msg-agent-session-detached = terputus dari sesi agen { $name }
msg-agent-session-ended-code = sesi agen berakhir: agennya keluar dengan kode { $code }
msg-agent-session-ended-signal = sesi agen berakhir: agennya berakhir karena sinyal { $signal }
msg-agent-session-ended-early = agen sesi { $name } berakhir sebelum sambungan dibuat; baca status keluarnya dengan: lptr agent session show { $args }
msg-agent-session-ended-early-resume = agen sesi { $name } berakhir sebelum sambungan dibuat; baca status keluarnya dengan: lptr agent session show { $args }; mulai agennya lagi dengan: lptr agent session attach { $args }
msg-agent-session-closed = sesi agen { $name } dihentikan
msg-agent-session-list-empty = tidak ada sesi agen di titik tujuan; mulai satu dengan: lptr agent session new
msg-agent-session-list-empty-here = tidak ada sesi agen di titik ini; mulai satu dengan: lptr agent session new
msg-agent-holder-needs-restart = proses yang mempertahankan sesi di titik tujuan menggunakan versi lain. Mulai ulang proses tersebut untuk menggunakan sesi agen.
msg-agent-holder-needs-restart-here = proses yang mempertahankan sesi di titik ini menggunakan versi lain. Mulai ulang proses tersebut untuk menggunakan sesi agen.
msg-agent-store-warning = sesi tersimpan agen { $agent } tidak dapat dibaca: { $detail }
msg-agent-saved-left-out =
    { $count ->
        [one] daftar tidak menyertakan { $count } sesi tersimpan lama dari agen { $agent }; hubungkan ke sesi itu dengan: lptr agent session attach '@<native-id>' --agent { $agent }
       *[other] daftar tidak menyertakan { $count } sesi tersimpan lama dari agen { $agent }; hubungkan ke salah satunya dengan: lptr agent session attach '@<native-id>' --agent { $agent }
    }
error-agent-unavailable = berkas agen yang dapat dijalankan tidak berjalan: { $detail }; periksa dengan: lptr agent show
error-agent-not-a-terminal = perintah ini memerlukan terminal pada masukan dan keluarannya. Gunakan `agent session new -d` untuk memulai sesi tanpa terminal.
error-agent-holder-version = proses yang mempertahankan sesi di titik tujuan menggunakan versi tanpa sesi agen. Mulai ulang proses tersebut untuk memulai sesi agen.
error-agent-holder-lost = proses yang mempertahankan sesi di titik tujuan berakhir, dan sesi agennya berakhir bersamanya; mulai lagi sesi yang berakhir dengan: lptr agent session attach
error-agent-input-stalled = agen tidak menerima masukan selama 5 detik; masukan sebelumnya tetap berada di agen
error-agent-session-ended = agen sesi ini telah berakhir; mulai lagi dengan: lptr agent session attach
error-agent-no-resume-form = agen custom tidak memiliki bentuk pelanjutan, sehingga sesinya tidak dapat dimulai lagi; mulai sesi baru dengan: lptr agent session new
error-agent-native-id-unknown = ID sesi native dari sesi ini tidak diketahui, sehingga sesi tidak dapat dimulai lagi; mulai sesi baru dengan: lptr agent session new
error-agent-not-a-git-tree = direktori sesi bukan pohon kerja git, sehingga --branch tidak berlaku
error-agent-tree-dirty = direktori sesi memiliki perubahan pada berkas yang dilacak; jalankan commit atau stash sebelum --branch
error-agent-branch-not-found = cabang tidak ada; cabang yang tersedia: { $detail }
error-agent-checkout-failed = git checkout gagal: { $detail }
error-agent-checkout-timeout = git checkout melewati batas 60 detik dan layanan menghentikannya. Direktori sesi mungkin berada di antara dua cabang; periksa dengan: git status
error-agent-branch-name = nama cabang yang diawali '-' tidak diterima
error-agent-git-unavailable = git tidak ada pada jalur pencarian layanan di titik tujuan
error-agent-session-not-found = tidak ada sesi agen dengan nama atau ID tersebut di titik tujuan. Untuk ID, tulis '$' dan ID dalam tanda petik shell, seperti '$3fa9c01b'.
error-agent-name-in-use = sesi dengan nama tersebut sudah ada di titik tujuan; sesi agen dan sesi terminal berbagi satu ruang nama
usage-agent-session-cwd-absolute = jalur --cwd "{ $path }" bukan jalur absolut; berikan jalur lengkap pada titik
usage-agent-session-native-agent = sesi dalam bentuk @<native-id> memerlukan --agent <agent>
usage-agent-session-watch-point = agent session list --watch hanya mengikuti sesi titik ini. Jalankan tanpa titik dan tanpa --network.
usage-agent-session-watch-all = agent session list --watch tidak mengikuti sesi tersimpan dari penyimpanan agen. Jalankan tanpa --all.
usage-agent-session-prompt-both = berikan prompt sebagai argumen atau dengan --stdin, bukan keduanya
usage-agent-session-prompt-none = berikan prompt sebagai argumen atau dengan --stdin
usage-agent-session-prompt-too-large = prompt berisi { $bytes } byte; batasnya 1000000 byte
service-unit-written = berkas unit ditulis: { $path }
service-unit-rewritten = berkas unit ditulis ulang: { $path }; layanan dimulai ulang dengan jalur baru
service-plist-rewritten = plist ditulis ulang: { $path }; layanan dimulai ulang dengan jalur baru
service-linger-refused = peringatan: host menolak mode linger; layanan berhenti saat pengguna keluar untuk terakhir kalinya sampai perintah ini dijalankan: loginctl enable-linger { $user }
service-uninstalled = berkas unit dihapus: { $path }; direktori data tetap ada
service-manager-started = { $name } diaktifkan dan dimulai
service-manager-stopped = { $name } dihentikan dan dinonaktifkan; layanan tetap berhenti setelah sistem dimulai ulang
service-manager-restarted = { $name } dimulai ulang
service-manager-line = pengelola layanan: { $kind }, { $fields }
service-manager-unknown = pengelola layanan: tidak diketahui ({ $reason })
service-manager-not-installed = tidak terinstal
service-manager-installed = terinstal
service-manager-enabled = diaktifkan
service-manager-disabled = dinonaktifkan
service-manager-pid = pid { $pid }
service-manager-restarts = mulai ulang { $count }
service-manager-last-exit = kode keluar terakhir { $code }
service-manager-last-signal = sinyal keluar terakhir { $signal }
service-binary-line = biner: { $path }, versi di disk { $disk }, versi yang berjalan { $running }
service-binary-missing-line = binary: { $path } tidak ada, build yang berjalan { $running }
service-value-unknown = tidak diketahui
service-holder-line = holder: { $build }
msg-service-upgrade-help = Alihkan layanan yang terinstal dan proses yang mempertahankan sesinya ke build pada jalur yang ditentukan unit. Semua sesi tetap berjalan.
msg-service-upgrade-json-help = Cetak hasil dalam format JSON.
msg-service-upgrade-not-installed = tidak ada layanan yang terinstal; tidak ada perubahan. Untuk menginstal layanan, jalankan: lptr service install
msg-service-upgrade-outside-manager = layanan berjalan di luar pengelola layanan; layanan kedua tidak dimulai dan tidak ada perubahan
msg-service-upgrade-other-binary = unit menunjuk ke { $path }, yang bukan program ini; tidak ada perubahan
msg-service-upgrade-current = build { $build } sudah digunakan; tidak ada perubahan
msg-service-upgraded =
    { $count ->
       *[other] layanan berpindah dari { $before } ke { $after }; { $count } sesi tetap berjalan
    }
error-service-socket-not-started = { $error }; lptr-holder.socket juga gagal dimulai setelah dihentikan: { $start }
error-service-upgrade-count-unknown = jumlah sesi tidak diketahui: { $cause }
error-service-upgrade-sessions-open =
    { $count ->
       *[other] { $count } sesi terbuka di titik ini dan peningkatan ini mengakhirinya; tidak ada perubahan
    }
service-count-doubt-other-process = proses yang menjawab bukan proses utama unit
service-count-doubt-no-credential = sistem tidak menyebutkan proses untuk koneksi ke layanan
service-count-doubt-no-answer = layanan tidak memberikan jawaban yang dapat digunakan
service-count-doubt-holder-lock = proses yang mempertahankan sesi berjalan dan tidak ada layanan yang menjawab
service-count-doubt-holder-state = layanan tidak dapat mencantumkan sesi dari proses yang mempertahankan sesinya
msg-completions-help = Cetak skrip pelengkapan untuk shell. Tombol Tab kemudian melengkapi perintah, subperintah, dan opsi lptr.
msg-completions-shell-help = Shell untuk skrip.
msg-service-other-build-notice = notice: layanan menggunakan build { $service } dan lptr ini menggunakan build { $client }. Untuk mengalihkan layanan ke build ini, jalankan: lptr service upgrade
service-manual-setup = { $reason }; teks berkas unit berikut dapat digunakan untuk penyiapan manual
error-service-no-runtime-dir = XDG_RUNTIME_DIR tidak ditetapkan; tidak ada pengelola layanan pengguna yang dapat dijangkau dari sesi ini
error-service-no-user-manager = tidak ada pengelola pengguna systemd di host ini ({ $condition })
service-condition-no-systemctl = systemctl tidak ada di PATH
service-condition-manager-state = systemctl --user is-system-running menjawab "{ $state }"
error-service-foreground = layanan berjalan di luar pengelola layanan; hentikan layanan itu terlebih dahulu, lalu jalankan lagi perintahnya
error-service-not-installed = layanan belum terinstal; jalankan: lptr service install
error-service-manager-failed = { $tool } berhenti dengan kode { $code }
error-service-manager-failed-detail = { $tool } berhenti dengan kode { $code }: { $detail }
error-service-manager-unsupported = pengelola layanan platform ini belum didukung; jalankan: lptr service run
error-service-bootout-past-bound = launchd masih mempertahankan agen { $secs } detik setelah launchctl bootout; launchd melaporkan { $state }
error-service-start-silent = layanan tidak menjawab dalam { $secs } detik sejak dimulai; pengelola layanan melaporkan { $state }; baca: lptr service status
error-service-sessions-open =
    { $count ->
        [one] satu sesi terbuka di titik ini dan perintah ini mengakhirinya; jalankan lagi dengan --force
       *[other] { $count } sesi terbuka di titik ini dan perintah ini mengakhirinya; jalankan lagi dengan --force
    }
service-force-help = Akhiri sesi yang terbuka di titik ini (Linux).
service-force-help-reinstall = Akhiri sesi yang terbuka di titik ini ketika instalasi mengakhiri proses yang mempertahankan sesi (Linux).
service-help-example = Contoh: { $command }.
service-run-about = Mulai layanan di latar depan.
service-run-log-level-help = Tingkat log untuk proses ini: info, debug, atau trace. RUST_LOG menggantikannya; kunci log_level di service.toml adalah nilai default.
service-run-log-level-unknown = tingkat log "{ $value }" tidak dikenal; gunakan info, debug, atau trace
service-logs-about = Baca log layanan dari log sistem.
service-logs-lines-help = Tampilkan N baris terakhir (default 100).
service-logs-follow-help = Terus baca baris baru.
service-logs-since-help = Tampilkan baris setelah durasi (10m, 2h, 1d) atau stempel waktu (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS).
service-logs-since-invalid = "{ $value }" bukan durasi (<N>m, <N>h, <N>d) atau stempel waktu (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS)
service-logs-json-help = Tampilkan satu objek JSON per baris.
error-service-sessions-unknown = jumlah sesi tidak diketahui: layanan tidak memberikan jumlah dalam { $secs } detik, atau proses yang mempertahankan sesi berjalan tanpa layanan; perintah ini dapat mengakhiri sesi yang terbuka; jalankan lagi dengan --force
error-service-no-home = HOME tidak ditetapkan; folder unit tidak diketahui
error-service-io-run-tool = tidak dapat menjalankan { $tool }: { $error }
error-service-io-binary-path = tidak dapat membaca jalur biner yang berjalan: { $error }
error-service-io-create-folder = tidak dapat membuat { $path }: { $error }
error-service-io-write-file = tidak dapat menulis { $path }: { $error }
error-service-io-remove-file = tidak dapat menghapus { $path }: { $error }
error-service-tool-missing = { $tool } tidak ada di PATH; log layanan dibaca melalui alat tersebut
error-service-busy = layanan tidak menerima koneksi. Mulai ulang dengan: lptr service run

# The management of an EasyTier network
usage-network-duplicate-peer = URL rekan { $url } muncul dua kali
error-network-type-exists = titik ini sudah memiliki jaringan bertipe { $type }. Satu titik hanya dapat memiliki satu jaringan bertipe ini.
error-network-type-unsupported = jaringan { $name } adalah jaringan Tailcat dan tidak dapat digunakan untuk membuat tautan. Tautkan titik melalui Local, Tailscale, atau EasyTier.
usage-network-relay = nilai relai "{ $value }" bukan "public" dan bukan nama DNS
msg-network-add-tailcat-help = Tambahkan jaringan Tailcat. Jaringan ini tidak memerlukan akun atau server kontrol.
msg-network-add-relay-help = Sumber relai: "public" untuk server relai gratis Tailscale, atau nama DNS server relai Anda. Nilai defaultnya adalah "public".
msg-network-tailcat-notice =
    notice: jaringan ini menggunakan server relai gratis Tailscale (tailcat.dev).
      Server tersebut membatasi laju data dan tidak menjamin ketersediaan. Tailscale dapat menghentikan akses kapan saja.
      Server relai dapat melihat kunci terowongan, alamat jaringan, dan waktu transmisi titik Anda.
      Server tersebut tidak dapat membaca data Anda: LoopTier mengenkripsi semua data dari ujung ke ujung.
      Server relai milik Anda sendiri: lptr network set <name> --relay <host>
label-cause = Penyebab
label-tunnel-address = Alamat terowongan
label-relay = Relai
label-relay-region = Wilayah relai
msg-network-state = "{ $name }": { $state }
msg-network-restarted = "{ $name }" dimulai ulang ({ $state })
msg-network-sessions-closed = sesi ditutup: { $count }
error-network-stopped = jaringan "{ $name }" berstatus stopped. Jalankan `lptr network up { $name }` untuk memulainya.
msg-network-up-help = Mulai instans profil jaringan berstatus stopped.
msg-network-down-help = Hentikan instans profil jaringan dan biarkan profil tetap berstatus stopped. Sesi melalui jaringan berakhir.
msg-network-reconnect-help = Mulai ulang instans profil jaringan. Sesi melalui jaringan berakhir.
msg-network-add-peer-help = URL rekan yang akan dihubungi. Ulangi opsi untuk menambahkan rekan lain. Tanpa rekan, profil menjadi simpul pertama jaringan.
msg-network-set-help = Ubah bidang profil jaringan. Instans yang berjalan dimulai ulang, dan sesinya berakhir.
msg-network-set-name-help = Nama tampilan baru profil.
msg-network-set-secret-help = Baca rahasia jaringan baru dari stdin.
msg-network-set-peer-help = URL rekan dalam daftar baru. Ulangi opsi untuk menambahkan rekan lain. Daftar ini menggantikan daftar yang tersimpan.
msg-network-set-address-help = Alamat virtual baru: "auto" atau CIDR.
msg-network-remove-help = Hapus profil jaringan beserta instans, folder status, dan catatan rutenya. Sesi melalui jaringan berakhir.
usage-network-set-no-field = network set memerlukan setidaknya satu bidang: --name, --secret-stdin, --peer, --address, atau --hostname
msg-network-changed = diubah: { $fields }
msg-network-peer-url = Rekan: { $url }
msg-network-peer-status = Rekan: { $url } ({ $status })
msg-network-peer-cause = Rekan: { $url } ({ $status }: { $cause })
label-enabled = Diaktifkan
header-path = JALUR

# The login and the management of a Tailscale network
label-login-url = URL untuk masuk
label-control = Kontrol
label-health = Kondisi
label-control-server = Server kontrol
msg-network-login-help = Autentikasi simpul pada jaringan Tailscale. Perintah ini menampilkan URL untuk masuk dan menunggu hingga simpul bergabung.
msg-network-logout-help = Keluarkan simpul dari jaringan Tailscale. Server kontrol membuat kunci simpul kedaluwarsa. Sesi melalui jaringan berakhir.
msg-network-login-key-help = Baca kunci autentikasi dari stdin. Simpul bergabung tanpa peramban.
msg-network-login-timeout-help = Waktu tunggu maksimum dalam detik. Nilai defaultnya 0: tanpa batas. Proses masuk terus berjalan setelah batas waktu.
msg-network-login-url = Masuk di: { $url }
msg-network-login-state = "{ $name }": { $state }
msg-network-login-done = joined "{ $name }" ({ $state }): { $ips }
msg-network-login-joined = jaringan "{ $name }" berstatus joined; tidak ada perubahan. Untuk masuk lagi, jalankan `lptr network logout { $name }` lalu `lptr network login { $name }`.
msg-network-login-hint = Jalankan `lptr network login { $name }` untuk masuk.
msg-network-logout-done = keluar dari "{ $name }" ({ $state })
msg-network-logout-key-stays = mesin { $hostname } tetap berada di server kontrol dengan kunci yang valid. Admin dapat menghapusnya dari server tersebut.
msg-network-identity-changed = identitas simpul berubah: server kontrol menyimpan mesin baru; mesin lama tetap kedaluwarsa hingga admin menghapusnya
error-login-failed = gagal masuk: { $detail }
error-login-timeout = proses masuk tidak selesai dalam { $secs } detik. Proses masuk terus berjalan. Jalankan `lptr network show { $name }` untuk membaca URL untuk masuk.
error-logout-failed = gagal keluar: { $detail }. Kunci simpul tetap valid di server kontrol.
error-needs-auth = jaringan "{ $name }" berstatus { $state }. Jalankan `lptr network login { $name }` untuk masuk.
error-control-server-change = server kontrol jaringan tidak dapat diubah. Jalankan `lptr network logout` lalu `lptr network login`, atau jalankan `lptr network remove` lalu `lptr network add`.
msg-network-set-hostname-help = Nama host baru untuk simpul Tailscale. Simpul menerapkannya saat tetap berjalan, dan sesinya tetap aktif.
msg-network-set-relay-help = Sumber relai baru untuk jaringan Tailcat: "public" untuk server relai gratis Tailscale, atau nama DNS server relai Anda. Server terowongan dimulai ulang.
msg-network-relay-changed =
    warning: token jaringan ini berubah. Titik yang hanya memiliki token lama tidak memiliki jalur Tailcat.
      Setiap titik yang ditautkan memerlukan sumber relai yang sama. Sampai saat itu, setiap titik menolak tawaran titik lainnya dengan penyebab "relay_differs".
error-join-failed-relay-saved =
    gagal bergabung: { $detail }. Sumber relai baru sudah disimpan dan akan digunakan saat jaringan dimulai berikutnya.
    { msg-network-relay-changed }
