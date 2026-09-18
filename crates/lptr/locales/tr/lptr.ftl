# Turkish catalog for LoopTier CLI. Mirrors en/lptr.ftl key for key.

# -- Field labels --
label-point-id = Nokta Kimliği
label-name = Ad
label-public-key = Genel anahtar
label-key-residency = Anahtar konumu
label-can-control = Kontrol edebilir
label-can-be-controlled = Kontrol edilebilir
label-capabilities = Yetenekler
bool-yes = evet
bool-no = hayır
capabilities-none = yok
residency-software = yazılım
residency-secure-enclave = Secure Enclave

# -- Error prefix --
error-prefix = hata

# -- Daemon and identity errors --
error-trust-store = güven deposu hatası: { $detail }
error-lock-held = bu veri dizininde başka bir hizmet örneği zaten çalışıyor
error-io = { $context }: { $detail }
error-corrupt-identity = kimlik dosyası bozuk: { $path }: { $detail }
error-missing-key-with-trust = anahtar dosyası eksik: { $path }. Bir güven dosyası mevcut, bu nedenle hizmet yeni bir kimlik oluşturmayacak. Yeniden başlamak için anahtar dosyasını geri yükleyin veya güven dosyasını kaldırın.
error-loose-permissions = { $path } anahtar dosyasının izin kipi { $mode }; grup ve diğerleri için erişim kaldırılmalı. Çalıştırın: chmod go= { $path }
error-loose-dir-permissions = { $path } kimlik dizininin izin kipi { $mode }; grup ve diğerleri için erişim kaldırılmalı. Çalıştırın: chmod go= { $path }
error-identity-exists = kimlik dosyası zaten var: { $path }
error-identity-v1 = kimlik artık kullanılmayan sürüm 1 biçimindedir. Bu üç öğeyi başka bir yere taşıyın, ardından hizmeti yeniden başlatın: { $identity }, { $trust }, { $paths }. Ağ profilleri yerinde kalır. Taşıma işleminden sonra cihazları yeniden eşleştirin.
error-identity-signer-unavailable = { $path } kimlik dosyası "{ $signer }" imzalayıcısını belirtir. Bu kimlik, onu oluşturan programı gerektirir. Hizmet yeni bir kimlik oluşturmayacak.

# -- Informational messages --
error-no-data-dir = veri dizini belirlenemiyor
error-unexpected-reply = beklenmeyen yanıt
error-accept = kabul hatası: { $detail }
warn-discovery-unavailable = { $detail }; bu çalıştırma için keşif kullanılamıyor, hizmet keşif olmadan devam ediyor

# -- Discovery output --
header-point = NOKTA
header-address = ADRES
header-port = PORT
msg-no-points-found = nokta bulunamadı

# -- Ping output --
msg-ping-reply = yanıt
msg-ping-timeout = zaman aşımı
msg-ping-summary = { $sent } sonda gönderildi, { $received } alındı
msg-ping-rtt-label = rtt
msg-ping-no-answer = eş yanıt vermedi

# -- Paths output --
header-network = AĞ
header-latency = GECİKME
msg-no-paths = yol yok

# -- IPC errors --
error-no-link = hedef nokta eşleştirilmemiş. Önce `lptr control request <point>` komutunu çalıştırın.
error-prefix-empty = nokta bağımsız değişkeni boş
error-prefix-too-long = nokta bağımsız değişkeni çok uzun ({ $len } karakter, en fazla { $max })
error-prefix-too-short = nokta öneki çok kısa ({ $len } karakter, en az { $min })
error-prefix-not-base32 = nokta bağımsız değişkeni base32 alfabesi dışında karakterler içeriyor
error-already-pending = bir eşleştirme isteği zaten beklemede
error-link-exists = hedef zaten eşleştirilmiş
error-cooldown-active = bekleme süresi aktif: sonraki denemeye { $remaining } saniye kaldı
error-request-not-found = istek bulunamadı: { $id }
error-wrong-state = { $id } isteği { $state } durumunda, { $expected } bekleniyordu
error-wrong-pick = yanlış doğrulama seçimi. Eşleştirme tamamlanamadı.
error-verification-timeout = doğrulama penceresinin süresi doldu
error-peer-binding-mismatch = eşin kimliği hedefle eşleşmiyor
error-target-not-found = keşif sonucunda "{ $prefix }" için hedef bulunamadı
error-version-mismatch = sürüm uyuşmazlığı: istemci v{ $client_v }, sunucu v{ $server_v }. Yükseltmeden sonra hizmeti yeniden başlatın.
error-unknown-command = bilinmeyen komut "{ $cmd }". Hizmet daha eski bir sürüm olabilir. Yükseltmeden sonra yeniden başlatın.

# -- Transport errors --
error-transport = aktarım hatası: { $detail }
error-transport-daemon-unavailable = DNS-SD arka plan hizmeti kullanılamıyor: { $detail }
error-transport-registration-failed = DNS-SD kaydı başarısız oldu: { $detail }
error-transport-browse-failed = DNS-SD tarama başarısız oldu: { $detail }
error-transport-all-unreachable = eşin tüm adreslerine ulaşılamıyor
error-transport-bind-failed = { $port } portuna bağlanma başarısız oldu: { $detail }
error-transport-bind-failed-no-port = bağlanma başarısız oldu: { $detail }
error-transport-unknown-network = bilinmeyen ağ "{ $detail }"; yalnızca "local" kullanılabilir

# -- Link messages --
msg-overlay-peer-id = eş: { $peer }
msg-verification-emoji = { $emoji } - { $secs } sn
header-status = DURUM
header-last-seen = SON GÖRÜLME
msg-no-control-links = eşleştirilmiş nokta yok
msg-no-grant-requests = bekleyen istek yok
status-online = çevrimiçi
status-offline = çevrimdışı
msg-link-complete = { $peer } ile eşleştirildi
msg-link-failed = eşleştirme başarısız oldu: { $detail }
msg-point-removed = nokta kaldırıldı
msg-pick-prompt = 1, 2 veya 3 seçin:
msg-link-denied-or-failed = hedef reddetti veya doğrulama başarısız oldu
msg-handshake-rejections-one = son bir saniyede 1 el sıkışma reddedildi
msg-handshake-rejections = son bir saniyede { $count } el sıkışma reddedildi
error-ping-connection-failed = eşe bağlantı başarısız oldu

# -- Internal error codes --
error-internal = iç hata: { $detail }
error-handshake = el sıkışma hatası: { $detail }
error-invalid-params = geçersiz komut parametreleri

# -- Network output --
header-type = TÜR
header-state = DURUM
header-peer-name = AD
header-presence = MEVCUDİYET
label-state = Durum
label-type = Tür
label-interface-type = Arabirim türü
label-interface-name = Arabirim adı
label-local-ip = Yerel IP
label-discovery = Keşif
label-permission = İzin
label-settings-path = Ayarlar
label-ips = IP'ler
label-tailnet = Tailnet
label-auth-state = Kimlik doğrulama durumu
label-virtual-ip = Sanal IP
label-hostname = Ana makine adı
label-network-name = Ağ adı
label-version = Sürüm
msg-network-peers-title = Ağ eşleri
msg-no-network-peers = ağ eşi yok
msg-network-added = "{ $name }" eklendi ({ $state })
error-unknown-network-name = bilinmeyen ağ "{ $name }"; bilinen profiller: { $known }
error-peers-local = `network peers` local için geçerli değildir. Bunun yerine `point discover` kullanın.
error-secret-empty = gizli değer boş; standart girdiye aktarın
error-duplicate-name = "{ $name }" adlı bir profil zaten var
error-join-failed = katılma başarısız oldu: { $detail }

# -- SAS emoji names (64 entries, protocol v1) --
emoji-00 = köpek
emoji-01 = kedi
emoji-02 = aslan
emoji-03 = at
emoji-04 = tek boynuzlu at
emoji-05 = domuz
emoji-06 = fil
emoji-07 = tavşan
emoji-08 = panda
emoji-09 = horoz
emoji-10 = penguen
emoji-11 = kaplumbağa
emoji-12 = balık
emoji-13 = ahtapot
emoji-14 = kelebek
emoji-15 = çiçek
emoji-16 = ağaç
emoji-17 = kaktüs
emoji-18 = mantar
emoji-19 = küre
emoji-20 = ay
emoji-21 = bulut
emoji-22 = ateş
emoji-23 = muz
emoji-24 = elma
emoji-25 = çilek
emoji-26 = mısır
emoji-27 = pizza
emoji-28 = pasta
emoji-29 = kalp
emoji-30 = gülen yüz
emoji-31 = robot
emoji-32 = şapka
emoji-33 = gözlük
emoji-34 = ingiliz anahtarı
emoji-35 = noel baba
emoji-36 = başparmak yukarı
emoji-37 = şemsiye
emoji-38 = kum saati
emoji-39 = saat
emoji-40 = hediye
emoji-41 = ampul
emoji-42 = kitap
emoji-43 = kalem
emoji-44 = ataç
emoji-45 = makas
emoji-46 = kilit
emoji-47 = anahtar
emoji-48 = çekiç
emoji-49 = telefon
emoji-50 = bayrak
emoji-51 = tren
emoji-52 = bisiklet
emoji-53 = uçak
emoji-54 = roket
emoji-55 = kupa
emoji-56 = top
emoji-57 = gitar
emoji-58 = trompet
emoji-59 = zil
emoji-60 = çapa
emoji-61 = kulaklık
emoji-62 = klasör
emoji-63 = toplu iğne

# -- Status screen --
status-service-line = hizmet: { $state } (v{ $version }, çalışma süresi { $uptime } sn)
status-links-line = links: { $control } control, { $grant } grant, { $online } online
status-discovery-line = keşif: duyuru { $adv }
service-status-stopped = hizmet: durduruldu. Başlatın: lptr service run
service-status-not-responding = hizmet: yanıt vermiyor
msg-wrong-pick = yanlış seçim: eşleştirme tamamlanamadı
msg-request-ended = istek { $id } { $state }

# -- Client connector errors --
error-no-service = çalışan hizmet yok. Başlatın: lptr service run
error-service-no-reply = hizmet { $secs } saniye içinde yanıt vermedi. Yeniden başlatın: lptr service run
error-lost-connection = hizmetle bağlantı kesildi
error-protocol = protokol hatası: { $detail }
error-invalid-pick-number = geçersiz seçim numarası

error-wire-responder-exited = eşleştirme yanıtlayıcısı, değişim tamamlanmadan önce sonlandı
error-expected-input = seçim girişi iletisi bekleniyordu
msg-link-cancelled = eşleştirme isteği iptal edildi
msg-link-cancelled-by-requester = istek sahibi eşleştirme isteğini iptal etti

error-peer-rejected = eş bağlantıyı reddetti. Eş bu cihazı kaldırmış olabilir. `lptr point remove <point>` komutunu çalıştırın ve yeni bir `lptr control request` gönderin.
error-dial-failed = bağlantı başarısız oldu: { $detail }
error-dial-walk-timeout = hiçbir aday { $secs } saniye içinde yanıt vermedi
msg-discovery-no-point = yakında nokta yok
msg-discovery-points-nearby = yakında { $count } nokta var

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
