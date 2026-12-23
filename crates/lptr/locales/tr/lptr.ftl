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
error-identity-v1 = kimlik artık kullanılmayan sürüm 1 biçimindedir. Bu üç öğeyi başka bir yere taşıyın, ardından hizmeti yeniden başlatın: { $identity }, { $trust }, { $paths }. Ağ profilleri yerinde kalır. Taşıma işleminden sonra cihazlar arasında yeniden bağlantı kurun.
error-identity-signer-unavailable = { $path } kimlik dosyası "{ $signer }" imzalayıcısını belirtir. Bu kimlik, onu oluşturan programı gerektirir. Hizmet yeni bir kimlik oluşturmayacak.

# -- Informational messages --
error-no-data-dir = veri dizini belirlenemiyor
error-unexpected-reply = beklenmeyen yanıt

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
error-no-link = hedef noktayla bağlantı yok. Önce `lptr control request <point>` komutunu çalıştırın.
error-prefix-empty = nokta bağımsız değişkeni boş
error-prefix-too-long = nokta bağımsız değişkeni çok uzun ({ $len } karakter, en fazla { $max })
error-prefix-too-short = nokta öneki çok kısa ({ $len } karakter, en az { $min })
error-prefix-not-base32 = nokta bağımsız değişkeni base32 alfabesi dışında karakterler içeriyor
error-already-pending = bir bağlantı isteği zaten beklemede
error-link-exists = hedefle zaten bağlantı var
error-peer-link-exists = { $peer }, mevcut bir bağlantı olduğunu bildiriyor. O noktada `lptr grant revoke` komutunu çalıştırın, ardından isteği yeniden gönderin.
error-cooldown-active = bekleme süresi aktif: sonraki denemeye { $remaining } saniye kaldı
error-request-not-found = istek bulunamadı: { $id }
error-wrong-state = { $id } isteği { $state } durumunda, { $expected } bekleniyordu
error-wrong-pick = yanlış doğrulama seçimi. Bağlantı tamamlanamadı.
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
msg-no-control-links = kontrol bağlantısı yok
msg-no-grants = yetki yok
msg-no-grant-requests = bekleyen istek yok
status-online = çevrimiçi
status-offline = çevrimdışı
msg-link-complete = { $peer } ile bağlantı kuruldu
msg-link-failed = bağlantı başarısız oldu: { $detail }
msg-point-removed = nokta kaldırıldı
msg-point-removed-hint = noktaya yeniden bağlanmak için `lptr control request <point>` veya `lptr grant add <point>` komutunu çalıştırın
msg-pick-prompt = 1, 2 veya 3 seçin:
msg-link-denied-or-failed = hedef reddetti veya doğrulama başarısız oldu
error-ping-connection-failed = eşe bağlantı başarısız oldu

# -- Internal error codes --
error-internal = iç hata: { $detail }
error-handshake = el sıkışma hatası: { $detail }
error-invalid-params = geçersiz komut parametreleri
error-invalid-params-detail = geçersiz komut parametreleri: { $detail }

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
status-links-line = bağlantılar: { $control } kontrol, { $grant } yetki, { $online } çevrimiçi
status-discovery-line = keşif: duyuru { $adv }
service-status-stopped = hizmet: durduruldu. Başlatın: lptr service run
service-status-not-responding = hizmet: yanıt vermiyor
msg-wrong-pick = yanlış seçim: bağlantı tamamlanamadı
msg-request-ended = istek { $id } { $state }

# -- Client connector errors --
error-no-service = çalışan hizmet yok. Başlatın: lptr service run
error-service-no-reply = hizmet { $secs } saniye içinde yanıt vermedi. Yeniden başlatın: lptr service run
error-lost-connection = hizmetle bağlantı kesildi
error-protocol = protokol hatası: { $detail }
error-invalid-pick-number = geçersiz seçim numarası

error-wire-responder-exited = bağlantı yanıtlayıcısı, değişim tamamlanmadan önce sonlandı
error-expected-input = seçim girişi iletisi bekleniyordu
msg-link-cancelled = bağlantı isteği iptal edildi
msg-link-cancelled-by-requester = istek sahibi bağlantı isteğini iptal etti

error-peer-rejected = eş bağlantıyı reddetti. Eş bu cihazı kaldırmış olabilir. `lptr point remove <point>` komutunu çalıştırın ve yeni bir `lptr control request` gönderin.
error-dial-failed = bağlantı başarısız oldu: { $detail }
error-dial-walk-timeout = hiçbir aday { $secs } saniye içinde yanıt vermedi
error-peer-version =
    { $upgrade ->
        [self] eş, { $theirs } protokol sürümünü kullanıyor; bu nokta ise { $ours } protokol sürümünü kullanıyor. Bu noktadaki lptr programını yükseltin.
       *[peer] eş, { $theirs } protokol sürümünü kullanıyor; bu nokta ise { $ours } protokol sürümünü kullanıyor. Eşteki lptr programını yükseltin.
    }

# -- Link and grant output --
header-link = BAĞLANTI
header-kind = TÜR
header-request-id = İSTEK KİMLİĞİ
header-remaining = KALAN
header-since = BAĞLANTI TARİHİ
header-granted = YETKİ TARİHİ
header-processes = SÜREÇLER
link-none = -
link-control = kontrol
link-grant = yetki
link-both = ikisi de
kind-control = kontrol
kind-grant = yetki
error-no-grant = bu nokta için yetki yok
error-no-provider = hedef nokta { $capability } hizmeti sunmuyor
msg-grant-exists = { $peer } bu noktayı zaten kontrol ediyor
msg-grant-complete = { $peer } artık bu noktayı kontrol edebilir
msg-grant-revoked = { $peer } ({ $name }) için verilen yetki kaldırıldı
msg-grant-revoke-counts = kapatılan oturumlar: { $sessions }, sonlandırılan süreçler: { $processes }
label-granted = Yetki tarihi
label-status = Durum
label-address = Adres
label-network = Ağ
label-processes = Süreçler
status-requests-line = istekler: { $pending } beklemede
status-sessions-line = oturumlar: { $sessions }
status-processes-line = süreçler: { $processes }

# -- Removed commands --
usage-removed-use-control = bu komut kaldırıldı. Bunun yerine `control` kullanın.
usage-removed-use-grant = bu komut kaldırıldı. Bunun yerine `grant` kullanın.
usage-point-list-removed = `point list` kaldırıldı. `control list`, `grant list` veya `point discover` kullanın.

msg-discovery-no-point = yakında nokta yok
msg-discovery-points-nearby = yakında { $count } nokta var

# -- The terminal command --
error-cwd-missing = çalışma dizini hedef noktada mevcut değil
error-cwd-unreadable = hedef nokta bu çalışma dizinini okuyamıyor
error-spawn-failed = hedef nokta komutu başlatamadı
error-session-lost = hedef noktayla bağlantı sona erdi
error-exec-no-words = `--` sonrasında komut yok
error-service-stopped-mid-stream = komut çalışırken hizmet durdu
msg-exec-ended-by-signal = komut, { $number } ({ $name }) sinyaliyle sona erdi
msg-exec-stopped = komut durdu

# -- Terminal sessions --
header-shell = KABUK
header-directory = DİZİN
header-created = OLUŞTURULDU
header-attached = BAĞLI
msg-terminal-list-empty = hedef noktada çalışan uçbirim oturumu yok
msg-terminal-holder-needs-restart = hedef noktadaki oturum tutucu farklı bir sürüm çalıştırıyor. Uçbirim oturumlarını kullanmak için tutucuyu yeniden başlatın.
error-session-not-found = hedef noktada bu ada veya kimliğe sahip bir uçbirim oturumu çalışmıyor. Kimlik için '$' ve kimliği '$3fa9c01b' örneğindeki gibi kabuk tırnakları arasına yazın.
error-result-not-found = hedef noktada bu sonuç tanıtıcısı için bekleyen sonuç yok. Bir sonuç yalnızca bir kez okunur ve uçbirim oturumuyla birlikte sona erer.
error-result-restarted = hedef noktadaki oturum tutucunun yeniden başlatılması gerçekleştiği için bu sonuç okuması sona erdi. Sonucu okumak için komutu yeniden çalıştırın.
error-name-in-use = hedef noktada bu ada sahip bir uçbirim oturumu zaten çalışıyor
error-shell-invalid = kabuk hedef noktada mevcut değil veya çalıştırılamıyor
error-pty-unavailable = hedef nokta bir uçbirim aygıtı açamadı
error-resource-exhausted = hedef noktada oturum için boş süreç veya dosya tanımlayıcısı yok
error-size-too-large = uçbirim boyutu sınırların dışında: sütun ve satır sayısı 1 ile 10000 arasında olmalı ve hücreler en fazla 16 MiB olmalıdır
error-holder-version = hedef noktadaki oturum tutucu farklı bir sürüm çalıştırıyor. Uçbirim oturumlarını kullanmak için tutucuyu yeniden başlatın.
error-holder-lost = hedef noktadaki oturum tutucu sona erdi ve uçbirim oturumları kayboldu
error-holder-lock = noktanın oturum tutucusu, durdurmadan 5 saniye sonra kilidini hâlâ tutuyor. Süreçleri çalışmaya devam edebilir; durdurmayı daha sonra yeniden çalıştırın.
error-holder-unavailable = hedef noktadaki oturum tutucu başlamadı. Hedef noktadaki hizmetin günlüğü nedeni belirtir.
error-control-client = kontrol istemcisi tuş göndermez
error-not-a-terminal = bu komutun girişinde ve çıkışında bir uçbirim gerekir. Uçbirim olmadan uçbirim oturumu başlatmak için `terminal new -d` kullanın.
error-detach-keys-invalid = bağlantıyı kesme tuş dizisi "{ $keys }" geçerli değil. ctrl-\,d gibi virgülle ayrılmış bir tuş listesi veya none değerini kullanın.
error-config-invalid = { $path } yapılandırma dosyası { $key } için geçersiz bir değer içeriyor
msg-attach-hint = { $name } uçbirim oturumuna bağlandı. Bağlantıyı kesmek için { $keys } tuşlarına basın.
msg-attach-hint-off = { $name } uçbirim oturumuna bağlandı. Bağlantıyı kesme tuşu devre dışı.
msg-detach-pending = bağlantıyı kesme tuşu: { $keys } dizisini tamamlayın veya iki tuşu da göndermek için başka bir tuşa basın
msg-detached = { $name } uçbirim oturumundan bağlantı kesildi
msg-session-ended-code = uçbirim oturumu sona erdi: kabuğu { $code } koduyla çıktı
msg-session-ended-signal = uçbirim oturumu sona erdi: kabuğu { $signal } sinyaliyle sona erdi
msg-session-stopped = { $name } uçbirim oturumu durduruldu
msg-session-ended-still-running = uçbirim oturumu sona erdi: kabuğu { $pid } süreci olarak çalışmaya devam ediyor
label-session-id = Oturum Kimliği
label-shell = Kabuk
label-created = Oluşturuldu
label-attached = Bağlı
label-creator = Oluşturan
label-client = İstemci
kind-interactive = etkileşimli

# -- The process table --
header-id = KİMLİK
header-controller = KONTROL EDEN
header-started = BAŞLAMA ZAMANI
header-command = KOMUT
msg-no-processes = süreç yok
error-process-not-found = bu hizmette bu kimliğe sahip bir süreç yok
state-starting = başlıyor
state-running = çalışıyor
state-ending = sonlanıyor
kind-terminal = uçbirim
kind-agent = ajan
label-process-id = Süreç Kimliği
label-controller = Kontrol eden
label-started = Başlama zamanı
label-command = Komut
label-directory = Dizin
label-pid = PID
msg-process-stopped = { $id } süreci { $number } ({ $name }) sinyaliyle sona erdi
msg-process-exited = { $id } süreci kendiliğinden { $code } koduyla sona erdi
msg-process-still-running = { $id } uçbirim oturumu sona erdi ve kabuğu { $pid } süreci olarak çalışmaya devam ediyor
label-session = Oturum

## The default Point and the network flag (English until the translation lands)
error-config-read = { $path } yapılandırma dosyası okunamıyor: { $detail }
error-config-syntax = { $path } yapılandırma dosyası geçerli bir TOML belgesi değil. Dosyayı düzeltin veya kaldırın.
error-config-write = { $path } yapılandırma dosyası yazılamıyor: { $detail }
error-no-config-dir = yapılandırma dizini belirlenemiyor. LPTR_CONFIG_DIR değişkenini bir dizine ayarlayın.
error-no-default-point = bir nokta belirtilmedi, LPTR_POINT ayarlı değil ve varsayılan nokta ayarlı değil. Bir nokta belirtin veya `lptr point use <point>` ile varsayılan noktayı ayarlayın.
error-no-path-on-network = { $network } ağında noktaya giden yol yok. Yol bulunan ağlar: { $available }
error-point-ambiguous = "{ $prefix }" birden fazla noktayla eşleşiyor: { $matches }. Cihaz kimliğinin daha fazla karakterini belirtin.
error-point-source-config = nokta { $path } içindeki varsayılan noktadan alındı. Başka bir varsayılan nokta ayarlamak için `lptr point use <point>` veya `lptr point use --clear` komutunu çalıştırın.
error-point-source-env = "{ $value }" noktası LPTR_POINT değişkeninden alındı. Değişkeni değiştirin veya ayarını kaldırın.
error-point-unknown = bu noktanın kontrol ettiği hiçbir nokta "{ $prefix }" ile eşleşmiyor. Bunları görmek için `lptr control list` komutunu çalıştırın.
error-session-on-other-network = noktayla olan oturum { $network } ağı üzerinden çalışıyor ve açık bir akışı var. Önce bu akışı sonlandırın veya --network seçeneğini kullanmayın.
header-active = ETKİN
state-draining = boşalıyor
msg-default-point-cleared = varsayılan nokta { $name } ({ $short }) kaldırıldı. Artık varsayılan nokta ayarlı değil.
msg-default-point-none = varsayılan nokta ayarlı değil
msg-default-point-none-set = varsayılan nokta ayarlı değildi
msg-default-point-removed = kaldırılan nokta varsayılan noktaydı. Artık varsayılan nokta ayarlı değil.
msg-default-point-set = varsayılan nokta artık { $name } ({ $short })
msg-default-point-show = varsayılan nokta: { $name } ({ $short }), kaynak: { $source }
msg-default-point-show-env = varsayılan nokta: { $value }, kaynak: { $source }
msg-point-from-config = Nokta: { $name } ({ $short })
msg-point-from-env = Nokta: { $value } (LPTR_POINT)

# Remote files
error-file-exists = { $path } zaten var
error-file-hash-mismatch = { $path } için SHA-256 iki uçta farklı
error-file-io = { $path } konumunda dosya işlemi başarısız oldu (hata { $errno })
error-file-name-invalid = ad hedef noktada geçerli değil: { $path }
error-file-no-space = disk dolu (ENOSPC): { $path }
error-file-not-a-file = { $path } bir dosya değil
error-file-not-a-folder = { $path } bir klasör değil
error-file-not-empty = { $path } klasörü boş değil
error-file-not-found = { $path } hedef noktada yok
error-file-permission-denied = izin reddedildi: { $path }
error-file-protected-folder = macOS { $path } yolunu korur. Hedef noktada LoopTier'a Sistem Ayarları > Gizlilik ve Güvenlik > Dosyalar ve Klasörler bölümünden izin verin
error-file-special = { $path } bir FIFO, aygıt veya soket
error-file-target-silent = hedef nokta 10 saniye boyunca hiçbir şey göndermedi, bu yüzden komut durdu
header-modified = DEĞİŞTİRİLME
header-size = BOYUT
kind-file = dosya
kind-folder = klasör
kind-link = bağlantı
kind-other = diğer
label-children = Öğeler
label-kind = Tür
label-mode = Mod
label-modified = Değiştirilme
label-path = Yol
label-size = Boyut
label-target = Bağlantı hedefi
msg-file-moved = { $from } konumundan { $to } konumuna taşındı
msg-file-plan-more = ve { $count } yol daha
msg-file-plan-move = { $path } taşınacak
msg-file-plan-remove = { $path } kaldırılacak
msg-file-progress = { $bytes } bayt, { $rate } bayt/sn, { $secs } sn
msg-file-removed = { $path } kaldırıldı: toplam { $count } yol
msg-file-rm-stopped = { $path } kaldırma işlemi durduruldu: { $count } yol kaldırıldı, kalanı yerinde duruyor
msg-file-rm-stopped-no-count = kaldırma işlemi durduruldu. Hedef nokta 5 saniye içinde sayı göndermedi.
msg-file-tree-skipped = { $status } { $rel }: { $reason }
usage-file-json-stdout = --json, yerel dosya olarak - ile çalışmaz. --json'u çıkarın veya yerel bir dosya belirtin.
usage-file-mv-cross-point = file mv tek bir noktada çalışır. Kaynak ve hedef iki noktayı belirtiyor.
usage-file-mv-empty-path = file mv her iki tarafta da yol ister. Boş yol hiçbir dosyayı belirtmez. Ana klasörü belirtmek için ~ yazın.
usage-file-recursive-stdin = - (stdin) --recursive ile çalışmaz. Yerel bir klasör belirtin.
usage-file-recursive-stdout = - (stdout) --recursive ile çalışmaz. Yerel bir klasör belirtin.
usage-file-rm-empty-path = file rm bir yol ister. Boş yol hiçbir dosyayı belirtmez. Ana klasörü belirtmek için ~ yazın.

# Clipboard
error-clipboard-busy = noktanın panosu meşgul; komutu yeniden çalıştırın
error-clipboard-empty = noktanın panosu boş
error-clipboard-empty-text = metin boş; panoyu boşaltmak bir komut değildir
error-clipboard-hash-mismatch = pano öğesi yolda değişti ve karması eşleşmiyor; komutu yeniden çalıştırın
error-clipboard-image-only = noktanın panosunda bir görsel var, metin yok; görseli kaydetmek için --image <path> kullanın
error-clipboard-image-stdout-json = --json ve --image - ikisi de standart çıktıya yazar; --image için bir dosya yolu verin
error-clipboard-no-data-control = noktanın ekran oturumu hizmete panoya erişim vermiyor; GNOME oturumu data-control protokolünü sunmaz
error-clipboard-no-display = noktanın ekran oturumu yok, bu yüzden panosu yok; noktada bir masaüstü oturumu açın
error-clipboard-no-text = metni, --stdin ya da --file <path> verin
error-clipboard-not-png = görsel bir PNG dosyası değil; pano yalnızca PNG görsellerini kabul eder
error-clipboard-not-text = metin geçerli UTF-8 değil; pano yalnızca UTF-8 metnini kabul eder
error-clipboard-pasteboard-denied = macOS pasteboard okumasını reddetti; hizmete "Diğer Uygulamalardan Yapıştır" ayarında izin verin
error-clipboard-text-and-input = --stdin veya --file ile yalnızca noktayı verin
error-clipboard-watch-image-folder = --watch ile --image bir klasör alır, - almaz
msg-clipboard-progress = { $bytes } bayt, { $rate } bayt/sn, { $secs } sn
msg-clipboard-watch-busy = bir değişiklik atlandı: noktanın panosu meşgul kaldı
msg-clipboard-watch-item = seq { $seq } kaynak { $origin }: { $type }, { $size } bayt
msg-clipboard-watch-mixed = seq { $seq } kaynak { $origin }: metin, { $text } bayt, ve görsel, { $image } bayt
msg-clipboard-watch-skipped = seq { $seq } kaynak { $origin }: gizli veya geçici bir öğe atlandı; --include-concealed onu gösterir

# The service commands and the watch form
error-service-older = hizmet bu komut satırından daha eski bir sürüm çalıştırıyor. Yükseltmeden sonra hizmeti yeniden başlatın.
header-change = DEĞİŞİKLİK
kind-change-added = eklendi
kind-change-updated = güncellendi
kind-change-removed = kaldırıldı
error-watch-lagged = izleme, hizmetteki değişikliklerin gerisinde kaldı. Güncel durumu almak için izlemeyi yeniden başlatın.
error-terminal-list-watch-point = terminal list --watch yalnızca bu noktanın uçbirim oturumlarını izler. Komutu nokta olmadan ve --network olmadan çalıştırın.
msg-terminal-holder-running = bu noktada oturum tutucu çalışıyor
msg-terminal-holder-absent = bu noktada çalışan oturum tutucu yok
msg-terminal-list-empty-here = bu noktada çalışan uçbirim oturumu yok
msg-terminal-holder-needs-restart-here = bu noktadaki oturum tutucu farklı bir sürüm çalıştırıyor. Uçbirim oturumlarını kullanmak için tutucuyu yeniden başlatın.
msg-terminal-list-watch-help = Durumu ve ardından siz komutu durdurana kadar her değişikliği yazdırın. İzleme yalnızca bu noktayı izler: LPTR_POINT ve varsayılan nokta uygulanmaz.

# -- The session holder --
msg-holder-help = Bir noktanın oturum tutucusunu yeniden başlatın veya durdurun.
msg-holder-restart-help = Bir noktanın oturum tutucusunu yerinde kurulu ikili dosyaya taşıyın. Her oturum kabuğunu, ekranını ve geri kaydırma geçmişini korur.
msg-holder-restart-force-help = Bir denetim başarısız olduğunda eski tutucuyu durdurun ve oturumlarını sonlandırın. Sonraki istek yeni bir tutucu başlatır.
msg-holder-restart-dry-run-help = Yalnızca yeniden başlatma denetimlerini çalıştırın ve hiçbir şeyi değiştirmeyin.
msg-holder-stop-help = Bir noktanın oturum tutucusunu durdurun ve tüm uçbirim oturumları ile ajan oturumlarını sonlandırın.
msg-holder-stop-force-help = Tutucuyla birlikte açık oturumları sonlandırın.
msg-holder-stop-dry-run-help = Durdurmanın sonlandıracağı oturumları listeleyin ve hiçbir şeyi durdurmayın.
msg-holder-restarted =
    { $count ->
        [one] oturum tutucu { $count } oturumla { $before } sürümünden { $after } sürümüne { $millis } ms içinde yerinde taşındı
       *[other] oturum tutucu { $count } oturumla { $before } sürümünden { $after } sürümüne { $millis } ms içinde yerinde taşındı
    }
msg-holder-restart-forced =
    { $count ->
        [one] denetim başarısız oldu; bu nedenle eski oturum tutucu durdu ve { $count } oturum sona erdi; yeni bir tutucu noktaya hizmet veriyor
       *[other] denetim başarısız oldu; bu nedenle eski oturum tutucu durdu ve { $count } oturum sona erdi; yeni bir tutucu noktaya hizmet veriyor
    }
msg-holder-none = noktada çalışan oturum tutucu yok
msg-holder-stopped =
    { $count ->
        [one] oturum tutucu durdu ve { $count } oturum sona erdi
       *[other] oturum tutucu durdu ve { $count } oturum sona erdi
    }
msg-holder-stop-dry-run =
    { $count ->
        [0] durdurma hiçbir oturumu sonlandırmaz
        [one] durdurma { $count } oturumu sonlandırır:
       *[other] durdurma { $count } oturumu sonlandırır:
    }
msg-holder-session = { $name } (${ $id }), { $kind }
msg-holder-session-terminal = bir uçbirim oturumu
msg-holder-session-agent = bir ajan oturumu
msg-holder-restart-dry-run =
    { $count ->
        [one] denetim başarılı: oturum tutucu { $before } sürümünden { $after } sürümüne taşındığında { $count } oturum kalırdı
       *[other] denetim başarılı: oturum tutucu { $before } sürümünden { $after } sürümüne taşındığında { $count } oturum kalırdı
    }
msg-holder-restart-dry-run-failed =
    { $count ->
        [0] denetim başarısız; holder restart --force hiçbir oturumu sonlandırmaz
        [one] denetim başarısız; holder restart --force { $count } oturumu sonlandırır:
       *[other] denetim başarısız; holder restart --force { $count } oturumu sonlandırır:
    }
msg-holder-old-runs = eski oturum tutucu tüm oturumlarla birlikte çalışmaya devam ediyor. Oturumları sonlandırıp yeni bir tutucu başlatmak için şunu çalıştırın: lptr holder restart --force
warn-install-holder-socket-kept = uyarı: oturum tutucunun yuva birimi, tutucu çalıştığı için eski metnini koruyor; oturumlar devam ediyor. Yeni metin, tutucu sona erdikten sonraki bir kurulumda uygulanır. Tutucuyu ve oturumlarını şimdi sonlandırmak için şunu çalıştırın: lptr service install --force
warn-install-holder-check = uyarı: oturum tutucu, denetimi başarısız olduğu için önceki derlemeyi koruyor; oturumlar devam ediyor. Oturumları sonlandırıp yeni derlemeyi başlatmak için şunu çalıştırın: lptr holder restart --force
error-restart-unsupported = noktanın oturum tutucusu yerinde yeniden başlatılamayan bir sürüm çalıştırıyor
error-state-version = yeni ikili dosya, çalışan oturum tutucunun kayıtlı durumunu okuyamıyor
error-restart-failed = oturum tutucunun yeniden başlatılması, yeni ikili dosya başlamadan önce başarısız oldu. Noktadaki oturum tutucunun günlüğü adımı belirtir.
error-restart-running = oturum tutucunun başka bir yeniden başlatması çalışıyor. Sona erdiğinde yeniden deneyin.
error-restart-input-stalled = bir oturumdaki program 5 saniye boyunca hiçbir girdi okumadı; bu nedenle oturum tutucu yeniden başlamadı
error-sessions-open = oturum tutucuda açık oturumlar var ve durdurma bunları sonlandırır. Bunları --dry-run ile listeleyin veya --force ile sonlandırın.
error-service-holder-lock = bu noktanın oturum tutucusu, hizmet durduktan 5 saniye sonra hâlâ çalışıyor. Tutucuyu sonlandırın ve ardından komutu yeniden çalıştırın.
error-service-socket-path = tutucu yuvasının { $path } yolu 107 bayttan uzun. Daha kısa bir veri dizini kullanın.

# -- The agent commands --
msg-agent-help = Bir noktanın kodlama ajanlarını kaydedin ve durumlarını okuyun.
msg-agent-list-help = Bir noktanın ajanlarını kullanılabilirlikleriyle birlikte listeleyin.
msg-agent-show-help = Bir noktanın bir ajanını alanları ve kullanılabilirliğiyle birlikte gösterin.
msg-agent-add-help = Bir noktanın kayıt defterine ajan ekleyin.
msg-agent-set-help = Bir noktanın bir ajanına ait alanları değiştirin. Kimlik ve tür hiçbir zaman değişmez.
msg-agent-remove-help = Bir noktanın kayıt defterinden bir ajanı kaldırın.
msg-agent-point-help = Nokta (önek veya tam Cihaz Kimliği). Bu değer yoksa komut LPTR_POINT, varsayılan nokta veya bu noktayı kullanır.
msg-agent-id-help = Ajan kimliği: 1 ile 64 arası küçük harf, rakam ve kısa çizgi; iki uçta da kısa çizgi bulunmaz.
msg-agent-type-help = Ajan türü: codex, claude, pi, opencode veya custom.
msg-agent-name-help = Görünen ad: 1 ile 64 arası karakter. Bir noktadaki iki ajan, büyük ve küçük harf ayrımı olmadan aynı adı paylaşamaz.
msg-agent-exec-help = Yürütülebilir dosyanın mutlak yolu. custom ajan için gereklidir.
msg-agent-arg-help = Bir başlatma bağımsız değişkeni. Her bağımsız değişken için seçeneği sırayla tekrarlayın.
msg-agent-env-help = KEY=VALUE biçiminde bir başlatma ortam değişkeni. Her değişken için seçeneği tekrarlayın.
msg-agent-no-args-help = Tüm başlatma bağımsız değişkenlerini kaldırın.
msg-agent-no-env-help = Tüm ortam değişkenlerini kaldırın.
msg-agent-json-help = Çıktıyı JSON olarak yazdırın.
msg-agent-network-help = Oturumu yalnızca şu ağ üzerinden açın: local veya bir ağ profilinin adı.
msg-agent-codex-home-help = Codex ana klasörü (tür codex).
msg-agent-profile-help = Codex profili (tür codex).
msg-agent-config-dir-help = Claude Code yapılandırma klasörü (tür claude).
msg-agent-permission-mode-help = Claude Code izin kipi: default, acceptEdits, plan, auto veya dontAsk (tür claude).
msg-agent-agent-dir-help = Pi ajan klasörü (tür pi).
msg-agent-session-dir-help = Pi oturum klasörü (tür pi).
msg-agent-provider-help = Pi sağlayıcısı (tür pi).
msg-agent-pi-model-help = Pi model deseni, en fazla 256 bayt. Bir sağlayıcı için gereklidir (tür pi).
msg-agent-thinking-help = Pi düşünme seviyesi: default, off, minimal, low, medium, high, xhigh veya max (tür pi).
msg-agent-config-file-help = OpenCode yapılandırma dosyası (tür opencode).
msg-agent-added = "{ $id }" eklendi ({ $type }, { $state })
msg-agent-changed = değiştirildi: { $fields }
msg-agent-removed = "{ $id }" kaldırıldı
msg-agent-none = bu noktaya kayıtlı ajan yok; şu komutla bir ajan ekleyin: lptr agent add
header-agent = AJAN
header-agent-name = AD
header-availability = KULLANILABİLİRLİK
header-version = SÜRÜM
label-agent-id = Ajan kimliği
label-executable = Yürütülebilir dosya
label-agent-codex-home = Codex ana klasörü
label-agent-profile = Profil
label-agent-config-dir = Yapılandırma klasörü
label-agent-permission-mode = İzin kipi
label-agent-agent-dir = Ajan klasörü
label-agent-session-dir = Oturum klasörü
label-agent-provider = Sağlayıcı
label-agent-pi-model = Model
label-agent-thinking = Düşünme
label-agent-config-file = Yapılandırma dosyası
label-arguments = Bağımsız değişkenler
label-environment = Ortam
label-availability = Kullanılabilirlik
error-agent-duplicate = "{ $id }" kimlikli bir ajan bu noktada zaten var
error-agent-duplicate-name = "{ $name }" adlı bir ajan bu noktada zaten var; iki ajan, büyük ve küçük harf ayrımı olmadan aynı adı paylaşamaz
error-agent-unknown = "{ $id }" kimlikli ajan yok; bilinen kimlikler: { $known }
error-agent-busy = "{ $id }" ajanının çalışan oturumları var: { $sessions }; önce bunları durdurun
error-agent-unknown-type = "{ $type }" ajan türü nokta tarafından bilinmiyor; bu noktadaki lptr sürümünü güncelleyin
error-agent-invalid-params = bir ajan parametresi kendi kuralını ihlal ediyor: { $detail }
error-agent-registry-invalid = ajan kayıt defteri ayrıştırılamıyor: { $detail }; dosyayı onarın veya başka bir yere taşıyın
usage-agent-id = "{ $id }" ajan kimliği geçersiz; 1 ile 64 arası küçük harf, rakam ve kısa çizgi kullanın ve iki uçta da kısa çizgi kullanmayın
usage-agent-custom-exec = custom ajan için --exec <path> gereklidir
usage-agent-exec-absolute = --exec yolu "{ $path }" mutlak değil; tam yolu belirtin
usage-agent-foreign-field = { $type } türü --{ $flag } kabul etmez; alanları: { $flags }
usage-agent-select = "{ $value }", --{ $flag } için bir değer değil; şunlardan birini kullanın: { $values }
usage-agent-env-form = "{ $value }" KEY=VALUE biçiminde değil; KEY bir harf veya "_" ile başlar ve yalnızca harf, rakam ve "_" içerir
usage-agent-env-repeat = { $key } ortam anahtarı iki kez verildi
usage-agent-set-no-field = agent set için değiştirilecek en az bir alan gerekir
usage-agent-pi-model-needed = Bir Pi sağlayıcısı için model gereklidir; --pi-model <pattern> belirtin
usage-agent-size = ajan girdisi, protokoldeki tek bir çerçevenin gövdesine sığmıyor; daha az veya daha kısa bağımsız değişken ve ortam değeri kullanın

# -- Agent sessions --
msg-agent-session-help = Bir noktanın ajan oturumlarını başlatın, bu oturumlara bağlanın, onları listeleyin ve durdurun.
msg-agent-session-new-help = Bir noktanın dizininde bir ajan oturumu başlatın ve ona bağlanın.
msg-agent-session-attach-help = Bir noktanın ajan oturumuna bağlanın. ended durumundaki bir oturum, türünün sürdürme biçimiyle yeniden başlar.
msg-agent-session-list-help = Bir noktanın ajan oturumlarını listeleyin.
msg-agent-session-show-help = Bir noktanın bir ajan oturumunu süreci ve istemcileriyle birlikte gösterin.
msg-agent-session-send-help = Bir ajan oturumunun girdisine bir istem yazın, ardından Enter tuşunu gönderin.
msg-agent-session-interrupt-help = Ajan türünün kesme tuşunu bir ajan oturumuna gönderin.
msg-agent-session-stop-help = Bir noktanın ajan oturumunu durdurun ve kaydını kaldırın.
msg-agent-session-agent-help = Ajan kimliği.
msg-agent-session-cwd-help = Noktadaki mutlak oturum dizini.
msg-agent-session-branch-help = Başlatmadan önce geçiş yapılacak mevcut dal.
msg-agent-session-name-help = Oturum adı: 1 ile 64 karakter arasında; ':', '.', denetim karakteri içermez ve '-' ya da '$' ile başlamaz.
msg-agent-session-detached-help = Oturumu başlatın ve bağlanmadan hemen dönün.
msg-agent-session-selector-help = Oturum: adı veya kabuk tırnakları içinde '$' ve kimliği.
msg-agent-session-attach-selector-help = Oturum: adı; '$' ve kimliği; ya da --agent ile '@' ve yerel oturum kimliği.
msg-agent-session-all-help = Noktadaki ajan depolarının saved oturumlarını ekleyin.
msg-agent-session-detach-keys-help = docker biçimindeki ayırma tuşu dizisi ya da none.
msg-agent-session-prompt-help = Satır beslemesi içeren bir istem, yapıştırma biçiminde girer. '-' ile başlayan bir istemi '--' sonrasına yazın. Örnek: lptr agent session send task-1 -- "-v is a flag".
msg-agent-session-stdin-help = İstemin tamamını standart girdiden okuyun ve yapıştırma biçiminde gönderin.
msg-agent-session-list-agent-help = Yalnızca bu ajanın oturumlarını tutun.
msg-file-agent-help = Bir noktanın bir klasöründe ajan oturumu başlatın. Eksik yol veya dosya, herhangi bir oturum oluşmadan önce hata verir.
msg-file-agent-directory-help = Noktadaki klasör: [<point>:]<directory>. Bir klasöre bağlantı izlenir.
header-branch = DAL
header-native = YEREL
state-ended = ended
state-saved = saved
label-agent = Ajan
label-branch = Dal
label-duration = Süre
label-holder-session = Tutucu oturumu
label-native-id = Yerel kimlik
msg-agent-session-started = { $name }
msg-agent-session-sent =
    { $bytes ->
        [one] { $bytes } bayt gönderildi
       *[other] { $bytes } bayt gönderildi
    }
msg-agent-session-interrupted = kesme tuşu gönderildi
msg-agent-session-stopped-signal = ajan { $signal } sinyaliyle sona erdi
msg-agent-session-stopped-code = ajan kendiliğinden { $code } koduyla sona erdi
msg-agent-session-stopped-running = oturum kapandı ve ajan { $pid } süreci olarak çalışmaya devam ediyor
msg-agent-session-stopped-ended = ended durumundaki oturumun kaydı kaldırıldı
msg-agent-session-resumed = { $name } oturumu, türünün sürdürme biçimiyle yeniden başladı
msg-agent-attach-hint = { $name } ajan oturumuna bağlandı. Ayırmak için { $keys } tuşlarına basın.
msg-agent-attach-hint-off = { $name } ajan oturumuna bağlandı. Ayırma tuşu kapalı.
msg-agent-session-detached = { $name } ajan oturumundan ayrıldı
msg-agent-session-ended-code = ajan oturumu sona erdi: ajan { $code } koduyla çıktı
msg-agent-session-ended-signal = ajan oturumu sona erdi: ajan { $signal } sinyaliyle sona erdi
msg-agent-session-ended-early = { $name } oturumunun ajanı bağlantı kurulmadan önce sona erdi; çıkış durumunu şu komutla okuyun: lptr agent session show { $args }
msg-agent-session-ended-early-resume = { $name } oturumunun ajanı bağlantı kurulmadan önce sona erdi; çıkış durumunu şu komutla okuyun: lptr agent session show { $args }; şu komutla yeniden başlatın: lptr agent session attach { $args }
msg-agent-session-closed = { $name } ajan oturumu durduruldu
msg-agent-session-list-empty = hedef noktada ajan oturumu yok; şu komutla başlatın: lptr agent session new
msg-agent-session-list-empty-here = bu noktada ajan oturumu yok; şu komutla başlatın: lptr agent session new
msg-agent-holder-needs-restart = hedef noktanın oturum tutucusu farklı bir sürüm çalıştırıyor. Ajan oturumlarını kullanmak için tutucuyu yeniden başlatın.
msg-agent-holder-needs-restart-here = bu noktanın oturum tutucusu farklı bir sürüm çalıştırıyor. Ajan oturumlarını kullanmak için tutucuyu yeniden başlatın.
msg-agent-store-warning = { $agent } ajanının saved oturumları okunamadı: { $detail }
msg-agent-saved-left-out =
    { $count ->
        [one] listede { $agent } ajanının daha eski { $count } saved oturumu yok; şu komutla bağlanın: lptr agent session attach '@<native-id>' --agent { $agent }
       *[other] listede { $agent } ajanının daha eski { $count } saved oturumu yok; birine şu komutla bağlanın: lptr agent session attach '@<native-id>' --agent { $agent }
    }
error-agent-unavailable = ajanın yürütülebilir dosyası çalışmıyor: { $detail }; şu komutla kontrol edin: lptr agent show
error-agent-not-a-terminal = bu komutun girdisi ve çıktısı için bir uçbirim gerekir. Oturumu uçbirim olmadan başlatmak için `agent session new -d` kullanın.
error-agent-holder-version = hedef noktanın oturum tutucusu, ajan oturumları olmayan bir sürüm çalıştırıyor. Bir ajan oturumu başlatmak için tutucuyu yeniden başlatın.
error-agent-holder-lost = hedef noktanın oturum tutucusu sona erdi ve ajan oturumları da onunla sona erdi; ended durumundaki bir oturumu şu komutla yeniden başlatın: lptr agent session attach
error-agent-input-stalled = ajan 5 saniye boyunca girdi almadı; önceki girdi ajanda kalır
error-agent-session-ended = bu oturumun ajanı sona erdi; şu komutla yeniden başlatın: lptr agent session attach
error-agent-no-resume-form = custom ajanın sürdürme biçimi yok, bu nedenle oturumu yeniden başlayamaz; şu komutla yeni bir oturum başlatın: lptr agent session new
error-agent-native-id-unknown = bu oturumun yerel oturum kimliği bilinmiyor, bu nedenle oturum yeniden başlayamaz; şu komutla yeni bir oturum başlatın: lptr agent session new
error-agent-not-a-git-tree = oturum dizini bir git çalışma ağacı değil, bu nedenle --branch uygulanmaz
error-agent-tree-dirty = oturum dizininde izlenen dosyalarda değişiklikler var; --branch öncesinde bunları commit veya stash edin
error-agent-branch-not-found = dal yok; mevcut dallar: { $detail }
error-agent-checkout-failed = git checkout başarısız oldu: { $detail }
error-agent-checkout-timeout = git checkout, 60 saniyelik sınırını aştı ve hizmet işlemi durdurdu. Oturum dizini iki dal arasında olabilir; şu komutla kontrol edin: git status
error-agent-branch-name = '-' ile başlayan bir dal adı kabul edilmez
error-agent-git-unavailable = hedef noktadaki hizmetin arama yolunda git yok
error-agent-session-not-found = hedef noktada bu adda veya kimlikte ajan oturumu yok. Kimlik için '$' ve kimliği kabuk tırnakları içinde yazın. Örnek: '$3fa9c01b'.
error-agent-name-in-use = hedef noktada bu adda bir oturum zaten var; ajan oturumları ve uçbirim oturumları tek bir ad alanını paylaşır
usage-agent-session-cwd-absolute = --cwd yolu "{ $path }" mutlak değil; noktadaki tam yolu belirtin
usage-agent-session-native-agent = @<native-id> biçimindeki bir oturum için --agent <agent> gereklidir
usage-agent-session-watch-point = agent session list --watch yalnızca bu noktanın oturumlarını izler. Komutu nokta olmadan ve --network olmadan çalıştırın.
usage-agent-session-watch-all = agent session list --watch, ajan depolarındaki saved oturumları izlemez. Komutu --all olmadan çalıştırın.
usage-agent-session-prompt-both = istemi bağımsız değişken olarak veya --stdin ile belirtin, ikisini birden kullanmayın
usage-agent-session-prompt-none = istemi bağımsız değişken olarak veya --stdin ile belirtin
usage-agent-session-prompt-too-large = istem { $bytes } bayt içeriyor; sınır 1000000 bayttır
service-unit-written = birim dosyası yazıldı: { $path }
service-unit-rewritten = birim dosyası yeniden yazıldı: { $path }; hizmet yeni yoldan yeniden başlatılır
service-plist-rewritten = plist yeniden yazıldı: { $path }; hizmet yeni yoldan yeniden başlatılır
service-linger-refused = uyarı: ana makine kalıcı çalışmayı reddetti; şu komut çalışana kadar hizmet son oturum kapatıldığında durur: loginctl enable-linger { $user }
service-uninstalled = birim dosyası kaldırıldı: { $path }; veri dizini kalır
service-manager-started = { $name } etkinleştirildi ve başlatıldı
service-manager-stopped = { $name } durduruldu ve devre dışı bırakıldı; yeniden başlatmadan sonra da kapalı kalır
service-manager-restarted = { $name } yeniden başlatıldı
service-manager-line = hizmet yöneticisi: { $kind }, { $fields }
service-manager-unknown = hizmet yöneticisi: bilinmiyor ({ $reason })
service-manager-not-installed = kurulu değil
service-manager-installed = kurulu
service-manager-enabled = etkin
service-manager-disabled = devre dışı
service-manager-pid = pid { $pid }
service-manager-restarts = yeniden başlatma { $count }
service-manager-last-exit = son çıkış { $code }
service-manager-last-signal = son çıkış sinyali { $signal }
service-binary-line = ikili dosya: { $path }, diskteki sürüm { $disk }, çalışan sürüm { $running }
service-binary-missing-line = binary: { $path } yok, çalışan derleme { $running }
service-value-unknown = bilinmiyor
service-holder-line = holder: { $build }
msg-service-upgrade-help = Kurulu hizmeti ve oturum tutucusunu birimde belirtilen yoldaki derlemeye geçirin. Her oturum açık kalır.
msg-service-upgrade-json-help = Sonucu JSON biçiminde yazdırın.
msg-service-upgrade-not-installed = kurulu hizmet yok; hiçbir şey değişmedi. Hizmeti kurmak için şunu çalıştırın: lptr service install
msg-service-upgrade-outside-manager = hizmet, hizmet yöneticisinin dışında çalışıyor; ikinci bir hizmet başlatılmaz ve hiçbir şey değişmedi
msg-service-upgrade-other-binary = birim, bu programı değil { $path } yolunu gösteriyor; hiçbir şey değişmedi
msg-service-upgrade-current = { $build } derlemesi zaten kullanılıyor; hiçbir şey değişmedi
msg-service-upgraded =
    { $count ->
        [one] hizmet { $before } derlemesinden { $after } derlemesine geçti; { $count } oturum açık kaldı
       *[other] hizmet { $before } derlemesinden { $after } derlemesine geçti; { $count } oturum açık kaldı
    }
error-service-socket-not-started = { $error }; lptr-holder.socket durdurulduktan sonra yeniden başlatılması da başarısız oldu: { $start }
error-service-upgrade-count-unknown = oturum sayısı bilinmiyor: { $cause }
error-service-upgrade-sessions-open =
    { $count ->
        [one] bu noktada bir açık oturum var ve bu yükseltme onu sonlandırır; hiçbir şey değişmedi
       *[other] bu noktada { $count } açık oturum var ve bu yükseltme onları sonlandırır; hiçbir şey değişmedi
    }
service-count-doubt-other-process = birimin ana işlemi olmayan bir işlem yanıt verdi
service-count-doubt-no-credential = sistem, hizmet bağlantısı için bir işlem belirtmedi
service-count-doubt-no-answer = hizmet kullanılabilir bir yanıt vermedi
service-count-doubt-holder-lock = bir oturum tutucusu çalışıyor ancak hiçbir hizmet yanıt vermiyor
service-count-doubt-holder-state = hizmet, oturum tutucusunun oturumlarını listeleyemiyor
msg-completions-help = Bir kabuğun tamamlama betiğini yazdırın. Tab tuşu daha sonra lptr komutlarını, alt komutlarını ve seçeneklerini tamamlar.
msg-completions-shell-help = Betiğin kullanılacağı kabuk.
msg-service-other-build-notice = notice: hizmet { $service } derlemesini, bu lptr ise { $client } derlemesini kullanıyor. Hizmeti bu derlemeye geçirmek için şunu çalıştırın: lptr service upgrade
service-manual-setup = { $reason }; elle kurulum için birim dosyası metni aşağıdadır
error-service-no-runtime-dir = XDG_RUNTIME_DIR ayarlı değil; bu oturumdan hiçbir kullanıcı hizmet yöneticisine erişilemiyor
error-service-no-user-manager = bu ana makinede systemd kullanıcı yöneticisi yok ({ $condition })
service-condition-no-systemctl = systemctl PATH üzerinde değil
service-condition-manager-state = systemctl --user is-system-running şu yanıtı verdi: "{ $state }"
error-service-foreground = hizmet, hizmet yöneticisinin dışında çalışıyor; önce bu hizmeti durdurun, ardından komutu yeniden çalıştırın
error-service-not-installed = hizmet kurulu değil; şunu çalıştırın: lptr service install
error-service-manager-failed = { $tool }, { $code } koduyla çıktı
error-service-manager-failed-detail = { $tool }, { $code } koduyla çıktı: { $detail }
error-service-manager-unsupported = bu platformun hizmet yöneticisi henüz desteklenmiyor; şunu çalıştırın: lptr service run
error-service-bootout-past-bound = launchd, launchctl bootout işleminden { $secs } saniye sonra da ajanı tutuyor; launchd { $state } durumunu bildiriyor
error-service-start-silent = hizmet, başlatıldıktan sonra { $secs } saniye içinde yanıt vermedi; hizmet yöneticisi { $state } durumunu bildiriyor; şunu okuyun: lptr service status
error-service-sessions-open =
    { $count ->
        [one] bu noktada bir açık oturum var ve bu komut onu sonlandırır; komutu --force ile yeniden çalıştırın
       *[other] bu noktada { $count } açık oturum var ve bu komut onları sonlandırır; komutu --force ile yeniden çalıştırın
    }
service-force-help = Bu noktanın açık oturumlarını sonlandırın (Linux).
service-force-help-reinstall = Kurulum oturum tutucuyu sonlandırdığında bu noktanın açık oturumlarını sonlandırın (Linux).
service-help-example = Örnek: { $command }.
service-run-about = Hizmeti ön planda başlatın.
service-run-log-level-help = Bu çalıştırmanın günlük düzeyi: info, debug veya trace. RUST_LOG bunu geçersiz kılar; service.toml dosyasındaki log_level anahtarı varsayılan değerdir.
service-run-log-level-unknown = bilinmeyen günlük düzeyi "{ $value }"; info, debug veya trace kullanın
service-logs-about = Sistem günlüğündeki hizmet günlüğünü okuyun.
service-logs-lines-help = Son N satırı gösterin (varsayılan 100).
service-logs-follow-help = Yeni satırları okumaya devam edin.
service-logs-since-help = Bir süreden (10m, 2h, 1d) veya zaman damgasından (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS) sonraki satırları gösterin.
service-logs-since-invalid = "{ $value }" bir süre (<N>m, <N>h, <N>d) veya zaman damgası (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS) değil
service-logs-json-help = Her satıra bir JSON nesnesi yazdırın.
error-service-sessions-unknown = oturum sayısı bilinmiyor: hizmet { $secs } saniye içinde sayı vermedi veya hizmet olmadan bir oturum tutucu çalışıyor; bu komut açık oturumları sonlandırabilir; komutu --force ile yeniden çalıştırın
error-service-no-home = HOME ayarlı değil; birim klasörü bilinmiyor
error-service-io-run-tool = { $tool } çalıştırılamıyor: { $error }
error-service-io-binary-path = çalışan ikili dosyanın yolu okunamıyor: { $error }
error-service-io-create-folder = { $path } oluşturulamıyor: { $error }
error-service-io-write-file = { $path } yazılamıyor: { $error }
error-service-io-remove-file = { $path } kaldırılamıyor: { $error }
error-service-tool-missing = { $tool } PATH üzerinde değil; hizmet günlüğü bu araç üzerinden okunur
error-service-busy = hizmet bağlantıyı kabul etmedi. Şununla yeniden başlatın: lptr service run

# The management of an EasyTier network
usage-network-duplicate-peer = eş URL'si { $url } iki kez görünüyor
error-network-type-exists = bu noktada zaten { $type } türünde bir ağ var. Bir nokta bu türde yalnızca bir ağ barındırabilir.
error-network-type-unsupported = { $name } ağı bir Tailcat ağıdır ve bu ağ üzerinden bağlantı kurulamaz. Noktaları Local, Tailscale veya EasyTier üzerinden bağlayın.
usage-network-relay = "{ $value }" aktarma değeri "public" veya bir DNS adı değil
msg-network-add-tailcat-help = Bir Tailcat ağı ekleyin. Hesap veya kontrol sunucusu gerektirmez.
msg-network-add-relay-help = Aktarma kaynağı: Tailscale'in ücretsiz aktarma sunucuları için "public" veya kendi aktarma sunucunuzun DNS adı. Varsayılan değer "public" olarak ayarlanır.
msg-network-tailcat-notice =
    notice: bu ağ Tailscale'in ücretsiz aktarma sunucularını (tailcat.dev) kullanır.
      Bu sunucular veri hızını sınırlar ve kesintisiz çalışma garantisi vermez. Tailscale erişimi istediği zaman sonlandırabilir.
      Bir aktarma sunucusu, noktalarınızın tünel anahtarlarını, ağ adreslerini ve veri aktarım zamanlarını görür.
      Verilerinizi okuyamaz: LoopTier tüm verileri uçtan uca şifreler.
      Kendi aktarma sunucunuz için: lptr network set <name> --relay <host>
label-cause = Neden
label-tunnel-address = Tünel adresi
label-relay = Aktarma
label-relay-region = Aktarma bölgesi
msg-network-state = "{ $name }": { $state }
msg-network-restarted = "{ $name }" yeniden başlatıldı ({ $state })
msg-network-sessions-closed = sonlandırılan oturum sayısı: { $count }
error-network-stopped = "{ $name }" ağı stopped durumunda. Başlatmak için `lptr network up { $name }` komutunu çalıştırın.
msg-network-up-help = stopped durumundaki bir ağ profilinin örneğini başlatın.
msg-network-down-help = Bir ağ profilinin örneğini durdurun ve stopped durumunda tutun. Ağdaki oturumlar sona erer.
msg-network-reconnect-help = Bir ağ profilinin örneğini yeniden başlatın. Ağdaki oturumlar sona erer.
msg-network-add-peer-help = Bağlanılacak bir eş URL'si. Daha fazla eş için seçeneği tekrarlayın. Eş yoksa profil, ağın ilk düğümüdür.
msg-network-set-help = Bir ağ profilinin alanlarını değiştirin. Çalışan örnek yeniden başlatılır ve oturumları sona erer.
msg-network-set-name-help = Profilin yeni görünen adı.
msg-network-set-secret-help = Yeni ağ gizli değerini stdin üzerinden okuyun.
msg-network-set-peer-help = Yeni listedeki bir eş URL'si. Daha fazla eş için seçeneği tekrarlayın. Liste, kayıtlı listenin yerini alır.
msg-network-set-address-help = Yeni sanal adres: "auto" veya bir CIDR.
msg-network-remove-help = Bir ağ profilini örneği, durum klasörü ve rota kayıtlarıyla birlikte kaldırın. Ağdaki oturumlar sona erer.
usage-network-set-no-field = network set için en az bir alan gerekir: --name, --secret-stdin, --peer, --address veya --hostname
msg-network-changed = değiştirildi: { $fields }
msg-network-peer-url = Eş: { $url }
msg-network-peer-status = Eş: { $url } ({ $status })
msg-network-peer-cause = Eş: { $url } ({ $status }: { $cause })
label-enabled = Etkin
header-path = YOL

# The login and the management of a Tailscale network
label-login-url = Oturum açma URL'si
label-control = Kontrol
label-health = Sağlık
label-control-server = Kontrol sunucusu
msg-network-login-help = Bir Tailscale ağının düğümünde oturum açın. Komut, oturum açma URL'sini yazdırır ve düğüm ağa katılana kadar bekler.
msg-network-logout-help = Bir Tailscale ağının düğümündeki oturumu kapatın. Kontrol sunucusu, düğüm anahtarının süresini sona erdirir. Ağdaki oturumlar sona erer.
msg-network-login-key-help = stdin'den bir kimlik doğrulama anahtarı okuyun. Düğüm, tarayıcı olmadan ağa katılır.
msg-network-login-timeout-help = Saniye cinsinden en uzun bekleme süresi. Varsayılan değer 0'dır: sınır yoktur. Oturum açma işlemi süre sınırından sonra devam eder.
msg-network-login-url = Şurada oturum açın: { $url }
msg-network-login-state = "{ $name }": { $state }
msg-network-login-done = joined "{ $name }" ({ $state }): { $ips }
msg-network-login-joined = "{ $name }" ağı joined durumunda; hiçbir şey değişmedi. Yeniden oturum açmak için `lptr network logout { $name }` ve ardından `lptr network login { $name }` komutunu çalıştırın.
msg-network-login-hint = Oturum açmak için `lptr network login { $name }` komutunu çalıştırın.
msg-network-logout-done = "{ $name }" oturumu kapatıldı ({ $state })
msg-network-logout-key-stays = { $hostname } makinesi, geçerli bir anahtarla kontrol sunucusunda kalır. Bir yönetici makineyi oradan kaldırabilir.
msg-network-identity-changed = düğüm kimliği değişti: kontrol sunucusunda yeni bir makine var; eski makine, bir yönetici onu kaldırana kadar süresi dolmuş olarak kalır
error-login-failed = oturum açılamadı: { $detail }
error-login-timeout = oturum açma işlemi { $secs } saniye içinde sona ermedi. İşlem devam ediyor. Oturum açma URL'sini okumak için `lptr network show { $name }` komutunu çalıştırın.
error-logout-failed = oturum kapatılamadı: { $detail }. Düğüm anahtarı kontrol sunucusunda geçerli kalır.
error-needs-auth = "{ $name }" ağı { $state } durumunda. Oturum açmak için `lptr network login { $name }` komutunu çalıştırın.
error-control-server-change = bir ağın kontrol sunucusu değiştirilemez. `lptr network logout` ve ardından `lptr network login` komutunu veya `lptr network remove` ve ardından `lptr network add` komutunu çalıştırın.
msg-network-set-hostname-help = Bir Tailscale düğümünün yeni ana makine adı. Düğüm bu adı çalışırken uygular ve oturumları devam eder.
msg-network-set-relay-help = Bir Tailcat ağının yeni aktarma kaynağı: Tailscale'in ücretsiz aktarma sunucuları için "public" veya kendi aktarma sunucunuzun DNS adı. Tünel sunucusu yeniden başlar.
msg-network-relay-changed =
    warning: bu ağın belirteci değişti. Yalnızca eski belirteci olan bir noktada Tailcat yolu bulunmaz.
      Bağlı her nokta aynı aktarma kaynağını gerektirir. O zamana kadar her nokta diğerinin teklifini "relay_differs" nedeniyle reddeder.
error-join-failed-relay-saved =
    katılma başarısız oldu: { $detail }. Yeni aktarma kaynağı kaydedildi ve sonraki başlatmada kullanılır.
    { msg-network-relay-changed }
