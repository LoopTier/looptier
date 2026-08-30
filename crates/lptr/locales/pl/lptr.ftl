# Polish catalog for LoopTier CLI. Mirrors en/lptr.ftl key for key.

# -- Field labels --
label-point-id = ID punktu
label-name = Nazwa
label-public-key = Klucz publiczny
label-can-control = Może sterować
label-can-be-controlled = Można nim sterować
label-capabilities = Możliwości
bool-yes = tak
bool-no = nie
capabilities-none = brak

# -- Error prefix --
error-prefix = błąd

# -- Daemon and identity errors --
error-trust-store = błąd magazynu zaufania: { $detail }
error-lock-held = w tym katalogu danych już działa inna instancja usługi
error-io = { $context }: { $detail }
error-corrupt-identity = plik tożsamości jest uszkodzony: { $path }: { $detail }
error-missing-key-with-trust = brak pliku klucza: { $path }. Plik zaufania istnieje, więc usługa nie utworzy nowej tożsamości. Przywróć plik klucza lub usuń plik zaufania, aby zacząć od nowa.
error-loose-permissions = plik klucza { $path } ma tryb { $mode }; usuń dostęp dla grupy i innych. Uruchom: chmod go= { $path }
error-loose-dir-permissions = katalog tożsamości { $path } ma tryb { $mode }; usuń dostęp dla grupy i innych. Uruchom: chmod go= { $path }
error-identity-exists = plik tożsamości już istnieje: { $path }
error-no-identity = tożsamość nie istnieje. Uruchom `lptr service run`, aby ją utworzyć.

# -- Informational messages --
msg-service-started = usługa uruchomiona: { $id } ({ $name })
service-ready = usługa gotowa: { $id }, port { $port }
error-no-data-dir = nie można ustalić katalogu danych
error-service = błąd usługi: { $detail }
error-unexpected-reply = nieoczekiwana odpowiedź
error-create-runtime = tworzenie środowiska asynchronicznego: { $detail }
error-signal-handler = procedura obsługi sygnału: { $detail }
error-accept = błąd akceptacji połączenia: { $detail }
warn-registration-unavailable = { $detail }; usługa ponowi próbę w tle
warn-discovery-unavailable = { $detail }; wykrywanie jest niedostępne dla tego uruchomienia, usługa działa dalej bez niego

# -- Discovery output --
header-point = PUNKT
header-address = ADRES
header-port = PORT
msg-no-points-found = nie znaleziono punktów

# -- Ping output --
msg-ping-reply = odpowiedź
msg-ping-timeout = przekroczono czas oczekiwania
msg-ping-summary = wysłano sond: { $sent }, odebrano: { $received }
msg-ping-rtt-label = rtt

# -- Paths output --
header-network = SIEĆ
header-latency = OPÓŹNIENIE
msg-no-paths = brak tras

# -- IPC errors --
error-not-paired = docelowy punkt nie jest sparowany. Najpierw uruchom `lptr pair request <point>`.
error-prefix-empty = argument punktu jest pusty
error-prefix-too-long = argument punktu jest za długi (znaków: { $len }, maksymalnie { $max })
error-prefix-too-short = przedrostek punktu jest za krótki (znaków: { $len }, minimalnie { $min })
error-prefix-not-base32 = argument punktu zawiera znaki spoza alfabetu base32
error-already-pending = żądanie parowania już oczekuje
error-already-paired = cel jest już sparowany
error-cooldown-active = trwa okres oczekiwania: do następnej próby pozostało sekund: { $remaining }
error-request-not-found = nie znaleziono żądania: { $id }
error-wrong-state = żądanie { $id } jest w stanie { $state }, oczekiwano { $expected }
error-wrong-pick = nieprawidłowy wybór podczas weryfikacji. Parowanie nie zostało ukończone.
error-verification-timeout = okno weryfikacji wygasło
error-peer-binding-mismatch = tożsamość węzła nie zgadza się z celem
error-peer-rejected-ik = węzeł odrzucił połączenie. Mógł usunąć to urządzenie. Uruchom `lptr point remove <point>` i wyślij nowe `lptr pair request`.
error-target-not-found = nie znaleziono celu dla „{ $prefix }” w wyniku wykrywania
error-version-mismatch = niezgodność wersji: klient v{ $client_v }, serwer v{ $server_v }. Uruchom usługę ponownie po aktualizacji.
error-unknown-command = nieznane polecenie „{ $cmd }”. Usługa może mieć starszą wersję. Uruchom ją ponownie po aktualizacji.

# -- Transport errors --
error-transport = błąd transportu: { $detail }
error-transport-daemon-unavailable = usługa DNS-SD jest niedostępna: { $detail }
error-transport-registration-failed = rejestracja DNS-SD nie powiodła się: { $detail }
error-transport-browse-failed = przeglądanie DNS-SD nie powiodło się: { $detail }
error-transport-all-unreachable = wszystkie adresy węzła są nieosiągalne
error-transport-bind-failed = powiązanie z portem { $port } nie powiodło się: { $detail }
error-transport-bind-failed-no-port = powiązanie nie powiodło się: { $detail }
error-transport-unknown-network = nieznana sieć „{ $detail }”; dostępna jest tylko „local”
error-transport-generic = błąd transportu: { $detail }

# -- Pairing messages --
msg-pair-request-created = żądanie parowania { $id } wysłano do { $target } ({ $secs } s)
msg-verification-emoji = { $emoji } - { $secs } s
header-status = STATUS
header-last-seen = OSTATNIO WIDZIANY
msg-no-paired-points = brak sparowanych punktów
msg-no-access-requests = brak oczekujących żądań
status-online = online
status-offline = offline
msg-pair-complete = sparowano z { $peer }
msg-pair-failed = parowanie nie powiodło się: { $detail }
msg-pair-pending = żądanie { $id }: oczekiwanie na cel ({ $secs } s)
msg-point-removed = punkt usunięty
msg-pick-prompt = Wybierz 1, 2 lub 3:
msg-pair-denied-or-failed = cel odrzucił żądanie lub weryfikacja nie powiodła się
error-needs-service-ipc = to polecenie wymaga gniazda IPC usługi, które nie jest jeszcze dostępne
msg-inbound-request-created = przychodzące żądanie parowania { $id } od { $peer }
msg-inbound-expired = przychodzące żądanie { $id } wygasło (nie otrzymano decyzji)
msg-handshake-rejections-one = w ciągu ostatniej sekundy odrzucono uzgodnień: 1
msg-handshake-rejections = w ciągu ostatniej sekundy odrzucono uzgodnień: { $count }
error-ping-connection-failed = połączenie z węzłem nie powiodło się

# -- Internal error codes --
error-internal = błąd wewnętrzny: { $detail }
error-no-session = węzeł jest sparowany, ale brak aktywnej sesji
error-handshake = błąd uzgadniania: { $detail }
error-invalid-params = nieprawidłowe parametry polecenia
error-pair-request-not-implemented = żądanie parowania jest niedostępne przez IPC

# -- SAS emoji names (64 entries, protocol v1) --
emoji-00 = pies
emoji-01 = kot
emoji-02 = lew
emoji-03 = koń
emoji-04 = jednorożec
emoji-05 = świnia
emoji-06 = słoń
emoji-07 = królik
emoji-08 = panda
emoji-09 = kogut
emoji-10 = pingwin
emoji-11 = żółw
emoji-12 = ryba
emoji-13 = ośmiornica
emoji-14 = motyl
emoji-15 = kwiat
emoji-16 = drzewo
emoji-17 = kaktus
emoji-18 = grzyb
emoji-19 = globus
emoji-20 = księżyc
emoji-21 = chmura
emoji-22 = ogień
emoji-23 = banan
emoji-24 = jabłko
emoji-25 = truskawka
emoji-26 = kukurydza
emoji-27 = pizza
emoji-28 = tort
emoji-29 = serce
emoji-30 = uśmiech
emoji-31 = robot
emoji-32 = kapelusz
emoji-33 = okulary
emoji-34 = klucz płaski
emoji-35 = mikołaj
emoji-36 = kciuk w górę
emoji-37 = parasol
emoji-38 = klepsydra
emoji-39 = zegar
emoji-40 = prezent
emoji-41 = żarówka
emoji-42 = książka
emoji-43 = ołówek
emoji-44 = spinacz
emoji-45 = nożyczki
emoji-46 = kłódka
emoji-47 = klucz
emoji-48 = młotek
emoji-49 = telefon
emoji-50 = flaga
emoji-51 = pociąg
emoji-52 = rower
emoji-53 = samolot
emoji-54 = rakieta
emoji-55 = puchar
emoji-56 = piłka
emoji-57 = gitara
emoji-58 = trąbka
emoji-59 = dzwonek
emoji-60 = kotwica
emoji-61 = słuchawki
emoji-62 = folder
emoji-63 = pinezka

# -- Status screen --
status-service-line = usługa: { $state } (v{ $version }, czas działania { $uptime } s)
status-peers-line = węzły: { $paired } sparowanych, { $online } online
status-discovery-line = wykrywanie: rozgłaszanie { $adv }
service-status-stopped = usługa: zatrzymana. Uruchom: lptr service run
service-status-not-responding = usługa: nie odpowiada
msg-wrong-pick = nieprawidłowy wybór: parowanie nie zostało ukończone
msg-request-ended = żądanie { $id } { $state }

# -- Client connector errors --
error-no-service = żadna usługa nie działa. Uruchom ją: lptr service run
error-lost-connection = utracono połączenie z usługą
error-protocol = błąd protokołu: { $detail }
error-invalid-pick-number = nieprawidłowy numer wyboru
