# Polish catalog for LoopTier CLI. Mirrors en/lptr.ftl key for key.

# -- Field labels --
label-point-id = ID punktu
label-name = Nazwa
label-public-key = Klucz publiczny
label-key-residency = Lokalizacja klucza
label-can-control = Może sterować
label-can-be-controlled = Można nim sterować
label-capabilities = Możliwości
bool-yes = tak
bool-no = nie
capabilities-none = brak
residency-software = oprogramowanie
residency-secure-enclave = Secure Enclave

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
error-identity-v1 = tożsamość ma wycofany format wersji 1. Przenieś te trzy elementy w inne miejsce, a następnie uruchom usługę ponownie: { $identity }, { $trust }, { $paths }. Profile sieciowe pozostaną. Po przeniesieniu ponownie powiąż urządzenia.
error-identity-signer-unavailable = plik tożsamości { $path } zawiera nazwę mechanizmu podpisującego "{ $signer }". Ta tożsamość wymaga programu, który ją utworzył. Usługa nie utworzy nowej tożsamości.

# -- Informational messages --
error-no-data-dir = nie można ustalić katalogu danych
error-unexpected-reply = nieoczekiwana odpowiedź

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
msg-ping-no-answer = węzeł nie odpowiedział

# -- Paths output --
header-network = SIEĆ
header-latency = OPÓŹNIENIE
msg-no-paths = brak tras

# -- IPC errors --
error-no-link = brak powiązania z docelowym punktem. Najpierw uruchom `lptr control request <point>`.
error-prefix-empty = argument punktu jest pusty
error-prefix-too-long = argument punktu jest za długi (znaków: { $len }, maksymalnie { $max })
error-prefix-too-short = przedrostek punktu jest za krótki (znaków: { $len }, minimalnie { $min })
error-prefix-not-base32 = argument punktu zawiera znaki spoza alfabetu base32
error-already-pending = żądanie powiązania już oczekuje
error-link-exists = powiązanie z punktem docelowym już istnieje
error-peer-link-exists = { $peer } zgłasza istniejące powiązanie. Uruchom `lptr grant revoke` na tym punkcie, a następnie wyślij żądanie ponownie.
error-cooldown-active = trwa okres oczekiwania: do następnej próby pozostało sekund: { $remaining }
error-request-not-found = nie znaleziono żądania: { $id }
error-wrong-state = żądanie { $id } jest w stanie { $state }, oczekiwano { $expected }
error-wrong-pick = nieprawidłowy wybór podczas weryfikacji. Nie utworzono powiązania.
error-verification-timeout = okno weryfikacji wygasło
error-peer-binding-mismatch = tożsamość węzła nie zgadza się z celem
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

# -- Link messages --
msg-overlay-peer-id = węzeł: { $peer }
msg-verification-emoji = { $emoji } - { $secs } s
header-status = STATUS
header-last-seen = OSTATNIO WIDZIANY
msg-no-control-links = brak powiązań sterowania
msg-no-grants = brak przyznanych uprawnień
msg-no-grant-requests = brak oczekujących żądań
status-online = online
status-offline = offline
msg-link-complete = utworzono powiązanie z { $peer }
msg-link-failed = tworzenie powiązania nie powiodło się: { $detail }
msg-point-removed = punkt usunięty
msg-point-removed-hint = aby ponownie powiązać punkt, uruchom `lptr control request <point>` lub `lptr grant add <point>`
msg-pick-prompt = Wybierz 1, 2 lub 3:
msg-link-denied-or-failed = cel odrzucił żądanie lub weryfikacja nie powiodła się
error-ping-connection-failed = połączenie z węzłem nie powiodło się

# -- Internal error codes --
error-internal = błąd wewnętrzny: { $detail }
error-handshake = błąd uzgadniania: { $detail }
error-invalid-params = nieprawidłowe parametry polecenia
error-invalid-params-detail = nieprawidłowe parametry polecenia: { $detail }

# -- Network output --
header-type = TYP
header-state = STAN
header-peer-name = NAZWA
header-presence = OBECNOŚĆ
label-state = Stan
label-type = Typ
label-interface-type = Typ interfejsu
label-interface-name = Nazwa interfejsu
label-local-ip = Lokalny adres IP
label-discovery = Wykrywanie
label-permission = Uprawnienie
label-settings-path = Ustawienia
label-ips = Adresy IP
label-tailnet = Tailnet
label-auth-state = Stan uwierzytelniania
label-virtual-ip = Wirtualny adres IP
label-hostname = Nazwa hosta
label-network-name = Nazwa sieci
label-version = Wersja
msg-network-peers-title = Węzły sieciowe
msg-no-network-peers = brak węzłów sieciowych
msg-network-added = dodano „{ $name }” ({ $state })
error-unknown-network-name = nieznana sieć „{ $name }”; znane profile: { $known }
error-peers-local = polecenie `network peers` nie ma zastosowania do sieci „local”. Zamiast niego użyj `point discover`.
error-secret-empty = sekret jest pusty; przekaż go do standardowego wejścia
error-duplicate-name = profil o nazwie „{ $name }” już istnieje
error-join-failed = dołączenie nie powiodło się: { $detail }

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
status-links-line = powiązania: sterowanie { $control }, uprawnienia { $grant }, online { $online }
status-discovery-line = wykrywanie: rozgłaszanie { $adv }
service-status-stopped = usługa: zatrzymana. Uruchom: lptr service run
service-status-not-responding = usługa: nie odpowiada
msg-wrong-pick = nieprawidłowy wybór: nie utworzono powiązania
msg-request-ended = żądanie { $id } { $state }

# -- Client connector errors --
error-no-service = żadna usługa nie działa. Uruchom ją: lptr service run
error-service-no-reply =
    { $secs ->
        [one] usługa nie odpowiedziała w ciągu { $secs } sekundy. Uruchom ją ponownie: lptr service run
       *[other] usługa nie odpowiedziała w ciągu { $secs } sekund. Uruchom ją ponownie: lptr service run
    }
error-lost-connection = utracono połączenie z usługą
error-protocol = błąd protokołu: { $detail }
error-invalid-pick-number = nieprawidłowy numer wyboru

error-wire-responder-exited = proces obsługi powiązania zakończył działanie przed końcem wymiany
error-expected-input = oczekiwano komunikatu wejściowego z wyborem
msg-link-cancelled = żądanie powiązania zostało anulowane
msg-link-cancelled-by-requester = żądający anulował żądanie powiązania

error-peer-rejected = węzeł odrzucił połączenie. Węzeł mógł usunąć to urządzenie. Uruchom `lptr point remove <point>`, a następnie wyślij nowe `lptr control request`.
error-dial-failed = połączenie nie powiodło się: { $detail }
error-dial-walk-timeout =
    { $secs ->
        [one] żaden kandydat nie odpowiedział w ciągu { $secs } sekundy
       *[other] żaden kandydat nie odpowiedział w ciągu { $secs } sekund
    }
error-peer-version =
    { $upgrade ->
        [self] węzeł używa wersji protokołu { $theirs }, a ten punkt używa wersji protokołu { $ours }. Zaktualizuj lptr na tym punkcie.
       *[peer] węzeł używa wersji protokołu { $theirs }, a ten punkt używa wersji protokołu { $ours }. Zaktualizuj lptr na węźle.
    }
# -- Link and grant output --
header-link = POWIĄZANIE
header-kind = RODZAJ
header-request-id = ID
header-remaining = POZOSTAŁO
header-since = OD
header-granted = PRZYZNANO
header-processes = PROCESY
link-none = -
link-control = sterowanie
link-grant = uprawnienie
link-both = oba
kind-control = sterowanie
kind-grant = uprawnienie
error-no-grant = brak uprawnienia dla tego punktu
error-no-provider = punkt docelowy nie zapewnia możliwości { $capability }
msg-grant-exists = { $peer } już steruje tym punktem
msg-grant-complete = { $peer } może teraz sterować tym punktem
msg-grant-revoked = punktowi { $peer } ({ $name }) odebrano uprawnienie
msg-grant-revoke-counts = zamknięte sesje: { $sessions }, zakończone procesy: { $processes }
label-granted = Przyznano
label-status = Stan
label-address = Adres
label-network = Sieć
label-processes = Procesy
status-requests-line = żądania: oczekujące { $pending }
status-sessions-line = sesje: { $sessions }
status-processes-line = procesy: { $processes }

# -- Removed commands --
usage-removed-use-control = to polecenie zostało usunięte. Zamiast niego użyj `control`.
usage-removed-use-grant = to polecenie zostało usunięte. Zamiast niego użyj `grant`.
usage-point-list-removed = polecenie `point list` zostało usunięte. Użyj `control list`, `grant list` lub `point discover`.

msg-discovery-no-point = brak punktów w pobliżu
msg-discovery-points-nearby = punkty w pobliżu: { $count }

# -- The terminal command --
error-cwd-missing = katalog roboczy nie istnieje na punkcie docelowym
error-cwd-unreadable = punkt docelowy nie może odczytać tego katalogu roboczego
error-spawn-failed = punkt docelowy nie mógł uruchomić polecenia
error-session-lost = połączenie z punktem docelowym zostało zakończone
error-exec-no-words = po `--` nie następuje żadne polecenie
error-service-stopped-mid-stream = usługa zatrzymała się podczas wykonywania polecenia
msg-exec-ended-by-signal = polecenie zakończyło się sygnałem { $number } ({ $name })
msg-exec-stopped = polecenie zatrzymało się

# -- Terminal sessions --
header-shell = POWŁOKA
header-directory = KATALOG
header-created = UTWORZONO
header-attached = PODŁĄCZONYCH
msg-terminal-list-empty = na punkcie docelowym nie działa żadna sesja terminalowa
msg-terminal-holder-needs-restart = proces utrzymujący sesje na punkcie docelowym działa w innej wersji. Uruchom ten proces ponownie, aby używać jego sesji terminalowych.
error-session-not-found = na punkcie docelowym nie działa sesja terminalowa o tej nazwie lub tym ID. W przypadku ID ujmij znak '$' i ID w cudzysłów powłoki, na przykład '$3fa9c01b'.
error-result-not-found = na punkcie docelowym nie oczekuje żaden wynik dla tego uchwytu. Wynik można odczytać tylko raz i znika on wraz z sesją terminalową.
error-result-restarted = odczyt wyniku zakończył się z powodu ponownego uruchomienia procesu utrzymującego sesje na punkcie docelowym. Aby odczytać wynik, uruchom polecenie ponownie.
error-name-in-use = na punkcie docelowym działa już sesja terminalowa o tej nazwie
error-shell-invalid = powłoka nie istnieje na punkcie docelowym lub nie można jej uruchomić
error-pty-unavailable = punkt docelowy nie mógł otworzyć urządzenia terminalowego
error-resource-exhausted = punkt docelowy nie może przydzielić procesu lub deskryptora pliku dla sesji
error-size-too-large = rozmiar terminala wykracza poza limity: od 1 do 10000 kolumn i wierszy, a komórki mogą zajmować najwyżej 16 MiB
error-holder-version = proces utrzymujący sesje na punkcie docelowym działa w innej wersji. Uruchom ten proces ponownie, aby używać jego sesji terminalowych.
error-holder-lost = proces utrzymujący sesje na punkcie docelowym zakończył się, a jego sesje terminalowe przestały istnieć
error-holder-lock = proces utrzymujący sesje na punkcie nadal utrzymuje blokadę 5 sekund po zatrzymaniu. Jego procesy mogą nadal działać; ponów zatrzymanie później.
error-holder-unavailable = proces utrzymujący sesje na punkcie docelowym nie uruchomił się. Przyczynę podano w dzienniku usługi na punkcie docelowym.
error-control-client = klient sterujący nie wysyła klawiszy
error-not-a-terminal = wejście i wyjście tego polecenia muszą być terminalem. Aby uruchomić sesję bez terminala, użyj `terminal new -d`.
error-detach-keys-invalid = sekwencja klawiszy odłączenia „{ $keys }” jest nieprawidłowa. Użyj listy klawiszy rozdzielonych przecinkami, takiej jak ctrl-\,d, albo wartości none.
error-config-invalid = plik konfiguracji { $path } zawiera nieprawidłową wartość klucza { $key }
msg-attach-hint = połączono z sesją terminalową { $name }. Naciśnij { $keys }, aby się odłączyć.
msg-attach-hint-off = połączono z sesją terminalową { $name }. Klawisz odłączenia jest wyłączony.
msg-detach-pending = klawisz odłączenia: dokończ { $keys } albo naciśnij inny klawisz, aby wysłać oba
msg-detached = odłączono od sesji terminalowej { $name }
msg-session-ended-code = sesja terminalowa zakończyła się: jej powłoka zakończyła działanie z kodem { $code }
msg-session-ended-signal = sesja terminalowa zakończyła się: jej powłoka zakończyła się sygnałem { $signal }
msg-session-stopped = sesja terminalowa { $name } została zatrzymana
msg-session-ended-still-running = sesja terminalowa zakończyła się, ale jej powłoka nadal działa jako proces { $pid }
label-session-id = ID sesji terminalowej
label-shell = Powłoka
label-created = Utworzono
label-attached = Podłączonych
label-creator = Twórca
label-client = Klient
kind-interactive = interaktywny

# -- The process table --
header-id = ID
header-controller = PUNKT STERUJĄCY
header-started = URUCHOMIONO
header-command = POLECENIE
msg-no-processes = brak procesów
error-process-not-found = żaden proces tej usługi nie ma takiego ID
state-starting = uruchamianie
state-running = działanie
state-ending = kończenie
kind-terminal = terminal
kind-agent = agent
label-process-id = ID procesu
label-controller = Punkt sterujący
label-started = Uruchomiono
label-command = Polecenie
label-directory = Katalog
label-pid = PID
msg-process-stopped = proces { $id } zakończył się sygnałem { $number } ({ $name })
msg-process-exited = proces { $id } zakończył się samoczynnie z kodem { $code }
msg-process-still-running = sesja terminalowa { $id } zakończyła się, ale jej powłoka nadal działa jako proces { $pid }
label-session = Sesja terminalowa

## The default Point and the network flag (English until the translation lands)
error-config-read = nie można odczytać pliku konfiguracji { $path }: { $detail }
error-config-syntax = plik konfiguracji { $path } nie jest prawidłowym dokumentem TOML. Popraw go lub usuń.
error-config-write = nie można zapisać pliku konfiguracji { $path }: { $detail }
error-no-config-dir = nie można określić katalogu konfiguracji. Ustaw zmienną LPTR_CONFIG_DIR na katalog.
error-no-default-point = nie podano punktu, zmienna LPTR_POINT nie jest ustawiona i nie ustawiono punktu domyślnego. Podaj punkt lub ustaw punkt domyślny za pomocą `lptr point use <point>`.
error-no-path-on-network = brak trasy do punktu w sieci { $network }. Sieci z trasą: { $available }
error-point-ambiguous = "{ $prefix }" pasuje do więcej niż jednego punktu: { $matches }. Podaj więcej znaków ID urządzenia.
error-point-source-config = wybrano punkt domyślny z pliku { $path }. Uruchom `lptr point use <point>`, aby ustawić inny punkt domyślny, lub `lptr point use --clear`.
error-point-source-env = punkt "{ $value }" pochodzi ze zmiennej LPTR_POINT. Zmień zmienną lub usuń jej ustawienie.
error-point-unknown = żaden punkt sterowany przez ten punkt nie pasuje do "{ $prefix }". Uruchom `lptr control list`, aby zobaczyć listę.
error-session-on-other-network = sesja z punktem działa w sieci { $network } i ma otwarty strumień. Najpierw zakończ ten strumień lub pomiń --network.
header-active = AKTYWNA
state-draining = wygaszanie
msg-default-point-cleared = usunięto ustawienie punktu domyślnego { $name } ({ $short }). Obecnie nie ustawiono punktu domyślnego.
msg-default-point-none = nie ustawiono punktu domyślnego
msg-default-point-none-set = punkt domyślny nie był ustawiony
msg-default-point-removed = usunięty punkt był punktem domyślnym. Obecnie nie ustawiono punktu domyślnego.
msg-default-point-set = punktem domyślnym jest teraz { $name } ({ $short })
msg-default-point-show = punkt domyślny: { $name } ({ $short }), źródło: { $source }
msg-default-point-show-env = punkt domyślny: { $value }, źródło: { $source }
msg-point-from-config = punkt: { $name } ({ $short })
msg-point-from-env = punkt: { $value } (LPTR_POINT)

# Remote files
error-file-exists = { $path } już istnieje
error-file-hash-mismatch = SHA-256 pliku { $path } różni się między oboma końcami
error-file-io = operacja na pliku nie powiodła się w { $path } (błąd { $errno })
error-file-name-invalid = nazwa jest nieprawidłowa na docelowym punkcie: { $path }
error-file-no-space = dysk jest pełny (ENOSPC) w { $path }
error-file-not-a-file = { $path } nie jest plikiem
error-file-not-a-folder = { $path } nie jest folderem
error-file-not-empty = folder { $path } nie jest pusty
error-file-not-found = { $path } nie istnieje na docelowym punkcie
error-file-permission-denied = odmowa dostępu: { $path }
error-file-protected-folder = macOS chroni { $path }. Na docelowym punkcie zezwól LoopTier w Ustawienia systemowe > Prywatność i ochrona > Pliki i foldery
error-file-special = { $path } to FIFO, urządzenie lub gniazdo
error-file-target-silent = docelowy punkt nie wysłał nic przez 10 sekund, więc polecenie zatrzymało się
header-modified = ZMIENIONO
header-size = ROZMIAR
kind-file = plik
kind-folder = folder
kind-link = dowiązanie
kind-other = inne
label-children = Elementy
label-kind = Rodzaj
label-mode = Tryb
label-modified = Zmieniono
label-path = Ścieżka
label-size = Rozmiar
label-target = Cel dowiązania
msg-file-moved = przeniesiono { $from } do { $to }
msg-file-plan-more = i jeszcze ścieżek: { $count }
msg-file-plan-move = przeniesie { $path }
msg-file-plan-remove = usunie { $path }
msg-file-progress = { $bytes } B, { $rate } B/s, { $secs } s
msg-file-removed = usunięto { $path }: łącznie ścieżek: { $count }
msg-file-rm-stopped = zatrzymano usuwanie { $path }: usunięto ścieżek: { $count }, reszta pozostaje
msg-file-rm-stopped-no-count = zatrzymano usuwanie. Docelowy punkt nie wysłał liczby w ciągu 5 sekund.
msg-file-tree-skipped = { $status } { $rel }: { $reason }
usage-file-json-stdout = --json nie działa z - jako plikiem lokalnym. Pomiń --json lub podaj plik lokalny.
usage-file-mv-cross-point = file mv działa na jednym punkcie. Źródło i cel wskazują dwa punkty.
usage-file-mv-empty-path = file mv wymaga ścieżki po obu stronach. Pusta ścieżka nie wskazuje pliku. Aby wskazać folder domowy, wpisz ~.
usage-file-recursive-stdin = - (stdin) nie działa z --recursive. Podaj folder lokalny.
usage-file-recursive-stdout = - (stdout) nie działa z --recursive. Podaj folder lokalny.
usage-file-rm-empty-path = file rm wymaga ścieżki. Pusta ścieżka nie wskazuje pliku. Aby wskazać folder domowy, wpisz ~.

# Clipboard
error-clipboard-busy = schowek punktu jest zajęty; uruchom polecenie ponownie
error-clipboard-empty = schowek punktu jest pusty
error-clipboard-empty-text = tekst jest pusty; czyszczenie schowka nie jest poleceniem
error-clipboard-hash-mismatch = element schowka zmienił się w drodze, a jego hash nie pasuje; uruchom polecenie ponownie
error-clipboard-image-only = schowek punktu zawiera obraz i nie zawiera tekstu; zapisz obraz za pomocą --image <path>
error-clipboard-image-stdout-json = --json i --image - zapisują oba do standardowego wyjścia; podaj dla --image ścieżkę pliku
error-clipboard-no-data-control = sesja graficzna punktu nie daje usłudze dostępu do schowka; sesja GNOME nie oferuje protokołu data-control
error-clipboard-no-display = punkt nie ma sesji graficznej, więc nie ma schowka; zaloguj się do sesji pulpitu na punkcie
error-clipboard-no-text = podaj tekst, --stdin lub --file <path>
error-clipboard-not-png = obraz nie jest plikiem PNG; schowek przyjmuje tylko obrazy PNG
error-clipboard-not-text = tekst nie jest poprawnym UTF-8; schowek przyjmuje tylko tekst UTF-8
error-clipboard-pasteboard-denied = macOS odmówił odczytu pasteboard; zezwól usłudze w ustawieniu „Wklejanie z innych aplikacji”
error-clipboard-text-and-input = przy --stdin lub --file podaj sam punkt
error-clipboard-watch-image-folder = przy --watch opcja --image przyjmuje folder, nie -
msg-clipboard-progress = { $bytes } B, { $rate } B/s, { $secs } s
msg-clipboard-watch-busy = pominięto zmianę: schowek punktu pozostał zajęty
msg-clipboard-watch-item = seq { $seq } z { $origin }: { $type }, { $size } B
msg-clipboard-watch-mixed = seq { $seq } z { $origin }: tekst, { $text } B, i obraz, { $image } B
msg-clipboard-watch-skipped = seq { $seq } z { $origin }: pominięto ukryty lub przejściowy element; --include-concealed go pokazuje

# The service commands and the watch form
error-service-older = usługa działa w starszej wersji niż ten wiersz poleceń. Uruchom ją ponownie po aktualizacji.
header-change = ZMIANA
kind-change-added = dodano
kind-change-updated = zaktualizowano
kind-change-removed = usunięto
error-watch-lagged = obserwacja nie nadążyła za zmianami usługi. Uruchom ją ponownie, aby uzyskać aktualny stan.
error-terminal-list-watch-point = terminal list --watch śledzi tylko sesje tego punktu. Uruchom to polecenie bez punktu i bez --network.
msg-terminal-holder-running = proces utrzymujący sesje na tym punkcie działa
msg-terminal-holder-absent = na tym punkcie nie działa proces utrzymujący sesje
msg-terminal-list-empty-here = na tym punkcie nie działa żadna sesja terminalowa
msg-terminal-holder-needs-restart-here = proces utrzymujący sesje na tym punkcie działa w innej wersji. Uruchom ten proces ponownie, aby używać jego sesji terminalowych.
msg-terminal-list-watch-help = pokazuje stan, a potem każdą zmianę aż do zatrzymania polecenia. Obserwacja dotyczy tylko tego punktu: LPTR_POINT i punkt domyślny nie mają zastosowania.

# -- The session holder --
msg-holder-help = Uruchom ponownie lub zatrzymaj proces utrzymujący sesje punktu.
msg-holder-restart-help = Przenieś bez zatrzymania proces utrzymujący sesje punktu do zainstalowanego pliku wykonywalnego. Każda sesja zachowa powłokę, ekran i bufor przewijania.
msg-holder-restart-force-help = Gdy kontrola nie powiedzie się, zatrzymaj stary proces utrzymujący sesje i zakończ jego sesje. Następne żądanie uruchomi nowy proces.
msg-holder-restart-dry-run-help = Wykonaj tylko kontrole ponownego uruchomienia i niczego nie zmieniaj.
msg-holder-stop-help = Zatrzymaj proces utrzymujący sesje punktu oraz zakończ każdą jego sesję terminalową i sesję agenta.
msg-holder-stop-force-help = Zakończ otwarte sesje wraz z procesem utrzymującym sesje.
msg-holder-stop-dry-run-help = Wyświetl sesje, które zakończy zatrzymanie, i niczego nie zatrzymuj.
msg-holder-restarted =
    { $count ->
        [one] proces utrzymujący sesje przeszedł bez zatrzymania z wersji { $before } na { $after } z { $count } sesją w ciągu { $millis } ms
       *[other] proces utrzymujący sesje przeszedł bez zatrzymania z wersji { $before } na { $after }; zachowane sesje: { $count }; czas: { $millis } ms
    }
msg-holder-restart-forced =
    { $count ->
        [one] kontrola nie powiodła się, więc stary proces utrzymujący sesje zatrzymał się i zakończyła się { $count } sesja; nowy proces obsługuje punkt
       *[other] kontrola nie powiodła się, więc stary proces utrzymujący sesje zatrzymał się; zakończone sesje: { $count }; nowy proces obsługuje punkt
    }
msg-holder-none = na punkcie nie działa proces utrzymujący sesje
msg-holder-stopped =
    { $count ->
        [one] proces utrzymujący sesje zatrzymał się i zakończyła się { $count } sesja
       *[other] proces utrzymujący sesje zatrzymał się; zakończone sesje: { $count }
    }
msg-holder-stop-dry-run =
    { $count ->
        [0] zatrzymanie nie zakończy żadnej sesji
        [one] zatrzymanie zakończy { $count } sesję:
       *[other] zatrzymanie zakończy sesje ({ $count }):
    }
msg-holder-session = { $name } (${ $id }), { $kind }
msg-holder-session-terminal = sesja terminalowa
msg-holder-session-agent = sesja agenta
msg-holder-restart-dry-run =
    { $count ->
        [one] kontrola powiodła się: { $count } sesja pozostanie po przejściu procesu utrzymującego sesje z wersji { $before } na { $after }
       *[other] kontrola powiodła się: po przejściu procesu utrzymującego sesje z wersji { $before } na { $after } pozostaną sesje ({ $count })
    }
msg-holder-restart-dry-run-failed =
    { $count ->
        [0] kontrola nie powiodła się; holder restart --force nie zakończy żadnej sesji
        [one] kontrola nie powiodła się; holder restart --force zakończy { $count } sesję:
       *[other] kontrola nie powiodła się; holder restart --force zakończy sesje ({ $count }):
    }
msg-holder-old-runs = stary proces utrzymujący sesje nadal działa ze wszystkimi sesjami. Aby zakończyć sesje i uruchomić nowy proces, wykonaj: lptr holder restart --force
warn-install-holder-socket-kept = ostrzeżenie: jednostka gniazda procesu utrzymującego sesje zachowuje stary tekst, ponieważ proces działa; sesje pozostają. Nowy tekst zostanie zastosowany podczas instalacji po zakończeniu procesu. Aby teraz zakończyć proces i jego sesje, wykonaj: lptr service install --force
warn-install-holder-check = ostrzeżenie: proces utrzymujący sesje zachowuje wcześniejszą kompilację, ponieważ kontrola nie powiodła się; sesje pozostają. Aby je zakończyć i uruchomić nową kompilację, wykonaj: lptr holder restart --force
error-restart-unsupported = proces utrzymujący sesje punktu działa w wersji, której nie można ponownie uruchomić bez zatrzymania
error-state-version = nowy plik wykonywalny nie może odczytać zapisanego stanu działającego procesu utrzymującego sesje
error-restart-failed = ponowne uruchomienie procesu utrzymującego sesje nie powiodło się przed uruchomieniem nowego pliku wykonywalnego. Dziennik tego procesu na punkcie wskazuje etap.
error-restart-running = trwa inne ponowne uruchomienie procesu utrzymującego sesje. Spróbuj ponownie po jego zakończeniu.
error-restart-input-stalled = program w sesji nie odczytał żadnych danych wejściowych przez 5 sekund, więc proces utrzymujący sesje nie uruchomił się ponownie
error-sessions-open = w procesie utrzymującym sesje są otwarte sesje, a zatrzymanie je zakończy. Wyświetl je za pomocą --dry-run lub zakończ za pomocą --force.
error-service-holder-lock = proces utrzymujący sesje tego punktu nadal działa 5 sekund po zatrzymaniu usługi. Zakończ ten proces, a potem ponownie uruchom polecenie.
error-service-socket-path = ścieżka gniazda procesu utrzymującego sesje { $path } jest dłuższa niż 107 bajtów. Użyj krótszego katalogu danych.

# -- The agent commands --
msg-agent-help = Rejestruj agentów programistycznych na punkcie i odczytuj ich stan.
msg-agent-list-help = Wyświetl agentów punktu i ich dostępność.
msg-agent-show-help = Pokaż jednego agenta punktu, jego pola i dostępność.
msg-agent-add-help = Dodaj agenta do rejestru punktu.
msg-agent-set-help = Zmień pola jednego agenta punktu. ID i typ nigdy się nie zmieniają.
msg-agent-remove-help = Usuń jednego agenta z rejestru punktu.
msg-agent-point-help = Punkt (przedrostek lub pełny ID urządzenia). Bez niego polecenie używa LPTR_POINT, punktu domyślnego lub tego punktu.
msg-agent-id-help = ID agenta: od 1 do 64 małych liter, cyfr i łączników, bez łącznika na żadnym końcu.
msg-agent-type-help = Typ agenta: codex, claude, pi, opencode lub custom.
msg-agent-name-help = Nazwa wyświetlana: od 1 do 64 znaków. Dwóch agentów jednego punktu nie może mieć tej samej nazwy, niezależnie od wielkości liter.
msg-agent-exec-help = Bezwzględna ścieżka do pliku wykonywalnego. Agent custom jej wymaga.
msg-agent-arg-help = Jeden argument uruchomienia. Powtórz opcję dla każdego argumentu, zachowując kolejność.
msg-agent-env-help = Jedna zmienna środowiskowa uruchomienia w postaci KEY=VALUE. Powtórz opcję dla każdej zmiennej.
msg-agent-no-args-help = Usuń wszystkie argumenty uruchomienia.
msg-agent-no-env-help = Usuń wszystkie zmienne środowiskowe.
msg-agent-json-help = Wyświetl dane wyjściowe jako JSON.
msg-agent-network-help = Otwórz sesję tylko przez tę sieć: local lub nazwę profilu sieciowego.
msg-agent-codex-home-help = Katalog domowy Codex (typ codex).
msg-agent-profile-help = Profil Codex (typ codex).
msg-agent-config-dir-help = Katalog konfiguracji Claude Code (typ claude).
msg-agent-permission-mode-help = Tryb uprawnień Claude Code: default, acceptEdits, plan, auto lub dontAsk (typ claude).
msg-agent-agent-dir-help = Katalog agenta Pi (typ pi).
msg-agent-session-dir-help = Katalog sesji Pi (typ pi).
msg-agent-provider-help = Dostawca Pi (typ pi).
msg-agent-pi-model-help = Wzorzec modelu Pi, najwyżej 256 bajtów. Wymaga go dostawca (typ pi).
msg-agent-thinking-help = Poziom rozumowania Pi: default, off, minimal, low, medium, high, xhigh lub max (typ pi).
msg-agent-config-file-help = Plik konfiguracji OpenCode (typ opencode).
msg-agent-added = dodano „{ $id }” ({ $type }, { $state })
msg-agent-changed = zmieniono: { $fields }
msg-agent-removed = usunięto „{ $id }”
msg-agent-none = na tym punkcie nie zarejestrowano agenta; dodaj go za pomocą: lptr agent add
header-agent = AGENT
header-agent-name = NAZWA
header-availability = DOSTĘPNOŚĆ
header-version = WERSJA
label-agent-id = ID agenta
label-executable = Plik wykonywalny
label-agent-codex-home = Katalog domowy Codex
label-agent-profile = Profil
label-agent-config-dir = Katalog konfiguracji
label-agent-permission-mode = Tryb uprawnień
label-agent-agent-dir = Katalog agenta
label-agent-session-dir = Katalog sesji
label-agent-provider = Dostawca
label-agent-pi-model = Model
label-agent-thinking = Rozumowanie
label-agent-config-file = Plik konfiguracji
label-arguments = Argumenty
label-environment = Środowisko
label-availability = Dostępność
error-agent-duplicate = agent o ID „{ $id }” już istnieje na tym punkcie
error-agent-duplicate-name = agent o nazwie „{ $name }” już istnieje na tym punkcie; dwóch agentów nie może mieć tej samej nazwy, niezależnie od wielkości liter
error-agent-unknown = żaden agent nie ma ID „{ $id }”; znane ID: { $known }
error-agent-busy = agent „{ $id }” ma uruchomione sesje: { $sessions }; najpierw je zatrzymaj
error-agent-unknown-type = typ agenta „{ $type }” jest nieznany punktowi; zaktualizuj lptr na tym punkcie
error-agent-invalid-params = parametr agenta narusza swoją regułę: { $detail }
error-agent-registry-invalid = nie można przeanalizować rejestru agentów: { $detail }; napraw plik lub przenieś go w inne miejsce
usage-agent-id = ID agenta „{ $id }” jest nieprawidłowy; użyj od 1 do 64 małych liter, cyfr i łączników, bez łącznika na żadnym końcu
usage-agent-custom-exec = agent custom wymaga --exec <path>
usage-agent-exec-absolute = ścieżka --exec „{ $path }” nie jest bezwzględna; podaj pełną ścieżkę
usage-agent-foreign-field = typ { $type } nie przyjmuje --{ $flag }; jego pola to: { $flags }
usage-agent-select = „{ $value }” nie jest wartością --{ $flag }; użyj jednej z tych wartości: { $values }
usage-agent-env-form = „{ $value }” nie ma postaci KEY=VALUE; KEY zaczyna się literą lub znakiem „_” i zawiera tylko litery, cyfry oraz znak „_”
usage-agent-env-repeat = klucz środowiska { $key } podano dwa razy
usage-agent-set-no-field = agent set wymaga co najmniej jednego pola do zmiany
usage-agent-pi-model-needed = dostawca Pi wymaga modelu; podaj --pi-model <pattern>
usage-agent-size = wpis agenta nie mieści się w treści jednej ramki protokołu; użyj mniejszej liczby argumentów i wartości środowiska lub skróć je

# -- Agent sessions --
msg-agent-session-help = Uruchamiaj, podłączaj, wyświetlaj i zatrzymuj sesje agentów punktu.
msg-agent-session-new-help = Uruchom sesję agenta w katalogu punktu i połącz się z nią.
msg-agent-session-attach-help = Połącz się z sesją agenta punktu. Sesja w stanie ended uruchomi się ponownie za pomocą formy wznowienia swojego typu.
msg-agent-session-list-help = Wyświetl sesje agentów punktu.
msg-agent-session-show-help = Pokaż jedną sesję agenta punktu z jej procesem i klientami.
msg-agent-session-send-help = Zapisz monit na wejściu sesji agenta, a następnie wyślij Enter.
msg-agent-session-interrupt-help = Wyślij klawisz przerwania typu agenta do sesji agenta.
msg-agent-session-stop-help = Zatrzymaj sesję agenta punktu i usuń jej wpis.
msg-agent-session-agent-help = ID agenta.
msg-agent-session-cwd-help = Bezwzględna ścieżka katalogu sesji na punkcie.
msg-agent-session-branch-help = Istniejąca gałąź, na którą należy przełączyć katalog przed uruchomieniem.
msg-agent-session-name-help = Nazwa sesji: od 1 do 64 znaków, bez ':', '.', znaku sterującego oraz początkowego '-' lub '$'.
msg-agent-session-detached-help = Uruchom sesję i od razu wróć bez połączenia z nią.
msg-agent-session-selector-help = Sesja: jej nazwa albo '$' i jej ID w cudzysłowie powłoki.
msg-agent-session-attach-selector-help = Sesja: jej nazwa, '$' i jej ID albo '@' i natywny ID sesji wraz z --agent.
msg-agent-session-all-help = Dodaj sesje w stanie saved z magazynów agentów na punkcie.
msg-agent-session-detach-keys-help = Sekwencja klawiszy odłączenia w formacie docker albo none.
msg-agent-session-prompt-help = Monit ze znakiem nowego wiersza jest wysyłany w trybie wklejania. Monit zaczynający się znakiem '-' wpisz po '--', na przykład: lptr agent session send task-1 -- "-v is a flag".
msg-agent-session-stdin-help = Odczytaj cały monit ze standardowego wejścia i wyślij go w trybie wklejania.
msg-agent-session-list-agent-help = Pozostaw tylko sesje tego agenta.
msg-file-agent-help = Uruchom sesję agenta w jednym katalogu punktu. Brak ścieżki lub plik powoduje błąd przed utworzeniem sesji.
msg-file-agent-directory-help = Katalog na punkcie: [<point>:]<directory>. Program przechodzi przez dowiązanie do katalogu.
header-branch = GAŁĄŹ
header-native = NATYWNY
state-ended = ended
state-saved = saved
label-agent = Agent
label-branch = Gałąź
label-duration = Czas trwania
label-holder-session = Sesja procesu utrzymującego
label-native-id = Natywny ID
msg-agent-session-started = { $name }
msg-agent-session-sent =
    { $bytes ->
        [one] wysłano { $bytes } bajt
        [few] wysłano { $bytes } bajty
        [many] wysłano { $bytes } bajtów
       *[other] wysłano { $bytes } bajtów
    }
msg-agent-session-interrupted = wysłano klawisz przerwania
msg-agent-session-stopped-signal = agent zakończył się sygnałem { $signal }
msg-agent-session-stopped-code = agent zakończył się sam z kodem { $code }
msg-agent-session-stopped-running = sesja została zamknięta, ale agent nadal działa jako proces { $pid }
msg-agent-session-stopped-ended = wpis sesji w stanie ended został usunięty
msg-agent-session-resumed = sesja { $name } uruchomiła się ponownie za pomocą formy wznowienia swojego typu
msg-agent-attach-hint = połączono z sesją agenta { $name }. Naciśnij { $keys }, aby się odłączyć.
msg-agent-attach-hint-off = połączono z sesją agenta { $name }. Klawisz odłączenia jest wyłączony.
msg-agent-session-detached = odłączono od sesji agenta { $name }
msg-agent-session-ended-code = sesja agenta zakończyła się: jej agent zakończył działanie z kodem { $code }
msg-agent-session-ended-signal = sesja agenta zakończyła się: jej agent zakończył się sygnałem { $signal }
msg-agent-session-ended-early = agent sesji { $name } zakończył działanie przed połączeniem; odczytaj jego stan zakończenia za pomocą: lptr agent session show { $args }
msg-agent-session-ended-early-resume = agent sesji { $name } zakończył działanie przed połączeniem; odczytaj jego stan zakończenia za pomocą: lptr agent session show { $args }; uruchom go ponownie za pomocą: lptr agent session attach { $args }
msg-agent-session-closed = sesja agenta { $name } została zatrzymana
msg-agent-session-list-empty = na punkcie docelowym nie ma sesji agenta; uruchom ją za pomocą: lptr agent session new
msg-agent-session-list-empty-here = na tym punkcie nie ma sesji agenta; uruchom ją za pomocą: lptr agent session new
msg-agent-holder-needs-restart = proces utrzymujący sesje na punkcie docelowym działa w innej wersji. Uruchom ten proces ponownie, aby używać sesji agentów.
msg-agent-holder-needs-restart-here = proces utrzymujący sesje na tym punkcie działa w innej wersji. Uruchom ten proces ponownie, aby używać sesji agentów.
msg-agent-store-warning = nie udało się odczytać sesji agenta { $agent } w stanie saved: { $detail }
msg-agent-saved-left-out =
    { $count ->
        [one] lista pomija { $count } starszą sesję agenta { $agent } w stanie saved; połącz się z nią za pomocą: lptr agent session attach '@<native-id>' --agent { $agent }
        [few] lista pomija { $count } starsze sesje agenta { $agent } w stanie saved; połącz się z jedną z nich za pomocą: lptr agent session attach '@<native-id>' --agent { $agent }
        [many] lista pomija { $count } starszych sesji agenta { $agent } w stanie saved; połącz się z jedną z nich za pomocą: lptr agent session attach '@<native-id>' --agent { $agent }
       *[other] lista pomija { $count } starszych sesji agenta { $agent } w stanie saved; połącz się z jedną z nich za pomocą: lptr agent session attach '@<native-id>' --agent { $agent }
    }
error-agent-unavailable = plik wykonywalny agenta nie działa: { $detail }; sprawdź go za pomocą: lptr agent show
error-agent-not-a-terminal = wejście i wyjście tego polecenia muszą być terminalem. Aby uruchomić sesję bez terminala, użyj `agent session new -d`.
error-agent-holder-version = proces utrzymujący sesje na punkcie docelowym działa w wersji bez sesji agentów. Uruchom ten proces ponownie, aby uruchomić sesję agenta.
error-agent-holder-lost = proces utrzymujący sesje na punkcie docelowym zakończył się, a wraz z nim sesje agentów; ponownie uruchom sesję w stanie ended za pomocą: lptr agent session attach
error-agent-input-stalled = agent nie pobrał danych wejściowych przez 5 sekund; wcześniejsze dane pozostają w agencie
error-agent-session-ended = agent tej sesji zakończył się; uruchom go ponownie za pomocą: lptr agent session attach
error-agent-no-resume-form = agent custom nie ma formy wznowienia, więc jego sesja nie może uruchomić się ponownie; uruchom nową za pomocą: lptr agent session new
error-agent-native-id-unknown = natywny ID tej sesji jest nieznany, więc nie może ona uruchomić się ponownie; uruchom nową za pomocą: lptr agent session new
error-agent-not-a-git-tree = katalog sesji nie jest drzewem roboczym git, więc --branch nie ma zastosowania
error-agent-tree-dirty = katalog sesji zawiera zmiany śledzonych plików; wykonaj commit lub stash przed użyciem --branch
error-agent-branch-not-found = gałąź nie istnieje; dostępne gałęzie: { $detail }
error-agent-checkout-failed = git checkout zakończyło się niepowodzeniem: { $detail }
error-agent-checkout-timeout = git checkout przekroczyło limit 60 sekund i usługa je zatrzymała. Katalog sesji może być między dwiema gałęziami; sprawdź go za pomocą: git status
error-agent-branch-name = nazwa gałęzi zaczynająca się od '-' nie jest dozwolona
error-agent-git-unavailable = git nie znajduje się na ścieżce wyszukiwania usługi na punkcie docelowym
error-agent-session-not-found = na punkcie docelowym nie ma sesji agenta o tej nazwie lub tym ID. W przypadku ID ujmij znak '$' i ID w cudzysłów powłoki, na przykład '$3fa9c01b'.
error-agent-name-in-use = na punkcie docelowym istnieje już sesja o tej nazwie; sesje agentów i sesje terminalowe używają jednej przestrzeni nazw
usage-agent-session-cwd-absolute = ścieżka --cwd „{ $path }” nie jest bezwzględna; podaj pełną ścieżkę na punkcie
usage-agent-session-native-agent = sesja w postaci @<native-id> wymaga --agent <agent>
usage-agent-session-watch-point = agent session list --watch śledzi tylko sesje tego punktu. Uruchom je bez punktu i bez --network.
usage-agent-session-watch-all = agent session list --watch nie śledzi sesji w stanie saved z magazynów agentów. Uruchom je bez --all.
usage-agent-session-prompt-both = podaj monit jako argument albo za pomocą --stdin, nie na oba sposoby
usage-agent-session-prompt-none = podaj monit jako argument albo za pomocą --stdin
usage-agent-session-prompt-too-large = monit zawiera { $bytes } bajtów; limit wynosi 1000000 bajtów
service-unit-written = zapisano plik jednostki: { $path }
service-unit-rewritten = zapisano ponownie plik jednostki: { $path }; usługa uruchomi się ponownie z nowej ścieżki
service-plist-rewritten = zapisano ponownie plist: { $path }; usługa uruchomi się ponownie z nowej ścieżki
service-linger-refused = ostrzeżenie: host odmówił włączenia trybu linger; usługa zatrzyma się przy ostatnim wylogowaniu, dopóki nie zostanie wykonane to polecenie: loginctl enable-linger { $user }
service-uninstalled = usunięto plik jednostki: { $path }; katalog danych pozostaje
service-manager-started = włączono i uruchomiono { $name }
service-manager-stopped = zatrzymano i wyłączono { $name }; pozostanie zatrzymana po ponownym uruchomieniu systemu
service-manager-restarted = uruchomiono ponownie { $name }
service-manager-line = menedżer usług: { $kind }, { $fields }
service-manager-unknown = menedżer usług: nieznany ({ $reason })
service-manager-not-installed = nie zainstalowano
service-manager-installed = zainstalowano
service-manager-enabled = włączono
service-manager-disabled = wyłączono
service-manager-pid = pid { $pid }
service-manager-restarts = ponowne uruchomienia: { $count }
service-manager-last-exit = ostatni kod zakończenia: { $code }
service-manager-last-signal = ostatni sygnał zakończenia: { $signal }
service-binary-line = plik binarny: { $path }, wersja na dysku { $disk }, uruchomiona { $running }
service-binary-missing-line = binary: brak pliku { $path }, uruchomiona kompilacja { $running }
service-value-unknown = nieznane
service-holder-line = holder: { $build }
msg-service-upgrade-help = Przełącz zainstalowaną usługę i jej proces utrzymujący sesje na kompilację ze ścieżki wskazanej w jednostce. Wszystkie sesje pozostają aktywne.
msg-service-upgrade-json-help = Wyświetl wynik w formacie JSON.
msg-service-upgrade-not-installed = nie zainstalowano usługi; nic się nie zmieniło. Aby zainstalować usługę, uruchom: lptr service install
msg-service-upgrade-outside-manager = usługa działa poza menedżerem usług; druga usługa nie zostaje uruchomiona i nic się nie zmieniło
msg-service-upgrade-other-binary = jednostka wskazuje { $path }, który nie jest tym programem; nic się nie zmieniło
msg-service-upgrade-current = kompilacja { $build } jest już bieżącą kompilacją; nic się nie zmieniło
msg-service-upgraded =
    { $count ->
        [one] usługa przeszła z { $before } na { $after }; { $count } sesja pozostaje aktywna
        [few] usługa przeszła z { $before } na { $after }; { $count } sesje pozostają aktywne
        [many] usługa przeszła z { $before } na { $after }; { $count } sesji pozostaje aktywnych
       *[other] usługa przeszła z { $before } na { $after }; { $count } sesji pozostaje aktywnych
    }
error-service-socket-not-started = { $error }; uruchomienie lptr-holder.socket po zatrzymaniu również się nie powiodło: { $start }
error-service-upgrade-count-unknown = liczba sesji jest nieznana: { $cause }
error-service-upgrade-sessions-open =
    { $count ->
        [one] na tym punkcie jest otwarta jedna sesja, a ta aktualizacja ją zakończy; nic się nie zmieniło
        [few] na tym punkcie są otwarte { $count } sesje, a ta aktualizacja je zakończy; nic się nie zmieniło
        [many] na tym punkcie jest otwartych { $count } sesji, a ta aktualizacja je zakończy; nic się nie zmieniło
       *[other] na tym punkcie jest otwartych { $count } sesji, a ta aktualizacja je zakończy; nic się nie zmieniło
    }
service-count-doubt-other-process = odpowiedział proces inny niż główny proces jednostki
service-count-doubt-no-credential = system nie wskazał procesu dla połączenia z usługą
service-count-doubt-no-answer = usługa nie dała odpowiedzi, której można użyć
service-count-doubt-holder-lock = proces utrzymujący sesje działa, ale żadna usługa nie odpowiada
service-count-doubt-holder-state = usługa nie może wyświetlić listy sesji swojego procesu utrzymującego sesje
msg-completions-help = Wyświetl skrypt uzupełniania dla powłoki. Klawisz Tab uzupełnia wtedy polecenia, podpolecenia i opcje lptr.
msg-completions-shell-help = Powłoka dla skryptu.
msg-service-other-build-notice = notice: usługa używa kompilacji { $service }, a ten lptr używa kompilacji { $client }. Aby przełączyć usługę na tę kompilację, uruchom: lptr service upgrade
service-manual-setup = { $reason }; poniżej znajduje się tekst pliku jednostki do ręcznej konfiguracji
error-service-no-runtime-dir = XDG_RUNTIME_DIR nie jest ustawiona; z tej sesji nie można uzyskać dostępu do menedżera usług użytkownika
error-service-no-user-manager = na tym hoście nie ma menedżera usług użytkownika systemd ({ $condition })
service-condition-no-systemctl = systemctl nie znajduje się w PATH
service-condition-manager-state = systemctl --user is-system-running odpowiedział „{ $state }”
error-service-foreground = usługa działa poza menedżerem usług; najpierw zatrzymaj tę usługę, a potem ponownie uruchom polecenie
error-service-not-installed = usługa nie jest zainstalowana; uruchom: lptr service install
error-service-manager-failed = { $tool } zakończył działanie z kodem { $code }
error-service-manager-failed-detail = { $tool } zakończył działanie z kodem { $code }: { $detail }
error-service-manager-unsupported = menedżer usług tej platformy nie jest jeszcze obsługiwany; uruchom: lptr service run
error-service-bootout-past-bound = launchd nadal utrzymuje agenta { $secs } sekund po launchctl bootout; launchd zgłasza stan { $state }
error-service-start-silent = usługa nie odpowiedziała w ciągu { $secs } sekund od uruchomienia; menedżer usług zgłasza stan { $state }; odczytaj: lptr service status
error-service-sessions-open =
    { $count ->
        [one] na tym punkcie jest otwarta jedna sesja, a to polecenie ją zakończy; uruchom je ponownie z --force
       *[other] na tym punkcie są otwarte sesje ({ $count }), a to polecenie je zakończy; uruchom je ponownie z --force
    }
service-force-help = zakończ otwarte sesje tego punktu (Linux).
service-force-help-reinstall = zakończ otwarte sesje tego punktu, gdy instalacja kończy proces utrzymujący sesje (Linux).
service-help-example = przykład: { $command }.
service-run-about = uruchom usługę na pierwszym planie.
service-run-log-level-help = poziom dziennika tego uruchomienia: info, debug lub trace. RUST_LOG go zastępuje; klucz log_level w service.toml jest wartością domyślną.
service-run-log-level-unknown = nieznany poziom dziennika „{ $value }”; użyj info, debug lub trace
service-logs-about = odczytaj dziennik usługi z dziennika systemowego.
service-logs-lines-help = pokaż ostatnie N wierszy (domyślnie 100).
service-logs-follow-help = odczytuj nowe wiersze na bieżąco.
service-logs-since-help = pokaż wiersze po czasie trwania (10m, 2h, 1d) lub znaczniku czasu (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS).
service-logs-since-invalid = „{ $value }” nie jest czasem trwania (<N>m, <N>h, <N>d) ani znacznikiem czasu (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS)
service-logs-json-help = wypisz jeden obiekt JSON w każdym wierszu.
error-service-sessions-unknown = liczba sesji nie jest znana: usługa nie podała jej w ciągu { $secs } sekund albo proces utrzymujący sesje działa bez usługi; to polecenie może zakończyć otwarte sesje; uruchom je ponownie z --force
error-service-no-home = HOME nie jest ustawiona; folder jednostki jest nieznany
error-service-io-run-tool = nie można uruchomić { $tool }: { $error }
error-service-io-binary-path = nie można odczytać ścieżki uruchomionego pliku binarnego: { $error }
error-service-io-create-folder = nie można utworzyć { $path }: { $error }
error-service-io-write-file = nie można zapisać { $path }: { $error }
error-service-io-remove-file = nie można usunąć { $path }: { $error }
error-service-tool-missing = { $tool } nie znajduje się w PATH; dziennik usługi jest odczytywany za pomocą tego narzędzia
error-service-busy = usługa nie przyjęła połączenia. Uruchom ją ponownie za pomocą: lptr service run

# The management of an EasyTier network
usage-network-duplicate-peer = adres URL węzła { $url } występuje dwukrotnie
error-network-type-exists = ten punkt ma już sieć typu { $type }. Punkt może mieć tylko jedną sieć tego typu.
error-network-type-unsupported = sieć { $name } jest siecią Tailcat i nie pozwala na utworzenie powiązania. Utwórz powiązanie między punktami przez Local, Tailscale lub EasyTier.
usage-network-relay = wartość przekaźnika „{ $value }” nie jest ani "public", ani nazwą DNS
msg-network-add-tailcat-help = dodaj sieć Tailcat. Nie wymaga ona konta ani serwera sterowania.
msg-network-add-relay-help = źródło przekaźników: "public" oznacza bezpłatne serwery przekaźnikowe Tailscale; można też podać nazwę DNS własnego serwera przekaźnikowego. Wartość domyślna to "public".
msg-network-tailcat-notice =
    notice: ta sieć używa bezpłatnych serwerów przekaźnikowych Tailscale (tailcat.dev).
      Ograniczają one szybkość transmisji danych i nie gwarantują dostępności. Tailscale może zakończyć dostęp w dowolnej chwili.
      Serwer przekaźnikowy widzi klucze tunelu, adresy sieciowe i czas transmisji danych punktów użytkownika.
      Nie może odczytać danych: LoopTier szyfruje wszystkie dane od końca do końca.
      Własny serwer przekaźnikowy: lptr network set <name> --relay <host>
label-cause = Przyczyna
label-tunnel-address = Adres tunelu
label-relay = Przekaźnik
label-relay-region = Region przekaźnika
msg-network-state = „{ $name }”: { $state }
msg-network-restarted = uruchomiono ponownie „{ $name }” ({ $state })
msg-network-sessions-closed = zamknięte sesje: { $count }
error-network-stopped = sieć „{ $name }” ma stan stopped. Aby ją uruchomić, wykonaj `lptr network up { $name }`.
msg-network-up-help = uruchom instancję profilu sieciowego o stanie stopped.
msg-network-down-help = zatrzymaj instancję profilu sieciowego i pozostaw ją w stanie stopped. Sesje przez tę sieć zostaną zakończone.
msg-network-reconnect-help = uruchom ponownie instancję profilu sieciowego. Sesje przez tę sieć zostaną zakończone.
msg-network-add-peer-help = adres URL węzła, z którym należy się połączyć. Powtórz flagę, aby dodać kolejne węzły. Bez węzła profil jest pierwszym węzłem sieci.
msg-network-set-help = zmień pola profilu sieciowego. Działająca instancja zostanie uruchomiona ponownie, a jej sesje zostaną zakończone.
msg-network-set-name-help = nowa nazwa wyświetlana profilu.
msg-network-set-secret-help = odczytaj nowy sekret sieci ze standardowego wejścia.
msg-network-set-peer-help = adres URL węzła na nowej liście. Powtórz flagę, aby dodać kolejne węzły. Ta lista zastąpi zapisaną listę.
msg-network-set-address-help = nowy adres wirtualny: "auto" albo CIDR.
msg-network-remove-help = usuń profil sieciowy wraz z jego instancją, folderem stanu i wpisami tras. Sesje przez tę sieć zostaną zakończone.
usage-network-set-no-field = network set wymaga co najmniej jednego pola: --name, --secret-stdin, --peer, --address lub --hostname
msg-network-changed = zmieniono: { $fields }
msg-network-peer-url = Węzeł: { $url }
msg-network-peer-status = Węzeł: { $url } ({ $status })
msg-network-peer-cause = Węzeł: { $url } ({ $status }: { $cause })
label-enabled = Włączony
header-path = ŚCIEŻKA

# The login and the management of a Tailscale network
label-login-url = Adres URL logowania
label-control = Sterowanie
label-health = Kondycja
label-control-server = Serwer sterowania
msg-network-login-help = zaloguj węzeł do sieci Tailscale. Polecenie wyświetli adres URL logowania i zaczeka, aż węzeł dołączy do sieci.
msg-network-logout-help = wyloguj węzeł z sieci Tailscale. Serwer sterowania unieważni klucz węzła. Sesje przez tę sieć zostaną zakończone.
msg-network-login-key-help = odczytaj klucz uwierzytelniania ze standardowego wejścia. Węzeł dołączy do sieci bez przeglądarki.
msg-network-login-timeout-help = maksymalny czas oczekiwania w sekundach. Wartość domyślna 0 oznacza brak limitu. Logowanie trwa nadal po przekroczeniu limitu.
msg-network-login-url = Zaloguj się pod adresem: { $url }
msg-network-login-state = „{ $name }”: { $state }
msg-network-login-done = sieć „{ $name }” ma stan joined ({ $state }): { $ips }
msg-network-login-joined = sieć „{ $name }” ma już stan joined; nic się nie zmieniło. Aby zalogować się ponownie, uruchom `lptr network logout { $name }`, a następnie `lptr network login { $name }`.
msg-network-login-hint = aby się zalogować, uruchom `lptr network login { $name }`.
msg-network-logout-done = wylogowano z sieci „{ $name }” ({ $state })
msg-network-logout-key-stays = maszyna { $hostname } pozostaje na serwerze sterowania z ważnym kluczem. Administrator może ją tam usunąć.
msg-network-identity-changed = tożsamość węzła zmieniła się: serwer sterowania zawiera nową maszynę; stara maszyna pozostaje z unieważnionym kluczem, dopóki administrator jej nie usunie
error-login-failed = logowanie nie powiodło się: { $detail }
error-login-timeout = logowanie nie zakończyło się w ciągu { $secs } s. Logowanie nadal trwa. Uruchom `lptr network show { $name }`, aby odczytać adres URL logowania.
error-logout-failed = wylogowanie nie powiodło się: { $detail }. Klucz węzła pozostaje ważny na serwerze sterowania.
error-needs-auth = sieć „{ $name }” ma stan { $state }. Aby się zalogować, uruchom `lptr network login { $name }`.
error-control-server-change = nie można zmienić serwera sterowania sieci. Uruchom `lptr network logout`, a następnie `lptr network login`, albo uruchom `lptr network remove`, a następnie `lptr network add`.
msg-network-set-hostname-help = nowa nazwa hosta węzła Tailscale. Węzeł zastosuje ją natychmiast, a jego sesje pozostaną aktywne.
msg-network-set-relay-help = nowe źródło przekaźników sieci Tailcat: "public" oznacza bezpłatne serwery przekaźnikowe Tailscale; można też podać nazwę DNS własnego serwera przekaźnikowego. Serwer tunelu zostanie uruchomiony ponownie.
msg-network-relay-changed =
    warning: token tej sieci zmienił się. Punkt, który ma tylko stary token, nie ma ścieżki Tailcat.
      Każdy powiązany punkt wymaga tego samego źródła przekaźników. Do tego czasu każdy punkt odrzuca ofertę drugiego z przyczyną "relay_differs".
error-join-failed-relay-saved =
    dołączenie nie powiodło się: { $detail }. Nowe źródło przekaźników jest zapisane i zostanie użyte przy następnym uruchomieniu.
    { msg-network-relay-changed }
