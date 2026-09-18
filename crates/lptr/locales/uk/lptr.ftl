# Ukrainian catalog for LoopTier CLI. Mirrors en/lptr.ftl key for key.

# -- Field labels --
label-point-id = Ідентифікатор точки
label-name = Ім'я
label-public-key = Публічний ключ
label-key-residency = Місце зберігання ключа
label-can-control = Може керувати
label-can-be-controlled = Можна керувати
label-capabilities = Можливості
bool-yes = так
bool-no = ні
capabilities-none = немає
residency-software = програмне забезпечення
residency-secure-enclave = Secure Enclave

# -- Error prefix --
error-prefix = помилка

# -- Daemon and identity errors --
error-trust-store = помилка сховища довіри: { $detail }
error-lock-held = у цьому каталозі даних уже працює інший екземпляр служби
error-io = { $context }: { $detail }
error-corrupt-identity = файл ідентифікації пошкоджено: { $path }: { $detail }
error-missing-key-with-trust = файл ключа відсутній: { $path }. Файл довіри існує, тому служба не створить нову ідентифікацію. Відновіть файл ключа або видаліть файл довіри, щоб почати заново.
error-loose-permissions = файл ключа { $path } має режим { $mode }; приберіть доступ для групи та інших. Виконайте: chmod go= { $path }
error-loose-dir-permissions = каталог ідентифікації { $path } має режим { $mode }; приберіть доступ для групи та інших. Виконайте: chmod go= { $path }
error-identity-exists = файл ідентифікації вже існує: { $path }
error-identity-v1 = ідентифікація має виведену з використання форму версії 1. Перемістіть ці три елементи в інше місце, потім знову запустіть службу: { $identity }, { $trust }, { $paths }. Профілі мережі залишаться. Після переміщення знову виконайте спарювання пристроїв.
error-identity-signer-unavailable = файл ідентифікації { $path } вказує тип підписувача "{ $signer }". Для цієї ідентифікації потрібна програма, яка її створила. Служба не створить нову ідентифікацію.

# -- Informational messages --
error-no-data-dir = не вдається визначити каталог даних
error-unexpected-reply = неочікувана відповідь
error-accept = помилка прийняття з'єднання: { $detail }
warn-discovery-unavailable = { $detail }; виявлення недоступне для цього запуску, служба продовжує роботу без нього

# -- Discovery output --
header-point = ТОЧКА
header-address = АДРЕСА
header-port = ПОРТ
msg-no-points-found = точок не знайдено

# -- Ping output --
msg-ping-reply = відповідь
msg-ping-timeout = тайм-аут
msg-ping-summary = надіслано зондів: { $sent }, отримано: { $received }
msg-ping-rtt-label = rtt
msg-ping-no-answer = вузол не відповів

# -- Paths output --
header-network = МЕРЕЖА
header-latency = ЗАТРИМКА
msg-no-paths = немає шляхів

# -- IPC errors --
error-no-link = цільову точку не спряжено. Спочатку виконайте `lptr control request <point>`.
error-prefix-empty = аргумент точки порожній
error-prefix-too-long = аргумент точки задовгий (символів: { $len }, максимум { $max })
error-prefix-too-short = префікс точки закороткий (символів: { $len }, мінімум { $min })
error-prefix-not-base32 = аргумент точки містить символи поза алфавітом base32
error-already-pending = запит на спарювання вже очікує на відповідь
error-link-exists = ціль уже спряжено
error-cooldown-active = діє затримка: до наступної спроби залишилося секунд: { $remaining }
error-request-not-found = запит не знайдено: { $id }
error-wrong-state = запит { $id } перебуває у стані { $state }, очікувалося { $expected }
error-wrong-pick = неправильний вибір під час перевірки. Спарювання не завершено.
error-verification-timeout = час вікна перевірки минув
error-peer-binding-mismatch = ідентифікація вузла не відповідає цілі
error-target-not-found = ціль для "{ $prefix }" не знайдено в результаті виявлення
error-version-mismatch = невідповідність версій: клієнт v{ $client_v }, сервер v{ $server_v }. Перезапустіть службу після оновлення.
error-unknown-command = невідома команда "{ $cmd }". Можливо, служба має старішу версію. Перезапустіть її після оновлення.

# -- Transport errors --
error-transport = помилка транспорту: { $detail }
error-transport-daemon-unavailable = служба DNS-SD недоступна: { $detail }
error-transport-registration-failed = реєстрація DNS-SD не вдалася: { $detail }
error-transport-browse-failed = огляд DNS-SD не вдався: { $detail }
error-transport-all-unreachable = усі адреси вузла недосяжні
error-transport-bind-failed = не вдалося прив'язатися до порту { $port }: { $detail }
error-transport-bind-failed-no-port = не вдалося виконати прив'язку: { $detail }
error-transport-unknown-network = невідома мережа "{ $detail }"; доступна лише "local"

# -- Link messages --
msg-overlay-peer-id = вузол: { $peer }
msg-verification-emoji = { $emoji } - { $secs } с
header-status = СТАТУС
header-last-seen = ОСТАННЯ АКТИВНІСТЬ
msg-no-control-links = немає спряжених точок
msg-no-grant-requests = немає запитів, що очікують
status-online = у мережі
status-offline = не в мережі
msg-link-complete = спряжено з { $peer }
msg-link-failed = спарювання не вдалося: { $detail }
msg-point-removed = точку видалено
msg-pick-prompt = Виберіть 1, 2 або 3:
msg-link-denied-or-failed = ціль відхилила запит або перевірка не вдалася
msg-handshake-rejections-one = за останню секунду відхилено рукостискань: 1
msg-handshake-rejections = за останню секунду відхилено рукостискань: { $count }
error-ping-connection-failed = не вдалося з'єднатися з вузлом

# -- Internal error codes --
error-internal = внутрішня помилка: { $detail }
error-handshake = помилка рукостискання: { $detail }
error-invalid-params = недопустимі параметри команди

# -- Network output --
header-type = ТИП
header-state = СТАН
header-peer-name = ІМ'Я
header-presence = ПРИСУТНІСТЬ
label-state = Стан
label-type = Тип
label-interface-type = Тип інтерфейсу
label-interface-name = Ім'я інтерфейсу
label-local-ip = Локальна IP-адреса
label-discovery = Виявлення
label-permission = Дозвіл
label-settings-path = Налаштування
label-ips = IP-адреси
label-tailnet = Tailnet
label-auth-state = Стан автентифікації
label-virtual-ip = Віртуальна IP-адреса
label-hostname = Ім'я хоста
label-network-name = Назва мережі
label-version = Версія
msg-network-peers-title = Вузли мережі
msg-no-network-peers = немає вузлів у мережі
msg-network-added = додано "{ $name }" ({ $state })
error-unknown-network-name = невідома мережа "{ $name }"; відомі профілі: { $known }
error-peers-local = `network peers` не застосовується до local. Натомість використовуйте `point discover`.
error-secret-empty = секрет порожній; передайте його до стандартного вводу
error-duplicate-name = профіль з іменем "{ $name }" уже існує
error-join-failed = не вдалося приєднатися: { $detail }

# -- SAS emoji names (64 entries, protocol v1) --
emoji-00 = пес
emoji-01 = кіт
emoji-02 = лев
emoji-03 = кінь
emoji-04 = єдиноріг
emoji-05 = свиня
emoji-06 = слон
emoji-07 = кріль
emoji-08 = панда
emoji-09 = когут
emoji-10 = пінгвін
emoji-11 = черепаха
emoji-12 = риба
emoji-13 = восьминіг
emoji-14 = метелик
emoji-15 = квітка
emoji-16 = дерево
emoji-17 = кактус
emoji-18 = гриб
emoji-19 = глобус
emoji-20 = місяць
emoji-21 = хмара
emoji-22 = вогонь
emoji-23 = банан
emoji-24 = яблуко
emoji-25 = полуниця
emoji-26 = кукурудза
emoji-27 = піца
emoji-28 = пиріг
emoji-29 = серце
emoji-30 = посмішка
emoji-31 = робот
emoji-32 = капелюх
emoji-33 = окуляри
emoji-34 = гайковий ключ
emoji-35 = санта клаус
emoji-36 = великий палець вгору
emoji-37 = парасолька
emoji-38 = пісковий годинник
emoji-39 = годинник
emoji-40 = подарунок
emoji-41 = лампочка
emoji-42 = книга
emoji-43 = олівець
emoji-44 = спиначка
emoji-45 = ножиці
emoji-46 = замок
emoji-47 = ключ
emoji-48 = молоток
emoji-49 = телефон
emoji-50 = прапор
emoji-51 = потяг
emoji-52 = велосипед
emoji-53 = літак
emoji-54 = ракета
emoji-55 = приз
emoji-56 = м'яч
emoji-57 = гітара
emoji-58 = труба
emoji-59 = дзвін
emoji-60 = якір
emoji-61 = навушники
emoji-62 = тека
emoji-63 = кнопка

# -- Status screen --
status-service-line = служба: { $state } (v{ $version }, час роботи { $uptime } с)
status-links-line = links: { $control } control, { $grant } grant, { $online } online
status-discovery-line = виявлення: оголошення { $adv }
service-status-stopped = служба: зупинено. Запустіть: lptr service run
service-status-not-responding = служба: не відповідає
msg-wrong-pick = неправильний вибір: спарювання не завершено
msg-request-ended = запит { $id } { $state }

# -- Client connector errors --
error-no-service = жодна служба не працює. Запустіть її: lptr service run
error-service-no-reply =
    { $secs ->
        [one] служба не відповіла за { $secs } секунду. Перезапустіть її: lptr service run
        [few] служба не відповіла за { $secs } секунди. Перезапустіть її: lptr service run
       *[other] служба не відповіла за { $secs } секунд. Перезапустіть її: lptr service run
    }
error-lost-connection = з'єднання зі службою втрачено
error-protocol = помилка протоколу: { $detail }
error-invalid-pick-number = недопустимий номер вибору

error-wire-responder-exited = обробник спарювання завершив роботу до завершення обміну
error-expected-input = очікувалося повідомлення з вибором
msg-link-cancelled = запит на спарювання скасовано
msg-link-cancelled-by-requester = ініціатор скасував запит на спарювання

error-peer-rejected = вузол відхилив з'єднання. Вузол міг видалити цей пристрій. Виконайте `lptr point remove <point>` і надішліть новий `lptr control request`.
error-dial-failed = не вдалося з'єднатися: { $detail }
error-dial-walk-timeout =
    { $secs ->
        [one] жоден кандидат не відповів за { $secs } секунду
        [few] жоден кандидат не відповів за { $secs } секунди
       *[other] жоден кандидат не відповів за { $secs } секунд
    }
msg-discovery-no-point = поблизу немає точок
msg-discovery-points-nearby = точок поблизу: { $count }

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
