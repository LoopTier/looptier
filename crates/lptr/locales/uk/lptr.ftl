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
error-identity-v1 = ідентифікація має виведену з використання форму версії 1. Перемістіть ці три елементи в інше місце, потім знову запустіть службу: { $identity }, { $trust }, { $paths }. Профілі мережі залишаться. Після переміщення знову встановіть зв’язок між пристроями.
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
error-no-link = зв’язку з цільовою точкою немає. Спочатку виконайте `lptr control request <point>`.
error-prefix-empty = аргумент точки порожній
error-prefix-too-long = аргумент точки задовгий (символів: { $len }, максимум { $max })
error-prefix-too-short = префікс точки закороткий (символів: { $len }, мінімум { $min })
error-prefix-not-base32 = аргумент точки містить символи поза алфавітом base32
error-already-pending = запит на зв’язок уже очікує на відповідь
error-link-exists = зв’язок із ціллю вже існує
error-peer-link-exists = { $peer } повідомляє, що зв’язок уже існує. Виконайте `lptr grant revoke` на цій точці, а потім надішліть запит знову.
error-cooldown-active = діє затримка: до наступної спроби залишилося секунд: { $remaining }
error-request-not-found = запит не знайдено: { $id }
error-wrong-state = запит { $id } перебуває у стані { $state }, очікувалося { $expected }
error-wrong-pick = неправильний вибір під час перевірки. Зв’язок не встановлено.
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
msg-no-control-links = немає зв’язків керування
msg-no-grants = немає дозволів
msg-no-grant-requests = немає запитів, що очікують
status-online = у мережі
status-offline = не в мережі
msg-link-complete = встановлено зв’язок із { $peer }
msg-link-failed = не вдалося встановити зв’язок: { $detail }
msg-point-removed = точку видалено
msg-point-removed-hint = щоб знову встановити зв’язок із точкою, виконайте `lptr control request <point>` або `lptr grant add <point>`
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
status-links-line = зв’язки: керування { $control }, дозволи { $grant }, онлайн { $online }
status-discovery-line = виявлення: оголошення { $adv }
service-status-stopped = служба: зупинено. Запустіть: lptr service run
service-status-not-responding = служба: не відповідає
msg-wrong-pick = неправильний вибір: зв’язок не встановлено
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

error-wire-responder-exited = обробник запиту на зв’язок завершив роботу до завершення обміну
error-expected-input = очікувалося повідомлення з вибором
msg-link-cancelled = запит на зв’язок скасовано
msg-link-cancelled-by-requester = ініціатор скасував запит на зв’язок

error-peer-rejected = вузол відхилив з'єднання. Вузол міг видалити цей пристрій. Виконайте `lptr point remove <point>` і надішліть новий `lptr control request`.
error-dial-failed = не вдалося з'єднатися: { $detail }
error-dial-walk-timeout =
    { $secs ->
        [one] жоден кандидат не відповів за { $secs } секунду
        [few] жоден кандидат не відповів за { $secs } секунди
       *[other] жоден кандидат не відповів за { $secs } секунд
    }
# -- Link and grant output --
header-link = ЗВ’ЯЗОК
header-kind = ВИД
header-request-id = ID ЗАПИТУ
header-remaining = ЗАЛИШИЛОСЯ
header-since = ВІДКОЛИ
header-granted = НАДАНО
header-processes = ПРОЦЕСИ
link-none = -
link-control = керування
link-grant = дозвіл
link-both = обидва
kind-control = керування
kind-grant = дозвіл
error-no-grant = для цієї точки немає дозволу
error-no-provider = цільова точка не підтримує { $capability }
msg-grant-exists = { $peer } уже керує цією точкою
msg-grant-complete = { $peer } тепер може керувати цією точкою
msg-grant-revoked = дозвіл для { $peer } ({ $name }) відкликано
msg-grant-revoke-counts = сеансів закрито: { $sessions }, процесів завершено: { $processes }
label-granted = Надано
label-status = Статус
label-address = Адреса
label-network = Мережа
label-processes = Процеси
status-requests-line = запити в очікуванні: { $pending }
status-sessions-line = сеанси: { $sessions }
status-processes-line = процеси: { $processes }

# -- Removed commands --
usage-removed-use-control = цю команду видалено. Натомість використовуйте `control`.
usage-removed-use-grant = цю команду видалено. Натомість використовуйте `grant`.
usage-point-list-removed = команду `point list` видалено. Використовуйте `control list`, `grant list` або `point discover`.

msg-discovery-no-point = поблизу немає точок
msg-discovery-points-nearby = точок поблизу: { $count }

# -- The terminal command --
error-cwd-missing = робочий каталог не існує на цільовій точці
error-cwd-unreadable = цільова точка не може прочитати цей робочий каталог
error-spawn-failed = цільова точка не змогла запустити команду
error-session-lost = з'єднання з цільовою точкою завершилося
error-exec-no-words = після `--` немає команди
error-service-stopped-mid-stream = служба зупинилася під час виконання команди
msg-exec-ended-by-signal = команда завершилася сигналом { $number } ({ $name })
msg-exec-stopped = команда зупинилася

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
header-controller = КЕРУВАЛЬНА ТОЧКА
header-started = ЗАПУЩЕНО
header-command = КОМАНДА
msg-no-processes = немає процесів
error-process-not-found = жоден процес цієї служби не має такого ID
state-starting = запускається
state-running = працює
state-ending = завершується
kind-terminal = термінал
kind-agent = агент
label-process-id = Ідентифікатор процесу
label-controller = Керувальна точка
label-started = Запущено
label-command = Команда
label-directory = Каталог
label-pid = PID
msg-process-stopped = процес { $id } завершився сигналом { $number } ({ $name })
msg-process-exited = the process { $id } ended by itself with code { $code }
msg-process-still-running = the terminal session { $id } ended, and its shell still runs as process { $pid }
label-session = Session
