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
error-ping-connection-failed = не вдалося з'єднатися з вузлом

# -- Internal error codes --
error-internal = внутрішня помилка: { $detail }
error-handshake = помилка рукостискання: { $detail }
error-invalid-params = недопустимі параметри команди
error-invalid-params-detail = недопустимі параметри команди: { $detail }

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
error-peer-version =
    { $upgrade ->
        [self] вузол використовує версію протоколу { $theirs }, а ця точка використовує версію протоколу { $ours }. Оновіть lptr на цій точці.
       *[peer] вузол використовує версію протоколу { $theirs }, а ця точка використовує версію протоколу { $ours }. Оновіть lptr на вузлі.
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
header-shell = ОБОЛОНКА
header-directory = КАТАЛОГ
header-created = СТВОРЕНО
header-attached = ПРИЄДНАНО
msg-terminal-list-empty = на цільовій точці не працює жоден термінальний сеанс
msg-terminal-holder-needs-restart = утримувач сеансів цільової точки має іншу версію. Перезапустіть утримувач, щоб користуватися його термінальними сеансами.
error-session-not-found = на цільовій точці не працює термінальний сеанс із таким ім'ям чи ID. Для ID візьміть '$' та ID в лапки оболонки, наприклад '$3fa9c01b'.
error-result-not-found = на цільовій точці немає очікуваного результату для цього дескриптора. Результат можна прочитати один раз. Він перестає існувати разом зі своїм термінальним сеансом.
error-result-restarted = це читання результату завершилося, бо відбувся перезапуск утримувача сеансів цільової точки. Щоб прочитати результат, запустіть команду знову.
error-name-in-use = на цільовій точці вже працює термінальний сеанс із таким ім'ям
error-shell-invalid = оболонки немає на цільовій точці або її не можна запустити
error-pty-unavailable = цільова точка не змогла відкрити термінальний пристрій
error-resource-exhausted = на цільовій точці немає вільного процесу чи файлового дескриптора для сеансу
error-size-too-large = розмір термінала поза межами: від 1 до 10000 стовпців і рядків, не більше 16 MiB клітинок
error-holder-version = утримувач сеансів цільової точки має іншу версію. Перезапустіть утримувач, щоб користуватися його термінальними сеансами.
error-holder-lost = утримувач сеансів цільової точки завершив роботу, і його термінальні сеанси втрачено
error-holder-lock = утримувач сеансів точки все ще утримує блокування через 5 секунд після зупинки. Його процеси можуть працювати далі; повторіть зупинку пізніше.
error-holder-unavailable = утримувач сеансів цільової точки не запустився. Причину вказано в журналі служби на цільовій точці.
error-control-client = клієнт керування не надсилає клавіші
error-not-a-terminal = для вводу й виводу цієї команди потрібен термінал. Скористайтеся `terminal new -d`, щоб запустити термінальний сеанс без термінала.
error-detach-keys-invalid = послідовність клавіш від'єднання "{ $keys }" є недійсною. Скористайтеся списком клавіш, розділених комами, наприклад ctrl-\,d, або значенням none.
error-config-invalid = файл налаштувань { $path } містить недійсне значення для { $key }
msg-attach-hint = приєднано до термінального сеансу { $name }. Натисніть { $keys }, щоб від'єднатися.
msg-attach-hint-off = приєднано до термінального сеансу { $name }. Клавішу від'єднання вимкнено.
msg-detach-pending = клавіша від'єднання: завершіть { $keys } або натисніть іншу клавішу, щоб надіслати обидві
msg-detached = від'єднано від термінального сеансу { $name }
msg-session-ended-code = термінальний сеанс завершився: його оболонка завершила роботу з кодом { $code }
msg-session-ended-signal = термінальний сеанс завершився: його оболонка завершилася сигналом { $signal }
msg-session-stopped = термінальний сеанс { $name } зупинено
msg-session-ended-still-running = термінальний сеанс завершився: його оболонка досі працює як процес { $pid }
label-session-id = ID сеансу
label-shell = Оболонка
label-created = Створено
label-attached = Приєднано
label-creator = Творець
label-client = Клієнт
kind-interactive = інтерактивний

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
msg-process-exited = процес { $id } самостійно завершився з кодом { $code }
msg-process-still-running = термінальний сеанс { $id } завершився, а його оболонка досі працює як процес { $pid }
label-session = Сеанс

## The default Point and the network flag (English until the translation lands)
error-config-read = не вдається прочитати файл налаштувань { $path }: { $detail }
error-config-syntax = файл налаштувань { $path } не є дійсним документом TOML. Виправте або вилучіть файл.
error-config-write = не вдається записати файл налаштувань { $path }: { $detail }
error-no-config-dir = не вдається визначити каталог налаштувань. Укажіть каталог у LPTR_CONFIG_DIR.
error-no-default-point = точку не вказано, LPTR_POINT не встановлено, а точку за замовчуванням не задано. Укажіть точку або задайте точку за замовчуванням за допомогою `lptr point use <point>`.
error-no-path-on-network = у мережі { $network } немає шляху до точки. Мережі зі шляхом: { $available }
error-point-ambiguous = "{ $prefix }" збігається з кількома точками: { $matches }. Укажіть більше символів ідентифікатора пристрою.
error-point-source-config = точку взято зі значення точки за замовчуванням у { $path }. Виконайте `lptr point use <point>`, щоб задати іншу, або `lptr point use --clear`.
error-point-source-env = точку "{ $value }" взято зі змінної LPTR_POINT. Змініть або видаліть змінну.
error-point-unknown = жодна точка, якою керує ця точка, не відповідає "{ $prefix }". Виконайте `lptr control list`, щоб переглянути їх.
error-session-on-other-network = сеанс із точкою працює через мережу { $network } і має відкритий потік. Спочатку завершіть цей потік або не використовуйте --network.
header-active = АКТИВНИЙ
state-draining = завершує роботу
msg-default-point-cleared = точку за замовчуванням { $name } ({ $short }) вилучено. Тепер точку за замовчуванням не задано.
msg-default-point-none = точку за замовчуванням не задано
msg-default-point-none-set = точку за замовчуванням не було задано
msg-default-point-removed = вилучена точка була точкою за замовчуванням. Тепер точку за замовчуванням не задано.
msg-default-point-set = тепер точка за замовчуванням — { $name } ({ $short })
msg-default-point-show = точка за замовчуванням: { $name } ({ $short }), джерело: { $source }
msg-default-point-show-env = точка за замовчуванням: { $value }, джерело: { $source }
msg-point-from-config = Точка: { $name } ({ $short })
msg-point-from-env = Точка: { $value } (LPTR_POINT)

# Remote files
error-file-exists = { $path } уже існує
error-file-hash-mismatch = SHA-256 для { $path } відрізняється на двох кінцях
error-file-io = операція з файлом не вдалася в { $path } (помилка { $errno })
error-file-name-invalid = ім’я недійсне на цільовій точці: { $path }
error-file-no-space = диск заповнено (ENOSPC) у { $path }
error-file-not-a-file = { $path } не є файлом
error-file-not-a-folder = { $path } не є текою
error-file-not-empty = тека { $path } не порожня
error-file-not-found = { $path } не існує на цільовій точці
error-file-permission-denied = доступ заборонено: { $path }
error-file-protected-folder = macOS захищає { $path }. На цільовій точці дозвольте LoopTier у розділі Системні параметри > Конфіденційність і безпека > Файли й папки
error-file-special = { $path } — це FIFO, пристрій або сокет
error-file-target-silent = цільова точка нічого не надсилала 10 секунд, тому команду зупинено
header-modified = ЗМІНЕНО
header-size = РОЗМІР
kind-file = файл
kind-folder = тека
kind-link = посилання
kind-other = інше
label-children = Елементи
label-kind = Вид
label-mode = Режим
label-modified = Змінено
label-path = Шлях
label-size = Розмір
label-target = Ціль посилання
msg-file-moved = { $from } переміщено до { $to }
msg-file-plan-more = і ще шляхів: { $count }
msg-file-plan-move = перемістить { $path }
msg-file-plan-remove = видалить { $path }
msg-file-progress = { $bytes } байт, { $rate } байт/с, { $secs } с
msg-file-removed = { $path } видалено: усього шляхів — { $count }
msg-file-rm-stopped = видалення { $path } зупинено: видалено шляхів — { $count }, решта залишається
msg-file-rm-stopped-no-count = видалення зупинено. Цільова точка не надіслала кількість за 5 секунд.
msg-file-tree-skipped = { $status } { $rel }: { $reason }
usage-file-json-stdout = --json не працює, якщо локальний файл заданий як -. Приберіть --json або вкажіть локальний файл.
usage-file-mv-cross-point = file mv працює на одній точці. Джерело й ціль указують на дві точки.
usage-file-mv-empty-path = file mv потребує шлях з обох боків. Порожній шлях не вказує на файл. Щоб указати домашню теку, напишіть ~.
usage-file-recursive-stdin = - (stdin) не працює з --recursive. Вкажіть локальну теку.
usage-file-recursive-stdout = - (stdout) не працює з --recursive. Вкажіть локальну теку.
usage-file-rm-empty-path = file rm потребує шлях. Порожній шлях не вказує на файл. Щоб указати домашню теку, напишіть ~.

# Clipboard
error-clipboard-busy = буфер обміну точки зайнятий; виконайте команду знову
error-clipboard-empty = буфер обміну точки порожній
error-clipboard-empty-text = текст порожній; очищення буфера обміну не є командою
error-clipboard-hash-mismatch = елемент буфера обміну змінився дорогою, його хеш не збігається; виконайте команду знову
error-clipboard-image-only = у буфері обміну точки є зображення й немає тексту; збережіть зображення за допомогою --image <path>
error-clipboard-image-stdout-json = --json і --image - обидва пишуть у стандартний вивід; укажіть для --image шлях до файлу
error-clipboard-no-data-control = графічний сеанс точки не дає службі доступу до буфера обміну; сеанс GNOME не пропонує протокол data-control
error-clipboard-no-display = у точки немає графічного сеансу, тому немає буфера обміну; увійдіть у сеанс робочого столу на точці
error-clipboard-no-text = укажіть текст, --stdin або --file <path>
error-clipboard-not-png = зображення не є файлом PNG; буфер обміну приймає лише зображення PNG
error-clipboard-not-text = текст не є дійсним UTF-8; буфер обміну приймає лише текст UTF-8
error-clipboard-pasteboard-denied = macOS відмовила в читанні pasteboard; дозвольте службу в параметрі «Вставлення з інших програм»
error-clipboard-text-and-input = при --stdin або --file укажіть лише точку
error-clipboard-watch-image-folder = при --watch опція --image приймає теку, а не -
msg-clipboard-progress = { $bytes } байт, { $rate } байт/с, { $secs } с
msg-clipboard-watch-busy = зміну пропущено: буфер обміну точки лишався зайнятим
msg-clipboard-watch-item = seq { $seq } від { $origin }: { $type }, { $size } байт
msg-clipboard-watch-mixed = seq { $seq } від { $origin }: текст, { $text } байт, і зображення, { $image } байт
msg-clipboard-watch-skipped = seq { $seq } від { $origin }: прихований або тимчасовий елемент пропущено; --include-concealed показує його

# The service commands and the watch form
error-service-older = служба працює у старішій версії, ніж цей командний рядок. Перезапустіть її після оновлення.
header-change = ЗМІНА
kind-change-added = додано
kind-change-updated = оновлено
kind-change-removed = видалено
error-watch-lagged = стеження відстало від змін служби. Запустіть його знову, щоб отримати актуальний стан.
error-terminal-list-watch-point = terminal list --watch стежить лише за термінальними сеансами цієї точки. Запустіть команду без точки та без --network.
msg-terminal-holder-running = утримувач сеансів цієї точки працює
msg-terminal-holder-absent = на цій точці немає активного утримувача сеансів
msg-terminal-list-empty-here = на цій точці не працює жоден термінальний сеанс
msg-terminal-holder-needs-restart-here = утримувач сеансів цієї точки має іншу версію. Перезапустіть утримувач, щоб користуватися його термінальними сеансами.
msg-terminal-list-watch-help = Виводьте стан, а потім кожну зміну, доки не зупините команду. Стеження охоплює лише цю точку: LPTR_POINT і точка за замовчуванням не застосовуються.

# -- The session holder --
msg-holder-help = Перезапустити або зупинити утримувач сеансів точки.
msg-holder-restart-help = Оновити утримувач сеансів точки на місці до встановленого виконуваного файла. Кожен сеанс збереже свою оболонку, екран і буфер прокручування.
msg-holder-restart-force-help = Якщо перевірка не пройшла, зупинити старий утримувач і завершити його сеанси. Наступний запит запустить новий утримувач.
msg-holder-restart-dry-run-help = Лише виконати перевірки перезапуску та нічого не змінювати.
msg-holder-stop-help = Зупинити утримувач сеансів точки та завершити кожен його термінальний сеанс і сеанс агента.
msg-holder-stop-force-help = Завершити відкриті сеанси разом з утримувачем.
msg-holder-stop-dry-run-help = Показати сеанси, які завершить зупинка, але нічого не зупиняти.
msg-holder-restarted =
    { $count ->
        [one] утримувач сеансів без зупинки перейшов з { $before } на { $after } з { $count } сеансом за { $millis } мс
       *[other] утримувач сеансів без зупинки перейшов з { $before } на { $after } зі збереженими сеансами ({ $count }) за { $millis } мс
    }
msg-holder-restart-forced =
    { $count ->
        [one] перевірка не пройшла, тому старий утримувач сеансів зупинився та завершився { $count } сеанс; точку обслуговує новий утримувач
       *[other] перевірка не пройшла, тому старий утримувач сеансів зупинився та завершилися сеанси ({ $count }); точку обслуговує новий утримувач
    }
msg-holder-none = на точці немає активного утримувача сеансів
msg-holder-stopped =
    { $count ->
        [one] утримувач сеансів зупинився, і завершився { $count } сеанс
       *[other] утримувач сеансів зупинився, і завершилися сеанси ({ $count })
    }
msg-holder-stop-dry-run =
    { $count ->
        [0] зупинка не завершить жодного сеансу
        [one] зупинка завершить { $count } сеанс:
       *[other] зупинка завершить сеанси ({ $count }):
    }
msg-holder-session = { $name } (${ $id }), { $kind }
msg-holder-session-terminal = термінальний сеанс
msg-holder-session-agent = сеанс агента
msg-holder-restart-dry-run =
    { $count ->
        [one] перевірка пройшла: { $count } сеанс збережеться, коли утримувач сеансів перейде з { $before } на { $after }
       *[other] перевірка пройшла: сеанси ({ $count }) збережуться, коли утримувач сеансів перейде з { $before } на { $after }
    }
msg-holder-restart-dry-run-failed =
    { $count ->
        [0] перевірка не пройшла; holder restart --force не завершить жодного сеансу
        [one] перевірка не пройшла; holder restart --force завершить { $count } сеанс:
       *[other] перевірка не пройшла; holder restart --force завершить сеанси ({ $count }):
    }
msg-holder-old-runs = старий утримувач сеансів і далі працює з усіма сеансами. Щоб завершити сеанси та запустити новий утримувач, виконайте: lptr holder restart --force
warn-install-holder-socket-kept = попередження: юніт сокета утримувача сеансів зберігає старий текст, бо утримувач працює; сеанси залишаються. Новий текст застосує встановлення після завершення утримувача. Щоб зараз завершити утримувач і його сеанси, виконайте: lptr service install --force
warn-install-holder-check = попередження: утримувач сеансів зберігає попередню збірку, бо його перевірка не пройшла; сеанси залишаються. Щоб завершити їх і запустити нову збірку, виконайте: lptr holder restart --force
error-restart-unsupported = утримувач сеансів точки має версію, яку не можна перезапустити без зупинки
error-state-version = новий виконуваний файл не може прочитати збережений стан активного утримувача сеансів
error-restart-failed = перезапуск утримувача сеансів не пройшов до запуску нового виконуваного файла. Етап вказано в журналі утримувача сеансів на точці.
error-restart-running = триває інший перезапуск утримувача сеансів. Спробуйте знову після його завершення.
error-restart-input-stalled = програма в сеансі не читала вхід протягом 5 секунд, тому утримувач сеансів не перезапустився
error-sessions-open = в утримувачі сеансів є відкриті сеанси, і зупинка завершить їх. Покажіть їх за допомогою --dry-run або завершіть за допомогою --force.
error-service-holder-lock = утримувач сеансів цієї точки все ще працює через 5 секунд після зупинки служби. Завершіть утримувач і запустіть команду знову.
error-service-socket-path = шлях сокета утримувача { $path } довший за 107 байтів. Використайте коротший каталог даних.

# -- The agent commands --
msg-agent-help = Реєструйте агентів для роботи з кодом на точці та читайте їхній стан.
msg-agent-list-help = Показати агентів точки та їхню доступність.
msg-agent-show-help = Показати одного агента точки, його поля та доступність.
msg-agent-add-help = Додати агента до реєстру точки.
msg-agent-set-help = Змінити поля одного агента точки. Ідентифікатор і тип ніколи не змінюються.
msg-agent-remove-help = Видалити одного агента з реєстру точки.
msg-agent-point-help = Точка (префікс або повний ідентифікатор пристрою). Без неї команда використовує LPTR_POINT, точку за замовчуванням або цю точку.
msg-agent-id-help = Ідентифікатор агента: від 1 до 64 малих літер, цифр і дефісів, без дефіса на обох кінцях.
msg-agent-type-help = Тип агента: codex, claude, pi, opencode або custom.
msg-agent-name-help = Відображуване ім'я: від 1 до 64 символів. Два агенти однієї точки не можуть мати однакове ім'я без урахування регістру.
msg-agent-exec-help = Абсолютний шлях до виконуваного файлу. Агенту custom він потрібен.
msg-agent-arg-help = Один аргумент запуску. Повторіть параметр для кожного аргументу в потрібному порядку.
msg-agent-env-help = Одна змінна середовища запуску у формі KEY=VALUE. Повторіть параметр для кожної змінної.
msg-agent-no-args-help = Видалити всі аргументи запуску.
msg-agent-no-env-help = Видалити всі змінні середовища.
msg-agent-json-help = Вивести результат як JSON.
msg-agent-network-help = Відкрити сеанс лише через цю мережу: local або мережу з указаним іменем профілю.
msg-agent-codex-home-help = Домашня тека Codex (тип codex).
msg-agent-profile-help = Профіль Codex (тип codex).
msg-agent-config-dir-help = Тека конфігурації Claude Code (тип claude).
msg-agent-permission-mode-help = Режим дозволів Claude Code: default, acceptEdits, plan, auto або dontAsk (тип claude).
msg-agent-agent-dir-help = Тека агента Pi (тип pi).
msg-agent-session-dir-help = Тека сеансу Pi (тип pi).
msg-agent-provider-help = Постачальник Pi (тип pi).
msg-agent-pi-model-help = Шаблон моделі Pi, щонайбільше 256 байтів. Він потрібен постачальнику (тип pi).
msg-agent-thinking-help = Рівень міркування Pi: default, off, minimal, low, medium, high, xhigh або max (тип pi).
msg-agent-config-file-help = Файл конфігурації OpenCode (тип opencode).
msg-agent-added = додано "{ $id }" ({ $type }, { $state })
msg-agent-changed = змінено: { $fields }
msg-agent-removed = видалено "{ $id }"
msg-agent-none = на цій точці не зареєстровано жодного агента; додайте агента за допомогою: lptr agent add
header-agent = АГЕНТ
header-agent-name = ІМ'Я
header-availability = ДОСТУПНІСТЬ
header-version = ВЕРСІЯ
label-agent-id = Ідентифікатор агента
label-executable = Виконуваний файл
label-agent-codex-home = Домашня тека Codex
label-agent-profile = Профіль
label-agent-config-dir = Тека конфігурації
label-agent-permission-mode = Режим дозволів
label-agent-agent-dir = Тека агента
label-agent-session-dir = Тека сеансу
label-agent-provider = Постачальник
label-agent-pi-model = Модель
label-agent-thinking = Міркування
label-agent-config-file = Файл конфігурації
label-arguments = Аргументи
label-environment = Середовище
label-availability = Доступність
error-agent-duplicate = агент з ідентифікатором "{ $id }" уже існує на цій точці
error-agent-duplicate-name = агент з ім'ям "{ $name }" уже існує на цій точці; два агенти не можуть мати однакове ім'я без урахування регістру
error-agent-unknown = немає агента з ідентифікатором "{ $id }"; відомі ідентифікатори: { $known }
error-agent-busy = агент "{ $id }" має запущені сеанси: { $sessions }; спочатку зупиніть їх
error-agent-unknown-type = тип агента "{ $type }" невідомий точці; оновіть lptr на цій точці
error-agent-invalid-params = параметр агента порушує своє правило: { $detail }
error-agent-registry-invalid = не вдалося розібрати реєстр агентів: { $detail }; виправте файл або перемістіть його
usage-agent-id = ідентифікатор агента "{ $id }" недійсний; використайте від 1 до 64 малих літер, цифр і дефісів, без дефіса на обох кінцях
usage-agent-custom-exec = агенту custom потрібен --exec <path>
usage-agent-exec-absolute = шлях --exec "{ $path }" не є абсолютним; укажіть повний шлях
usage-agent-foreign-field = тип { $type } не приймає --{ $flag }; його поля: { $flags }
usage-agent-select = "{ $value }" не є значенням --{ $flag }; використайте одне з цих значень: { $values }
usage-agent-env-form = "{ $value }" не має форми KEY=VALUE; KEY починається з літери або "_" і містить лише літери, цифри та "_"
usage-agent-env-repeat = ключ середовища { $key } указано двічі
usage-agent-set-no-field = для agent set потрібно вказати щонайменше одне поле для зміни
usage-agent-pi-model-needed = постачальнику Pi потрібна модель; укажіть --pi-model <pattern>
usage-agent-size = запис агента не вміщується в тіло одного кадру протоколу; використайте менше або коротші аргументи та значення середовища

# -- Agent sessions --
msg-agent-session-help = Запускати сеанси агентів точки, підключатися до них, переглядати та зупиняти їх.
msg-agent-session-new-help = Запустити сеанс агента в каталозі точки та підключитися до нього.
msg-agent-session-attach-help = Підключитися до сеансу агента точки. Сеанс у стані ended запуститься знову за формою відновлення свого типу.
msg-agent-session-list-help = Показати сеанси агентів точки.
msg-agent-session-show-help = Показати один сеанс агента точки з його процесом і клієнтами.
msg-agent-session-send-help = Записати запит у вхід сеансу агента, а потім надіслати Enter.
msg-agent-session-interrupt-help = Надіслати сеансу агента клавішу переривання типу агента.
msg-agent-session-stop-help = Зупинити сеанс агента точки та видалити його запис.
msg-agent-session-agent-help = Ідентифікатор агента.
msg-agent-session-cwd-help = Абсолютний каталог сеансу на точці.
msg-agent-session-branch-help = Існуюча гілка, на яку треба перейти перед запуском.
msg-agent-session-name-help = Ім'я сеансу: від 1 до 64 символів, без ':', '.', керуючих символів і початкового '-' чи '$'.
msg-agent-session-detached-help = Запустити сеанс і відразу повернутися без підключення.
msg-agent-session-selector-help = Сеанс: його ім'я або '$' та його ідентифікатор у лапках оболонки.
msg-agent-session-attach-selector-help = Сеанс: його ім'я; '$' та його ідентифікатор; або '@' та власний ідентифікатор сеансу з --agent.
msg-agent-session-all-help = Додати saved сеанси зі сховищ агентів на точці.
msg-agent-session-detach-keys-help = Послідовність клавіш від'єднання у форматі docker або none.
msg-agent-session-prompt-help = Запит із переведенням рядка вставляється. Запит, що починається з '-', пишіть після '--'. Наприклад: lptr agent session send task-1 -- "-v is a flag".
msg-agent-session-stdin-help = Прочитати весь запит із стандартного вводу та вставити його.
msg-agent-session-list-agent-help = Залишити лише сеанси цього агента.
msg-file-agent-help = Запустити сеанс агента в одній теці точки. Відсутній шлях або файл спричиняє помилку до створення сеансу.
msg-file-agent-directory-help = Тека на точці: [<point>:]<directory>. Посилання на теку розгортається.
header-branch = ГІЛКА
header-native = ВЛАСНИЙ
state-ended = ended
state-saved = saved
label-agent = Агент
label-branch = Гілка
label-duration = Тривалість
label-holder-session = Сеанс утримувача
label-native-id = Власний ідентифікатор
msg-agent-session-started = { $name }
msg-agent-session-sent =
    { $bytes ->
        [one] надіслано { $bytes } байт
        [few] надіслано { $bytes } байти
        [many] надіслано { $bytes } байтів
       *[other] надіслано { $bytes } байта
    }
msg-agent-session-interrupted = надіслано клавішу переривання
msg-agent-session-stopped-signal = агент завершився через сигнал { $signal }
msg-agent-session-stopped-code = агент самостійно завершився з кодом { $code }
msg-agent-session-stopped-running = сеанс закрито, а агент досі працює як процес { $pid }
msg-agent-session-stopped-ended = запис сеансу у стані ended видалено
msg-agent-session-resumed = сеанс { $name } знову запустився за формою відновлення свого типу
msg-agent-attach-hint = підключено до сеансу агента { $name }. Натисніть { $keys }, щоб від'єднатися.
msg-agent-attach-hint-off = підключено до сеансу агента { $name }. Клавішу від'єднання вимкнено.
msg-agent-session-detached = від'єднано від сеансу агента { $name }
msg-agent-session-ended-code = сеанс агента завершився: агент завершив роботу з кодом { $code }
msg-agent-session-ended-signal = сеанс агента завершився: агент завершився через сигнал { $signal }
msg-agent-session-ended-early = агент сеансу { $name } завершився до підключення; перевірте його статус завершення за допомогою: lptr agent session show { $args }
msg-agent-session-ended-early-resume = агент сеансу { $name } завершився до підключення; перевірте його статус завершення за допомогою: lptr agent session show { $args }; знову запустіть його за допомогою: lptr agent session attach { $args }
msg-agent-session-closed = сеанс агента { $name } зупинено
msg-agent-session-list-empty = на цільовій точці немає сеансів агентів; запустіть сеанс за допомогою: lptr agent session new
msg-agent-session-list-empty-here = на цій точці немає сеансів агентів; запустіть сеанс за допомогою: lptr agent session new
msg-agent-holder-needs-restart = утримувач сеансів цільової точки має іншу версію. Перезапустіть утримувач, щоб користуватися сеансами агентів.
msg-agent-holder-needs-restart-here = утримувач сеансів цієї точки має іншу версію. Перезапустіть утримувач, щоб користуватися сеансами агентів.
msg-agent-store-warning = не вдалося прочитати saved сеанси агента { $agent }: { $detail }
msg-agent-saved-left-out =
    { $count ->
        [one] у списку немає { $count } старішого saved сеансу агента { $agent }; підключіться до нього за допомогою: lptr agent session attach '@<native-id>' --agent { $agent }
        [few] у списку немає { $count } старіших saved сеансів агента { $agent }; підключіться до одного за допомогою: lptr agent session attach '@<native-id>' --agent { $agent }
        [many] у списку немає { $count } старіших saved сеансів агента { $agent }; підключіться до одного за допомогою: lptr agent session attach '@<native-id>' --agent { $agent }
       *[other] у списку немає { $count } старішого saved сеансу агента { $agent }; підключіться до одного за допомогою: lptr agent session attach '@<native-id>' --agent { $agent }
    }
error-agent-unavailable = виконуваний файл агента не запускається: { $detail }; перевірте його за допомогою: lptr agent show
error-agent-not-a-terminal = цій команді потрібен термінал на вводі та виводі. Використайте `agent session new -d`, щоб запустити сеанс без термінала.
error-agent-holder-version = утримувач сеансів цільової точки має версію без сеансів агентів. Перезапустіть утримувач, щоб запустити сеанс агента.
error-agent-holder-lost = утримувач сеансів цільової точки завершився, і його сеанси агентів також завершилися; запустіть сеанс у стані ended за допомогою: lptr agent session attach
error-agent-input-stalled = агент не приймав вводу 5 секунд; попередній ввід лишається в агенті
error-agent-session-ended = агент цього сеансу завершився; запустіть його знову за допомогою: lptr agent session attach
error-agent-no-resume-form = агент custom не має форми відновлення, тому його сеанс не можна запустити знову; запустіть новий за допомогою: lptr agent session new
error-agent-native-id-unknown = власний ідентифікатор цього сеансу невідомий, тому його не можна запустити знову; запустіть новий за допомогою: lptr agent session new
error-agent-not-a-git-tree = каталог сеансу не є робочим деревом git, тому --branch не застосовується
error-agent-tree-dirty = у каталозі сеансу є зміни відстежуваних файлів; виконайте commit або stash перед --branch
error-agent-branch-not-found = гілка не існує; доступні гілки: { $detail }
error-agent-checkout-failed = git checkout завершився помилкою: { $detail }
error-agent-checkout-timeout = git checkout перевищив обмеження в 60 секунд, і служба зупинила його. Каталог сеансу може бути між двома гілками; перевірте це за допомогою: git status
error-agent-branch-name = ім'я гілки, що починається з '-', не приймається
error-agent-git-unavailable = у шляху пошуку служби на цільовій точці немає git
error-agent-session-not-found = на цільовій точці немає сеансу агента з таким ім'ям або ідентифікатором. Для ідентифікатора напишіть '$' та ідентифікатор у лапках оболонки. Наприклад: '$3fa9c01b'.
error-agent-name-in-use = сеанс із таким ім'ям уже існує на цільовій точці; сеанси агентів і термінальні сеанси мають спільний простір імен
usage-agent-session-cwd-absolute = шлях --cwd "{ $path }" не є абсолютним; укажіть повний шлях на точці
usage-agent-session-native-agent = сеанс у формі @<native-id> потребує --agent <agent>
usage-agent-session-watch-point = agent session list --watch стежить лише за сеансами цієї точки. Запустіть команду без точки та без --network.
usage-agent-session-watch-all = agent session list --watch не стежить за saved сеансами сховищ агентів. Запустіть команду без --all.
usage-agent-session-prompt-both = передайте запит як аргумент або через --stdin, але не обома способами
usage-agent-session-prompt-none = передайте запит як аргумент або через --stdin
usage-agent-session-prompt-too-large = запит містить { $bytes } байтів; обмеження становить 1000000 байтів
service-unit-written = файл юніта записано: { $path }
service-unit-rewritten = файл юніта перезаписано: { $path }; служба перезапуститься з нового шляху
service-plist-rewritten = файл plist перезаписано: { $path }; служба перезапуститься з нового шляху
service-linger-refused = попередження: хост відмовив у фоновій роботі після виходу; служба зупинятиметься після останнього виходу, доки не буде виконано цю команду: loginctl enable-linger { $user }
service-uninstalled = файл юніта видалено: { $path }; каталог даних залишився
service-manager-started = { $name } увімкнено та запущено
service-manager-stopped = { $name } зупинено та вимкнено; служба не запуститься після перезавантаження
service-manager-restarted = { $name } перезапущено
service-manager-line = диспетчер служб: { $kind }, { $fields }
service-manager-unknown = диспетчер служб: невідомо ({ $reason })
service-manager-not-installed = не встановлено
service-manager-installed = встановлено
service-manager-enabled = увімкнено
service-manager-disabled = вимкнено
service-manager-pid = pid { $pid }
service-manager-restarts = перезапуски { $count }
service-manager-last-exit = останній код виходу { $code }
service-manager-last-signal = останній сигнал виходу { $signal }
service-binary-line = виконуваний файл: { $path }, версія на диску { $disk }, запущена версія { $running }
service-binary-missing-line = binary: файл { $path } відсутній, запущена збірка { $running }
service-value-unknown = невідомо
service-holder-line = holder: { $build }
msg-service-upgrade-help = Переведіть встановлену службу та її утримувач сеансів на збірку за шляхом із юніта. Усі сеанси збережуться.
msg-service-upgrade-json-help = Виведіть результат у форматі JSON.
msg-service-upgrade-not-installed = службу не встановлено; нічого не змінилося. Щоб встановити службу, виконайте: lptr service install
msg-service-upgrade-outside-manager = служба працює поза диспетчером служб; друга служба не запускається і нічого не змінилося
msg-service-upgrade-other-binary = юніт вказує на { $path }, що не є цією програмою; нічого не змінилося
msg-service-upgrade-current = збірка { $build } уже використовується; нічого не змінилося
msg-service-upgraded =
    { $count ->
        [one] служба перейшла з { $before } на { $after }; { $count } сеанс продовжує роботу
        [few] служба перейшла з { $before } на { $after }; { $count } сеанси продовжують роботу
        [many] служба перейшла з { $before } на { $after }; { $count } сеансів продовжують роботу
       *[other] служба перейшла з { $before } на { $after }; { $count } сеансу продовжує роботу
    }
error-service-socket-not-started = { $error }; запуск lptr-holder.socket після його зупинки теж не вдався: { $start }
error-service-upgrade-count-unknown = кількість сеансів невідома: { $cause }
error-service-upgrade-sessions-open =
    { $count ->
        [one] на цій точці відкрито { $count } сеанс, і це оновлення завершить його; нічого не змінилося
        [few] на цій точці відкрито { $count } сеанси, і це оновлення завершить їх; нічого не змінилося
        [many] на цій точці відкрито { $count } сеансів, і це оновлення завершить їх; нічого не змінилося
       *[other] на цій точці відкрито { $count } сеансу, і це оновлення завершить їх; нічого не змінилося
    }
service-count-doubt-other-process = відповів процес, який не є головним процесом юніта
service-count-doubt-no-credential = система не вказала процес для з'єднання зі службою
service-count-doubt-no-answer = служба не дала придатної відповіді
service-count-doubt-holder-lock = утримувач сеансів працює, але жодна служба не відповідає
service-count-doubt-holder-state = служба не може отримати список сеансів свого утримувача сеансів
msg-completions-help = Виведіть скрипт доповнення для оболонки. Після цього клавіша Tab доповнює команди, підкоманди та параметри lptr.
msg-completions-shell-help = Оболонка для скрипту.
msg-service-other-build-notice = notice: служба використовує збірку { $service }, а цей lptr використовує збірку { $client }. Щоб перевести службу на цю збірку, виконайте: lptr service upgrade
service-manual-setup = { $reason }; нижче наведено текст файлу юніта для ручного налаштування
error-service-no-runtime-dir = XDG_RUNTIME_DIR не встановлено; диспетчер служб користувача недоступний із цього сеансу
error-service-no-user-manager = на цьому хості немає диспетчера користувача systemd ({ $condition })
service-condition-no-systemctl = systemctl немає в PATH
service-condition-manager-state = systemctl --user is-system-running відповів "{ $state }"
error-service-foreground = служба працює поза диспетчером служб; спочатку зупиніть цю службу, а потім запустіть команду знову
error-service-not-installed = службу не встановлено; виконайте: lptr service install
error-service-manager-failed = { $tool } завершив роботу з кодом { $code }
error-service-manager-failed-detail = { $tool } завершив роботу з кодом { $code }: { $detail }
error-service-manager-unsupported = диспетчер служб цієї платформи ще не підтримується; виконайте: lptr service run
error-service-bootout-past-bound = через { $secs } секунд після launchctl bootout launchd усе ще утримує агента; launchd повідомляє стан { $state }
error-service-start-silent = служба не відповіла протягом { $secs } секунд після запуску; диспетчер служб повідомляє стан { $state }; перегляньте: lptr service status
error-service-sessions-open =
    { $count ->
        [one] на цій точці відкрито один сеанс, і ця команда завершить його; запустіть її знову з --force
       *[other] на цій точці є відкриті сеанси ({ $count }), і ця команда завершить їх; запустіть її знову з --force
    }
service-force-help = Завершити відкриті сеанси цієї точки (Linux).
service-force-help-reinstall = Завершити відкриті сеанси цієї точки, коли встановлення завершує утримувач сеансів (Linux).
service-help-example = Приклад: { $command }.
service-run-about = Запустити службу на передньому плані.
service-run-log-level-help = Рівень журналювання цього запуску: info, debug або trace. RUST_LOG має перевагу; ключ log_level у service.toml задає типове значення.
service-run-log-level-unknown = невідомий рівень журналювання "{ $value }"; використайте info, debug або trace
service-logs-about = Читати журнал служби із системного журналу.
service-logs-lines-help = Показати останні N рядків (типово 100).
service-logs-follow-help = Продовжувати читати нові рядки.
service-logs-since-help = Показати рядки після тривалості (10m, 2h, 1d) або позначки часу (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS).
service-logs-since-invalid = "{ $value }" не є тривалістю (<N>m, <N>h, <N>d) або позначкою часу (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS)
service-logs-json-help = Виводити один об'єкт JSON у кожному рядку.
error-service-sessions-unknown = кількість сеансів невідома: служба не надала її протягом { $secs } секунд або утримувач сеансів працює без служби; ця команда може завершити відкриті сеанси; запустіть її знову з --force
error-service-no-home = HOME не встановлено; тека юніта невідома
error-service-io-run-tool = не вдалося запустити { $tool }: { $error }
error-service-io-binary-path = не вдалося прочитати шлях до запущеного виконуваного файлу: { $error }
error-service-io-create-folder = не вдалося створити { $path }: { $error }
error-service-io-write-file = не вдалося записати { $path }: { $error }
error-service-io-remove-file = не вдалося видалити { $path }: { $error }
error-service-tool-missing = { $tool } немає в PATH; журнал служби читається за допомогою цього засобу
error-service-busy = служба не прийняла з'єднання. Перезапустіть її за допомогою: lptr service run

# The management of an EasyTier network
usage-network-duplicate-peer = URL вузла { $url } указано двічі
error-network-type-exists = ця точка вже має мережу типу { $type }. Точка може мати лише одну мережу цього типу.
error-network-type-unsupported = мережа { $name } є мережею Tailcat і не дає змоги встановити зв’язок. Встановіть зв’язок між точками через Local, Tailscale або EasyTier.
usage-network-relay = значення ретрансляції "{ $value }" не є ні "public", ні DNS-іменем
msg-network-add-tailcat-help = Додати мережу Tailcat. Вона не потребує облікового запису чи сервера керування.
msg-network-add-relay-help = Джерело ретрансляції: "public" для безкоштовних серверів ретрансляції Tailscale або DNS-ім’я вашого сервера ретрансляції. Типове значення — "public".
msg-network-tailcat-notice =
    notice: ця мережа використовує безкоштовні сервери ретрансляції Tailscale (tailcat.dev).
      Вони обмежують швидкість передавання даних і не гарантують доступності. Tailscale може припинити доступ у будь-який час.
      Сервер ретрансляції бачить ключі тунелю, мережеві адреси та час передавання даних ваших точок.
      Він не може читати ваші дані: LoopTier шифрує всі дані наскрізно.
      Власний сервер ретрансляції: lptr network set <name> --relay <host>
label-cause = Причина
label-tunnel-address = Адреса тунелю
label-relay = Ретрансляція
label-relay-region = Регіон ретрансляції
msg-network-state = "{ $name }": { $state }
msg-network-restarted = перезапущено "{ $name }" ({ $state })
msg-network-sessions-closed = закрито сеансів: { $count }
error-network-stopped = мережа "{ $name }" має стан stopped. Виконайте `lptr network up { $name }`, щоб запустити її.
msg-network-up-help = Запустити екземпляр мережевого профілю зі станом stopped.
msg-network-down-help = Зупинити екземпляр мережевого профілю та залишити його у стані stopped. Сеанси в цій мережі завершаться.
msg-network-reconnect-help = Перезапустити екземпляр мережевого профілю. Сеанси в цій мережі завершаться.
msg-network-add-peer-help = URL вузла для підключення. Повторіть параметр, щоб додати інші вузли. Без вузла цей профіль є першим вузлом мережі.
msg-network-set-help = Змінити поля мережевого профілю. Запущений екземпляр перезапуститься, а його сеанси завершаться.
msg-network-set-name-help = Нова відображувана назва профілю.
msg-network-set-secret-help = Прочитати новий секрет мережі зі stdin.
msg-network-set-peer-help = URL вузла в новому списку. Повторіть параметр, щоб додати інші вузли. Цей список замінить збережений список.
msg-network-set-address-help = Нова віртуальна адреса: "auto" або CIDR.
msg-network-remove-help = Вилучити мережевий профіль разом із його екземпляром, текою стану та записами маршрутів. Сеанси в цій мережі завершаться.
usage-network-set-no-field = Для network set потрібно вказати щонайменше одне поле: --name, --secret-stdin, --peer, --address або --hostname
msg-network-changed = змінено: { $fields }
msg-network-peer-url = Вузол: { $url }
msg-network-peer-status = Вузол: { $url } ({ $status })
msg-network-peer-cause = Вузол: { $url } ({ $status }: { $cause })
label-enabled = Увімкнено
header-path = ШЛЯХ

# The login and the management of a Tailscale network
label-login-url = URL для входу
label-control = Керування
label-health = Справність
label-control-server = Сервер керування
msg-network-login-help = Виконати вхід вузла в мережу Tailscale. Команда виведе URL для входу й чекатиме, поки вузол приєднається.
msg-network-logout-help = Виконати вихід вузла з мережі Tailscale. Сервер керування завершує строк дії ключа вузла. Сеанси в мережі завершаться.
msg-network-login-key-help = Прочитати ключ автентифікації зі stdin. Вузол приєднається без браузера.
msg-network-login-timeout-help = Найдовший час очікування в секундах. Типове значення — 0: без обмеження. Вхід триватиме після завершення цього часу.
msg-network-login-url = Увійдіть тут: { $url }
msg-network-login-state = "{ $name }": { $state }
msg-network-login-done = joined "{ $name }" ({ $state }): { $ips }
msg-network-login-joined = мережа "{ $name }" має стан joined; нічого не змінено. Щоб увійти знову, виконайте `lptr network logout { $name }`, а потім `lptr network login { $name }`.
msg-network-login-hint = Виконайте `lptr network login { $name }`, щоб увійти.
msg-network-logout-done = виконано вихід із "{ $name }" ({ $state })
msg-network-logout-key-stays = машина { $hostname } залишається на сервері керування з дійсним ключем. Адміністратор може вилучити її там.
msg-network-identity-changed = ідентичність вузла змінилася: сервер керування містить нову машину; стара машина залишається простроченою, доки адміністратор її не вилучить
error-login-failed = не вдалося виконати вхід: { $detail }
error-login-timeout = вхід не завершився протягом { $secs } секунд. Вхід триває. Виконайте `lptr network show { $name }`, щоб прочитати URL для входу.
error-logout-failed = не вдалося виконати вихід: { $detail }. Ключ вузла залишається дійсним на сервері керування.
error-needs-auth = мережа "{ $name }" має стан { $state }. Виконайте `lptr network login { $name }`, щоб увійти.
error-control-server-change = сервер керування мережі змінити не можна. Виконайте `lptr network logout`, а потім `lptr network login`, або виконайте `lptr network remove`, а потім `lptr network add`.
msg-network-set-hostname-help = Нове ім'я хоста вузла Tailscale. Вузол застосує його без перезапуску, а його сеанси не завершаться.
msg-network-set-relay-help = Нове джерело ретрансляції мережі Tailcat: "public" для безкоштовних серверів ретрансляції Tailscale або DNS-ім’я вашого сервера ретрансляції. Сервер тунелю перезапускається.
msg-network-relay-changed =
    warning: токен цієї мережі змінився. Точка, яка має лише старий токен, не має шляху Tailcat.
      Кожна зв’язана точка потребує того самого джерела ретрансляції. До того часу кожна точка відхиляє пропозицію іншої з причиною "relay_differs".
error-join-failed-relay-saved =
    не вдалося приєднатися: { $detail }. Нове джерело ретрансляції збережено, і наступний запуск використає його.
    { msg-network-relay-changed }
