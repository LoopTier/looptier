# Russian catalog for LoopTier CLI. Mirrors en/lptr.ftl key for key.

# -- Field labels --
label-point-id = ID точки
label-name = Имя
label-public-key = Публичный ключ
label-key-residency = Расположение ключа
label-can-control = Может управлять
label-can-be-controlled = Можно управлять
label-capabilities = Возможности
bool-yes = да
bool-no = нет
capabilities-none = нет
residency-software = программное обеспечение
residency-secure-enclave = Secure Enclave

# -- Error prefix --
error-prefix = ошибка

# -- Daemon and identity errors --
error-trust-store = ошибка хранилища доверия: { $detail }
error-lock-held = в этом каталоге данных уже работает другой экземпляр службы
error-io = { $context }: { $detail }
error-corrupt-identity = файл идентификации повреждён: { $path }: { $detail }
error-missing-key-with-trust = файл ключа отсутствует: { $path }. Файл доверия существует, поэтому служба не создаст новую идентификацию. Восстановите файл ключа или удалите файл доверия, чтобы начать заново.
error-loose-permissions = файл ключа { $path } имеет режим { $mode }; уберите доступ для группы и остальных. Выполните: chmod go= { $path }
error-loose-dir-permissions = каталог идентификации { $path } имеет режим { $mode }; уберите доступ для группы и остальных. Выполните: chmod go= { $path }
error-identity-exists = файл идентификации уже существует: { $path }
error-identity-v1 = идентификация имеет устаревший формат версии 1. Переместите эти три объекта в другое место, затем снова запустите службу: { $identity }, { $trust }, { $paths }. Сетевые профили останутся на месте. После перемещения снова установите связь между устройствами.
error-identity-signer-unavailable = файл идентификации { $path } указывает тип подписанта "{ $signer }". Для этой идентификации требуется программа, которая её создала. Служба не создаст новую идентификацию.

# -- Informational messages --
error-no-data-dir = не удаётся определить каталог данных
error-unexpected-reply = неожиданный ответ

# -- Discovery output --
header-point = ТОЧКА
header-address = АДРЕС
header-port = ПОРТ
msg-no-points-found = точки не найдены

# -- Ping output --
msg-ping-reply = ответ
msg-ping-timeout = тайм-аут
msg-ping-summary = отправлено зондов: { $sent }, получено: { $received }
msg-ping-rtt-label = rtt
msg-ping-no-answer = узел не ответил

# -- Paths output --
header-network = СЕТЬ
header-latency = ЗАДЕРЖКА
msg-no-paths = нет путей

# -- IPC errors --
error-no-link = связь с целевой точкой отсутствует. Сначала выполните `lptr control request <point>`.
error-prefix-empty = аргумент точки пуст
error-prefix-too-long = аргумент точки слишком длинный (символов: { $len }, максимум { $max })
error-prefix-too-short = префикс точки слишком короткий (символов: { $len }, минимум { $min })
error-prefix-not-base32 = аргумент точки содержит символы вне алфавита base32
error-already-pending = запрос на установление связи уже ожидает ответа
error-link-exists = связь с целевой точкой уже существует
error-peer-link-exists = { $peer } сообщает о существующей связи. Выполните `lptr grant revoke` на этой точке, затем отправьте запрос ещё раз.
error-cooldown-active = действует задержка: до следующей попытки осталось секунд: { $remaining }
error-request-not-found = запрос не найден: { $id }
error-wrong-state = запрос { $id } находится в состоянии { $state }, ожидалось { $expected }
error-wrong-pick = неверный выбор при проверке. Связь не установлена.
error-verification-timeout = истекло время окна проверки
error-peer-binding-mismatch = идентификация узла не соответствует цели
error-target-not-found = цель для "{ $prefix }" не найдена в результате обнаружения
error-version-mismatch = несовпадение версий: клиент v{ $client_v }, сервер v{ $server_v }. Перезапустите службу после обновления.
error-unknown-command = неизвестная команда "{ $cmd }". Возможно, служба имеет более старую версию. Перезапустите её после обновления.

# -- Transport errors --
error-transport = ошибка транспорта: { $detail }
error-transport-daemon-unavailable = служба DNS-SD недоступна: { $detail }
error-transport-registration-failed = регистрация DNS-SD не удалась: { $detail }
error-transport-browse-failed = обзор DNS-SD не удался: { $detail }
error-transport-all-unreachable = все адреса узла недоступны
error-transport-bind-failed = не удалось привязаться к порту { $port }: { $detail }
error-transport-bind-failed-no-port = не удалось выполнить привязку: { $detail }
error-transport-unknown-network = неизвестная сеть "{ $detail }"; доступна только "local"

# -- Link messages --
msg-overlay-peer-id = узел: { $peer }
msg-verification-emoji = { $emoji } - { $secs } с
header-status = СТАТУС
header-last-seen = ПОСЛЕДНИЙ РАЗ
msg-no-control-links = нет связей управления
msg-no-grants = нет разрешений на управление
msg-no-grant-requests = нет ожидающих запросов
status-online = в сети
status-offline = не в сети
msg-link-complete = связь с { $peer } установлена
msg-link-failed = не удалось установить связь: { $detail }
msg-point-removed = точка удалена
msg-point-removed-hint = чтобы снова связать точку, выполните `lptr control request <point>` или `lptr grant add <point>`
msg-pick-prompt = Выберите 1, 2 или 3:
msg-link-denied-or-failed = цель отклонила запрос, либо проверка не удалась
error-ping-connection-failed = не удалось подключиться к узлу

# -- Internal error codes --
error-internal = внутренняя ошибка: { $detail }
error-handshake = ошибка рукопожатия: { $detail }
error-invalid-params = недопустимые параметры команды
error-invalid-params-detail = недопустимые параметры команды: { $detail }

# -- Network output --
header-type = ТИП
header-state = СОСТОЯНИЕ
header-peer-name = ИМЯ
header-presence = ПРИСУТСТВИЕ
label-state = Состояние
label-type = Тип
label-interface-type = Тип интерфейса
label-interface-name = Имя интерфейса
label-local-ip = Локальный IP
label-discovery = Обнаружение
label-permission = Разрешение
label-settings-path = Настройки
label-ips = IP-адреса
label-tailnet = Tailnet
label-auth-state = Состояние аутентификации
label-virtual-ip = Виртуальный IP
label-hostname = Имя хоста
label-network-name = Имя сети
label-version = Версия
msg-network-peers-title = Узлы сети
msg-no-network-peers = нет узлов сети
msg-network-added = добавлено "{ $name }" ({ $state })
error-unknown-network-name = неизвестная сеть "{ $name }"; известные профили: { $known }
error-peers-local = команда `network peers` неприменима к сети local. Вместо неё используйте `point discover`.
error-secret-empty = секрет пуст; передайте его через стандартный ввод
error-duplicate-name = профиль с именем "{ $name }" уже существует
error-join-failed = не удалось присоединиться: { $detail }

# -- SAS emoji names (64 entries, protocol v1) --
emoji-00 = собака
emoji-01 = кошка
emoji-02 = лев
emoji-03 = лошадь
emoji-04 = единорог
emoji-05 = свинья
emoji-06 = слон
emoji-07 = кролик
emoji-08 = панда
emoji-09 = петух
emoji-10 = пингвин
emoji-11 = черепаха
emoji-12 = рыба
emoji-13 = осьминог
emoji-14 = бабочка
emoji-15 = цветок
emoji-16 = дерево
emoji-17 = кактус
emoji-18 = гриб
emoji-19 = глобус
emoji-20 = луна
emoji-21 = облако
emoji-22 = огонь
emoji-23 = банан
emoji-24 = яблоко
emoji-25 = клубника
emoji-26 = кукуруза
emoji-27 = пицца
emoji-28 = торт
emoji-29 = сердце
emoji-30 = улыбка
emoji-31 = робот
emoji-32 = шляпа
emoji-33 = очки
# Uses a different Russian word here so it does not repeat the word for key.
emoji-34 = гаечный ключ
emoji-35 = санта
emoji-36 = большой палец вверх
emoji-37 = зонт
emoji-38 = песочные часы
emoji-39 = часы
emoji-40 = подарок
emoji-41 = лампочка
emoji-42 = книга
emoji-43 = карандаш
emoji-44 = скрепка
emoji-45 = ножницы
emoji-46 = замок
emoji-47 = ключ
emoji-48 = молоток
emoji-49 = телефон
emoji-50 = флаг
emoji-51 = поезд
emoji-52 = велосипед
emoji-53 = самолет
emoji-54 = ракета
emoji-55 = кубок
emoji-56 = мяч
emoji-57 = гитара
emoji-58 = труба
emoji-59 = колокол
emoji-60 = якорь
emoji-61 = наушники
emoji-62 = папка
emoji-63 = булавка

# -- Status screen --
status-service-line = служба: { $state } (v{ $version }, время работы { $uptime } с)
status-links-line = связи управления: { $control }, разрешения на управление: { $grant }, в сети: { $online }
status-discovery-line = обнаружение: анонс { $adv }
service-status-stopped = служба: остановлена. Запустите: lptr service run
service-status-not-responding = служба: не отвечает
msg-wrong-pick = неверный выбор: связь не установлена
msg-request-ended = запрос { $id } { $state }

# -- Client connector errors --
error-no-service = служба не работает. Запустите её: lptr service run
error-service-no-reply =
    { $secs ->
        [one] служба не ответила за { $secs } секунду. Перезапустите её: lptr service run
        [few] служба не ответила за { $secs } секунды. Перезапустите её: lptr service run
       *[other] служба не ответила за { $secs } секунд. Перезапустите её: lptr service run
    }
error-lost-connection = соединение со службой потеряно
error-protocol = ошибка протокола: { $detail }
error-invalid-pick-number = недопустимый номер выбора

error-wire-responder-exited = обработчик связи завершился раньше, чем закончился обмен
error-expected-input = ожидалось сообщение с выбором
msg-link-cancelled = запрос на установление связи отменён
msg-link-cancelled-by-requester = инициатор отменил запрос на установление связи

error-peer-rejected = узел отклонил соединение. Возможно, узел удалил это устройство. Выполните `lptr point remove <point>` и отправьте новый `lptr control request`.
error-dial-failed = не удалось подключиться: { $detail }
error-dial-walk-timeout =
    { $secs ->
        [one] ни один кандидат не ответил за { $secs } секунду
        [few] ни один кандидат не ответил за { $secs } секунды
       *[other] ни один кандидат не ответил за { $secs } секунд
    }
error-peer-version =
    { $upgrade ->
        [self] узел использует версию протокола { $theirs }, а эта точка использует версию протокола { $ours }. Обновите lptr на этой точке.
       *[peer] узел использует версию протокола { $theirs }, а эта точка использует версию протокола { $ours }. Обновите lptr на узле.
    }
# -- Link and grant output --
header-link = СВЯЗЬ
header-kind = ТИП
header-request-id = ID
header-remaining = ОСТАЛОСЬ
header-since = С МОМЕНТА
header-granted = ПРЕДОСТАВЛЕНО
header-processes = ПРОЦЕССЫ
link-none = -
link-control = управление
link-grant = разрешение
link-both = обе
kind-control = управление
kind-grant = разрешение
error-no-grant = для этой точки нет разрешения на управление
error-no-provider = целевая точка не предоставляет функцию { $capability }
msg-grant-exists = { $peer } уже управляет этой точкой
msg-grant-complete = теперь { $peer } может управлять этой точкой
msg-grant-revoked = разрешение на управление для { $peer } ({ $name }) удалено
msg-grant-revoke-counts = сеансов закрыто: { $sessions }, процессов завершено: { $processes }
label-granted = Предоставлено
label-status = Состояние
label-address = Адрес
label-network = Сеть
label-processes = Процессы
status-requests-line = ожидающих запросов: { $pending }
status-sessions-line = сеансов: { $sessions }
status-processes-line = процессов: { $processes }

# -- Removed commands --
usage-removed-use-control = эта команда удалена. Вместо неё используйте `control`.
usage-removed-use-grant = эта команда удалена. Вместо неё используйте `grant`.
usage-point-list-removed = команда `point list` удалена. Используйте `control list`, `grant list` или `point discover`.

msg-discovery-no-point = поблизости нет точек
msg-discovery-points-nearby = точек поблизости: { $count }

# -- The terminal command --
error-cwd-missing = рабочий каталог не существует на целевой точке
error-cwd-unreadable = целевая точка не может прочитать этот рабочий каталог
error-spawn-failed = целевая точка не смогла запустить команду
error-session-lost = соединение с целевой точкой завершилось
error-exec-no-words = после `--` нет команды
error-service-stopped-mid-stream = служба остановилась во время выполнения команды
msg-exec-ended-by-signal = команда завершилась сигналом { $number } ({ $name })
msg-exec-stopped = команда остановилась

# -- Terminal sessions --
header-shell = ОБОЛОЧКА
header-directory = КАТАЛОГ
header-created = СОЗДАН
header-attached = ПОДКЛЮЧЕНО
msg-terminal-list-empty = на целевой точке не запущено ни одного сеанса терминала
msg-terminal-holder-needs-restart = процесс-владелец сеансов на целевой точке запущен в другой версии. Перезапустите его, чтобы использовать сеансы терминала.
error-session-not-found = на целевой точке не запущен сеанс терминала с таким именем или ID. Для ID заключите '$' и ID в кавычки командной оболочки, например '$3fa9c01b'.
error-result-not-found = на целевой точке нет ожидающего результата для этого идентификатора. Результат можно прочитать только один раз; он исчезает вместе со своим сеансом терминала.
error-result-restarted = чтение результата завершилось из-за перезапуска процесса-владельца сеансов на целевой точке. Чтобы прочитать результат, снова выполните команду.
error-name-in-use = на целевой точке уже запущен сеанс терминала с таким именем
error-shell-invalid = оболочка не существует на целевой точке или не может быть запущена
error-pty-unavailable = целевая точка не смогла открыть терминальное устройство
error-resource-exhausted = целевая точка не может выделить процесс или файловый дескриптор для сеанса
error-size-too-large = размер терминала вне допустимого диапазона: от 1 до 10000 строк и столбцов, а объём ячеек — не более 16 MiB
error-holder-version = процесс-владелец сеансов на целевой точке запущен в другой версии. Перезапустите его, чтобы использовать сеансы терминала.
error-holder-lost = процесс-владелец сеансов на целевой точке завершился, и его сеансы терминала исчезли
error-holder-lock = процесс-владелец сеансов точки всё ещё удерживает блокировку через 5 секунд после остановки. Его процессы могут продолжать работу; повторите остановку позже.
error-holder-unavailable = процесс-владелец сеансов на целевой точке не запустился. Причина указана в журнале службы на целевой точке.
error-control-client = клиент управления не отправляет клавиши
error-not-a-terminal = этой команде нужен терминал на входе и выходе. Используйте `terminal new -d`, чтобы запустить сеанс без терминала.
error-detach-keys-invalid = последовательность клавиш отключения «{ $keys }» недопустима. Используйте список клавиш через запятую, например ctrl-\,d, или значение none.
error-config-invalid = файл конфигурации { $path } содержит недопустимое значение для { $key }
msg-attach-hint = выполнено подключение к сеансу терминала { $name }. Нажмите { $keys }, чтобы отключиться.
msg-attach-hint-off = выполнено подключение к сеансу терминала { $name }. Клавиша отключения выключена.
msg-detach-pending = клавиша отключения: завершите { $keys } или нажмите другую клавишу, чтобы отправить обе
msg-detached = выполнено отключение от сеанса терминала { $name }
msg-session-ended-code = сеанс терминала завершился: его оболочка завершилась с кодом { $code }
msg-session-ended-signal = сеанс терминала завершился: его оболочка завершилась по сигналу { $signal }
msg-session-stopped = сеанс терминала { $name } остановлен
msg-session-ended-still-running = сеанс терминала завершился, но его оболочка продолжает работать как процесс { $pid }
label-session-id = ID сеанса терминала
label-shell = Оболочка
label-created = Создан
label-attached = Подключено
label-creator = Создатель
label-client = Клиент
kind-interactive = интерактивный

# -- The process table --
header-id = ID
header-controller = УПРАВЛЯЮЩАЯ ТОЧКА
header-started = ЗАПУЩЕН
header-command = КОМАНДА
msg-no-processes = нет процессов
error-process-not-found = ни один процесс этой службы не имеет такого ID
state-starting = запускается
state-running = работает
state-ending = завершается
kind-terminal = терминал
kind-agent = агент
label-process-id = ID процесса
label-controller = Управляющая точка
label-started = Запущен
label-command = Команда
label-directory = Каталог
label-pid = PID
msg-process-stopped = процесс { $id } завершился по сигналу { $number } ({ $name })
msg-process-exited = процесс { $id } завершился самостоятельно с кодом { $code }
msg-process-still-running = сеанс терминала { $id } завершился, но его оболочка продолжает работать как процесс { $pid }
label-session = Сеанс терминала

## The default Point and the network flag (English until the translation lands)
error-config-read = не удаётся прочитать файл конфигурации { $path }: { $detail }
error-config-syntax = файл конфигурации { $path } не является допустимым документом TOML. Исправьте или удалите файл.
error-config-write = не удаётся записать файл конфигурации { $path }: { $detail }
error-no-config-dir = не удаётся определить каталог конфигурации. Укажите каталог в LPTR_CONFIG_DIR.
error-no-default-point = точка не указана, LPTR_POINT не задана, и точка по умолчанию не задана. Укажите точку или задайте точку по умолчанию с помощью `lptr point use <point>`.
error-no-path-on-network = нет пути к точке в сети { $network }. Сети, в которых есть путь: { $available }
error-point-ambiguous = "{ $prefix }" соответствует нескольким точкам: { $matches }. Укажите больше символов ID устройства.
error-point-source-config = использована точка по умолчанию из { $path }. Выполните `lptr point use <point>`, чтобы задать другую точку по умолчанию, или `lptr point use --clear`.
error-point-source-env = точка "{ $value }" взята из переменной LPTR_POINT. Измените переменную или удалите её из окружения.
error-point-unknown = ни одна точка под управлением этой точки не соответствует "{ $prefix }". Выполните `lptr control list`, чтобы увидеть список.
error-session-on-other-network = сеанс с точкой работает через сеть { $network }, и в нём открыт поток. Сначала завершите этот поток или не указывайте --network.
header-active = АКТИВЕН
state-draining = закрывается
msg-default-point-cleared = настройка точки по умолчанию { $name } ({ $short }) удалена. Теперь точка по умолчанию не задана.
msg-default-point-none = точка по умолчанию не задана
msg-default-point-none-set = точка по умолчанию не была задана
msg-default-point-removed = удалённая точка была точкой по умолчанию. Теперь точка по умолчанию не задана.
msg-default-point-set = точкой по умолчанию теперь является { $name } ({ $short })
msg-default-point-show = точка по умолчанию: { $name } ({ $short }), источник: { $source }
msg-default-point-show-env = точка по умолчанию: { $value }, источник: { $source }
msg-point-from-config = точка: { $name } ({ $short })
msg-point-from-env = точка: { $value } (LPTR_POINT)

# Remote files
error-file-exists = { $path } уже существует
error-file-hash-mismatch = SHA-256 для { $path } различается на двух концах
error-file-io = операция с файлом не удалась в { $path } (ошибка { $errno })
error-file-name-invalid = имя недопустимо на целевой точке: { $path }
error-file-no-space = диск заполнен (ENOSPC) в { $path }
error-file-not-a-file = { $path } не является файлом
error-file-not-a-folder = { $path } не является папкой
error-file-not-empty = папка { $path } не пуста
error-file-not-found = { $path } не существует на целевой точке
error-file-permission-denied = доступ запрещён: { $path }
error-file-protected-folder = macOS защищает { $path }. На целевой точке разрешите LoopTier в разделе Системные настройки > Конфиденциальность и безопасность > Файлы и папки
error-file-special = { $path } — это FIFO, устройство или сокет
error-file-target-silent = целевая точка ничего не отправляла 10 секунд, поэтому команда остановлена
header-modified = ИЗМЕНЁН
header-size = РАЗМЕР
kind-file = файл
kind-folder = папка
kind-link = ссылка
kind-other = другое
label-children = Элементы
label-kind = Тип
label-mode = Режим
label-modified = Изменён
label-path = Путь
label-size = Размер
label-target = Цель ссылки
msg-file-moved = { $from } перемещён в { $to }
msg-file-plan-more = и ещё путей: { $count }
msg-file-plan-move = переместит { $path }
msg-file-plan-remove = удалит { $path }
msg-file-progress = { $bytes } байт, { $rate } байт/с, { $secs } с
msg-file-removed = { $path } удалён: всего путей — { $count }
msg-file-rm-stopped = удаление { $path } остановлено: удалено путей — { $count }, остальное остаётся
msg-file-rm-stopped-no-count = удаление остановлено. Целевая точка не прислала число за 5 секунд.
msg-file-tree-skipped = { $status } { $rel }: { $reason }
usage-file-json-stdout = --json не работает, если локальный файл задан как -. Уберите --json или укажите локальный файл.
usage-file-mv-cross-point = file mv работает на одной точке. Источник и цель указывают на две точки.
usage-file-mv-empty-path = file mv требует путь с обеих сторон. Пустой путь не указывает на файл. Чтобы указать домашнюю папку, напишите ~.
usage-file-recursive-stdin = - (stdin) не работает с --recursive. Укажите локальную папку.
usage-file-recursive-stdout = - (stdout) не работает с --recursive. Укажите локальную папку.
usage-file-rm-empty-path = file rm требует путь. Пустой путь не указывает на файл. Чтобы указать домашнюю папку, напишите ~.

# Clipboard
error-clipboard-busy = буфер обмена точки занят; выполните команду снова
error-clipboard-empty = буфер обмена точки пуст
error-clipboard-empty-text = текст пуст; очистка буфера обмена не является командой
error-clipboard-hash-mismatch = элемент буфера обмена изменился в пути, его хеш не совпадает; выполните команду снова
error-clipboard-image-only = в буфере обмена точки есть изображение и нет текста; сохраните изображение с помощью --image <path>
error-clipboard-image-stdout-json = --json и --image - оба пишут в стандартный вывод; укажите для --image путь к файлу
error-clipboard-no-data-control = графический сеанс точки не даёт службе доступ к буферу обмена; сеанс GNOME не предлагает протокол data-control
error-clipboard-no-display = у точки нет графического сеанса, поэтому нет буфера обмена; войдите в сеанс рабочего стола на точке
error-clipboard-no-text = укажите текст, --stdin или --file <path>
error-clipboard-not-png = изображение не является файлом PNG; буфер обмена принимает только изображения PNG
error-clipboard-not-text = текст не является допустимым UTF-8; буфер обмена принимает только текст UTF-8
error-clipboard-pasteboard-denied = macOS отказала в чтении pasteboard; разрешите службу в настройке «Вставка из других приложений»
error-clipboard-text-and-input = при --stdin или --file укажите только точку
error-clipboard-watch-image-folder = при --watch опция --image принимает папку, а не -
msg-clipboard-progress = { $bytes } байт, { $rate } байт/с, { $secs } с
msg-clipboard-watch-busy = изменение пропущено: буфер обмена точки оставался занят
msg-clipboard-watch-item = seq { $seq } от { $origin }: { $type }, { $size } байт
msg-clipboard-watch-mixed = seq { $seq } от { $origin }: текст, { $text } байт, и изображение, { $image } байт
msg-clipboard-watch-skipped = seq { $seq } от { $origin }: скрытый или временный элемент пропущен; --include-concealed показывает его

# The service commands and the watch form
error-service-older = служба работает в более старой версии, чем эта командная строка. Перезапустите её после обновления.
header-change = ИЗМЕНЕНИЕ
kind-change-added = добавлено
kind-change-updated = обновлено
kind-change-removed = удалено
error-watch-lagged = наблюдение не успело за изменениями службы. Запустите его снова, чтобы получить свежее состояние.
error-terminal-list-watch-point = terminal list --watch отслеживает только сеансы этой точки. Запустите команду без точки и без --network.
msg-terminal-holder-running = процесс-владелец сеансов этой точки работает
msg-terminal-holder-absent = на этой точке не работает процесс-владелец сеансов
msg-terminal-list-empty-here = на этой точке не запущено ни одного сеанса терминала
msg-terminal-holder-needs-restart-here = процесс-владелец сеансов этой точки запущен в другой версии. Перезапустите его, чтобы использовать его сеансы терминала.
msg-terminal-list-watch-help = показывает состояние, затем каждое изменение до остановки команды. Наблюдение отслеживает только эту точку: LPTR_POINT и точка по умолчанию не применяются.

# -- The session holder --
msg-holder-help = Перезапустите или остановите процесс-владелец сеансов точки.
msg-holder-restart-help = Без остановки перенесите процесс-владелец сеансов точки на установленный исполняемый файл. Каждый сеанс сохранит оболочку, экран и буфер прокрутки.
msg-holder-restart-force-help = Если проверка завершится сбоем, остановите старый процесс-владелец сеансов и завершите его сеансы. Следующий запрос запустит новый процесс.
msg-holder-restart-dry-run-help = Выполните только проверки перезапуска и ничего не изменяйте.
msg-holder-stop-help = Остановите процесс-владелец сеансов точки и завершите каждый его сеанс терминала и сеанс агента.
msg-holder-stop-force-help = Завершите открытые сеансы вместе с процессом-владельцем сеансов.
msg-holder-stop-dry-run-help = Покажите сеансы, которые завершит остановка, и ничего не останавливайте.
msg-holder-restarted =
    { $count ->
        [one] процесс-владелец сеансов без остановки перешёл с { $before } на { $after } с { $count } сеансом за { $millis } мс
       *[other] процесс-владелец сеансов без остановки перешёл с { $before } на { $after }; сохранены сеансы: { $count }; время: { $millis } мс
    }
msg-holder-restart-forced =
    { $count ->
        [one] проверка завершилась сбоем, поэтому старый процесс-владелец сеансов остановился и завершился { $count } сеанс; новый процесс обслуживает точку
       *[other] проверка завершилась сбоем, поэтому старый процесс-владелец сеансов остановился; завершены сеансы: { $count }; новый процесс обслуживает точку
    }
msg-holder-none = на точке не работает процесс-владелец сеансов
msg-holder-stopped =
    { $count ->
        [one] процесс-владелец сеансов остановился, и завершился { $count } сеанс
       *[other] процесс-владелец сеансов остановился; завершены сеансы: { $count }
    }
msg-holder-stop-dry-run =
    { $count ->
        [0] остановка не завершит ни одного сеанса
        [one] остановка завершит { $count } сеанс:
       *[other] остановка завершит сеансы ({ $count }):
    }
msg-holder-session = { $name } (${ $id }), { $kind }
msg-holder-session-terminal = сеанс терминала
msg-holder-session-agent = сеанс агента
msg-holder-restart-dry-run =
    { $count ->
        [one] проверка пройдена: { $count } сеанс сохранится при переходе процесса-владельца сеансов с { $before } на { $after }
       *[other] проверка пройдена: при переходе процесса-владельца сеансов с { $before } на { $after } сохранятся сеансы ({ $count })
    }
msg-holder-restart-dry-run-failed =
    { $count ->
        [0] проверка завершилась сбоем; holder restart --force не завершит ни одного сеанса
        [one] проверка завершилась сбоем; holder restart --force завершит { $count } сеанс:
       *[other] проверка завершилась сбоем; holder restart --force завершит сеансы ({ $count }):
    }
msg-holder-old-runs = старый процесс-владелец сеансов продолжает работать со всеми сеансами. Чтобы завершить сеансы и запустить новый процесс, выполните: lptr holder restart --force
warn-install-holder-socket-kept = предупреждение: сокет-юнит процесса-владельца сеансов сохраняет старый текст, поскольку процесс работает; сеансы сохраняются. Новый текст будет применён при установке после завершения процесса. Чтобы сейчас завершить процесс и его сеансы, выполните: lptr service install --force
warn-install-holder-check = предупреждение: процесс-владелец сеансов сохраняет предыдущую сборку, поскольку его проверка завершилась сбоем; сеансы сохраняются. Чтобы завершить их и запустить новую сборку, выполните: lptr holder restart --force
error-restart-unsupported = процесс-владелец сеансов точки работает в версии, которую нельзя перезапустить без остановки
error-state-version = новый исполняемый файл не может прочитать сохранённое состояние работающего процесса-владельца сеансов
error-restart-failed = перезапуск процесса-владельца сеансов завершился сбоем до запуска нового исполняемого файла. Журнал этого процесса на точке указывает этап.
error-restart-running = выполняется другой перезапуск процесса-владельца сеансов. Повторите попытку после его завершения.
error-restart-input-stalled = программа в сеансе не читала ввод 5 секунд, поэтому процесс-владелец сеансов не перезапустился
error-sessions-open = в процессе-владельце сеансов открыты сеансы, и остановка завершит их. Покажите их с --dry-run или завершите с --force.
error-service-holder-lock = процесс-владелец сеансов этой точки продолжает работать через 5 секунд после остановки службы. Завершите процесс и снова выполните команду.
error-service-socket-path = путь сокета процесса-владельца сеансов { $path } длиннее 107 байт. Используйте более короткий каталог данных.

# -- The agent commands --
msg-agent-help = Регистрируйте агентов для работы с кодом на точке и просматривайте их состояние.
msg-agent-list-help = Покажите агентов точки и их доступность.
msg-agent-show-help = Покажите одного агента точки, его поля и доступность.
msg-agent-add-help = Добавьте агента в реестр точки.
msg-agent-set-help = Измените поля одного агента точки. ID и тип никогда не меняются.
msg-agent-remove-help = Удалите одного агента из реестра точки.
msg-agent-point-help = Точка (префикс или полный ID устройства). Без неё команда использует LPTR_POINT, точку по умолчанию или эту точку.
msg-agent-id-help = ID агента: от 1 до 64 строчных букв, цифр и дефисов, без дефиса на обоих концах.
msg-agent-type-help = Тип агента: codex, claude, pi, opencode или custom.
msg-agent-name-help = Отображаемое имя: от 1 до 64 символов. Имена двух агентов одной точки не могут совпадать без учёта регистра.
msg-agent-exec-help = Абсолютный путь к исполняемому файлу. Для агента custom он обязателен.
msg-agent-arg-help = Один аргумент запуска. Повторите параметр для каждого аргумента в нужном порядке.
msg-agent-env-help = Одна переменная окружения для запуска в виде KEY=VALUE. Повторите параметр для каждой переменной.
msg-agent-no-args-help = Удалите все аргументы запуска.
msg-agent-no-env-help = Удалите все переменные окружения.
msg-agent-json-help = Выведите результат в формате JSON.
msg-agent-network-help = Откройте сеанс только через эту сеть: local или сеть с указанным именем профиля.
msg-agent-codex-home-help = Домашний каталог Codex (тип codex).
msg-agent-profile-help = Профиль Codex (тип codex).
msg-agent-config-dir-help = Каталог конфигурации Claude Code (тип claude).
msg-agent-permission-mode-help = Режим разрешений Claude Code: default, acceptEdits, plan, auto или dontAsk (тип claude).
msg-agent-agent-dir-help = Каталог агента Pi (тип pi).
msg-agent-session-dir-help = Каталог сеанса Pi (тип pi).
msg-agent-provider-help = Поставщик Pi (тип pi).
msg-agent-pi-model-help = Шаблон модели Pi, не более 256 байт. Он требуется поставщику (тип pi).
msg-agent-thinking-help = Уровень рассуждения Pi: default, off, minimal, low, medium, high, xhigh или max (тип pi).
msg-agent-config-file-help = Файл конфигурации OpenCode (тип opencode).
msg-agent-added = добавлен "{ $id }" ({ $type }, { $state })
msg-agent-changed = изменено: { $fields }
msg-agent-removed = удалён "{ $id }"
msg-agent-none = на этой точке не зарегистрировано ни одного агента; добавьте агента с помощью: lptr agent add
header-agent = АГЕНТ
header-agent-name = ИМЯ
header-availability = ДОСТУПНОСТЬ
header-version = ВЕРСИЯ
label-agent-id = ID агента
label-executable = Исполняемый файл
label-agent-codex-home = Домашний каталог Codex
label-agent-profile = Профиль
label-agent-config-dir = Каталог конфигурации
label-agent-permission-mode = Режим разрешений
label-agent-agent-dir = Каталог агента
label-agent-session-dir = Каталог сеанса
label-agent-provider = Поставщик
label-agent-pi-model = Модель
label-agent-thinking = Рассуждение
label-agent-config-file = Файл конфигурации
label-arguments = Аргументы
label-environment = Окружение
label-availability = Доступность
error-agent-duplicate = агент с ID "{ $id }" уже существует на этой точке
error-agent-duplicate-name = агент с именем "{ $name }" уже существует на этой точке; имена двух агентов не могут совпадать без учёта регистра
error-agent-unknown = нет агента с ID "{ $id }"; известные ID: { $known }
error-agent-busy = у агента "{ $id }" есть запущенные сеансы: { $sessions }; сначала остановите их
error-agent-unknown-type = тип агента "{ $type }" неизвестен точке; обновите lptr на этой точке
error-agent-invalid-params = параметр агента нарушает своё правило: { $detail }
error-agent-registry-invalid = не удалось разобрать реестр агентов: { $detail }; исправьте файл или переместите его
usage-agent-id = недопустимый ID агента "{ $id }"; используйте от 1 до 64 строчных букв, цифр и дефисов, без дефиса на обоих концах
usage-agent-custom-exec = для агента custom требуется --exec <path>
usage-agent-exec-absolute = путь --exec "{ $path }" не является абсолютным; укажите полный путь
usage-agent-foreign-field = тип { $type } не принимает --{ $flag }; его поля: { $flags }
usage-agent-select = "{ $value }" не является значением --{ $flag }; используйте одно из значений: { $values }
usage-agent-env-form = "{ $value }" не соответствует форме KEY=VALUE; KEY начинается с буквы или "_" и содержит только буквы, цифры и "_"
usage-agent-env-repeat = ключ окружения { $key } указан дважды
usage-agent-set-no-field = для agent set требуется хотя бы одно изменяемое поле
usage-agent-pi-model-needed = поставщику Pi требуется модель; укажите --pi-model <pattern>
usage-agent-size = запись агента не помещается в тело одного кадра протокола; используйте меньше аргументов и значений окружения или сократите их

# -- Agent sessions --
msg-agent-session-help = Запускайте, подключайте, показывайте и останавливайте сеансы агентов точки.
msg-agent-session-new-help = Запустите сеанс агента в каталоге точки и подключитесь к нему.
msg-agent-session-attach-help = Подключитесь к сеансу агента точки. Сеанс в состоянии ended запустится снова с формой возобновления своего типа.
msg-agent-session-list-help = Покажите сеансы агентов точки.
msg-agent-session-show-help = Покажите один сеанс агента точки, его процесс и клиентов.
msg-agent-session-send-help = Запишите запрос на вход сеанса агента, а затем отправьте Enter.
msg-agent-session-interrupt-help = Отправьте клавишу прерывания типа агента в сеанс агента.
msg-agent-session-stop-help = Остановите сеанс агента точки и удалите его запись.
msg-agent-session-agent-help = ID агента.
msg-agent-session-cwd-help = Абсолютный путь к каталогу сеанса на точке.
msg-agent-session-branch-help = Существующая ветка для checkout перед запуском.
msg-agent-session-name-help = Имя сеанса: от 1 до 64 символов, без ':', '.', управляющего символа и начального '-' или '$'.
msg-agent-session-detached-help = Запустите сеанс и сразу вернитесь без подключения к нему.
msg-agent-session-selector-help = Сеанс: его имя либо '$' и его ID в кавычках командной оболочки.
msg-agent-session-attach-selector-help = Сеанс: его имя, '$' и его ID либо '@' и собственный ID сеанса с --agent.
msg-agent-session-all-help = Добавьте сеансы в состоянии saved из хранилищ агентов на точке.
msg-agent-session-detach-keys-help = Последовательность клавиш отключения в формате docker либо none.
msg-agent-session-prompt-help = Запрос с переводом строки отправляется в режиме вставки. Запрос, который начинается с '-', укажите после '--', например: lptr agent session send task-1 -- "-v is a flag".
msg-agent-session-stdin-help = Прочитайте весь запрос из стандартного ввода и отправьте его в режиме вставки.
msg-agent-session-list-agent-help = Оставьте только сеансы этого агента.
msg-file-agent-help = Запустите сеанс агента в одном каталоге точки. Отсутствующий путь или файл вызывают ошибку до создания сеанса.
msg-file-agent-directory-help = Каталог на точке: [<point>:]<directory>. Переход по ссылке на каталог разрешён.
header-branch = ВЕТКА
header-native = СОБСТВЕННЫЙ
state-ended = ended
state-saved = saved
label-agent = Агент
label-branch = Ветка
label-duration = Длительность
label-holder-session = Сеанс процесса-владельца
label-native-id = Собственный ID
msg-agent-session-started = { $name }
msg-agent-session-sent =
    { $bytes ->
        [one] отправлен { $bytes } байт
        [few] отправлено { $bytes } байта
        [many] отправлено { $bytes } байт
       *[other] отправлено { $bytes } байта
    }
msg-agent-session-interrupted = отправлена клавиша прерывания
msg-agent-session-stopped-signal = агент завершился по сигналу { $signal }
msg-agent-session-stopped-code = агент завершился сам с кодом { $code }
msg-agent-session-stopped-running = сеанс закрыт, но агент продолжает работать как процесс { $pid }
msg-agent-session-stopped-ended = запись сеанса в состоянии ended удалена
msg-agent-session-resumed = сеанс { $name } снова запущен с формой возобновления своего типа
msg-agent-attach-hint = выполнено подключение к сеансу агента { $name }. Нажмите { $keys }, чтобы отключиться.
msg-agent-attach-hint-off = выполнено подключение к сеансу агента { $name }. Клавиша отключения выключена.
msg-agent-session-detached = выполнено отключение от сеанса агента { $name }
msg-agent-session-ended-code = сеанс агента завершился: его агент завершился с кодом { $code }
msg-agent-session-ended-signal = сеанс агента завершился: его агент завершился по сигналу { $signal }
msg-agent-session-ended-early = агент сеанса { $name } завершился до подключения; проверьте его статус завершения с помощью: lptr agent session show { $args }
msg-agent-session-ended-early-resume = агент сеанса { $name } завершился до подключения; проверьте его статус завершения с помощью: lptr agent session show { $args }; снова запустите его с помощью: lptr agent session attach { $args }
msg-agent-session-closed = сеанс агента { $name } остановлен
msg-agent-session-list-empty = на целевой точке нет сеансов агентов; запустите сеанс с помощью: lptr agent session new
msg-agent-session-list-empty-here = на этой точке нет сеансов агентов; запустите сеанс с помощью: lptr agent session new
msg-agent-holder-needs-restart = процесс-владелец сеансов на целевой точке запущен в другой версии. Перезапустите его, чтобы использовать сеансы агентов.
msg-agent-holder-needs-restart-here = процесс-владелец сеансов этой точки запущен в другой версии. Перезапустите его, чтобы использовать сеансы агентов.
msg-agent-store-warning = не удалось прочитать сеансы агента { $agent } в состоянии saved: { $detail }
msg-agent-saved-left-out =
    { $count ->
        [one] в списке нет { $count } старого сеанса агента { $agent } в состоянии saved; подключитесь к нему с помощью: lptr agent session attach '@<native-id>' --agent { $agent }
        [few] в списке нет { $count } старых сеансов агента { $agent } в состоянии saved; подключитесь к одному из них с помощью: lptr agent session attach '@<native-id>' --agent { $agent }
        [many] в списке нет { $count } старых сеансов агента { $agent } в состоянии saved; подключитесь к одному из них с помощью: lptr agent session attach '@<native-id>' --agent { $agent }
       *[other] в списке нет { $count } старого сеанса агента { $agent } в состоянии saved; подключитесь к одному из них с помощью: lptr agent session attach '@<native-id>' --agent { $agent }
    }
error-agent-unavailable = исполняемый файл агента не работает: { $detail }; проверьте его с помощью: lptr agent show
error-agent-not-a-terminal = этой команде нужен терминал на входе и выходе. Используйте `agent session new -d`, чтобы запустить сеанс без терминала.
error-agent-holder-version = процесс-владелец сеансов на целевой точке запущен в версии без сеансов агентов. Перезапустите его, чтобы запустить сеанс агента.
error-agent-holder-lost = процесс-владелец сеансов на целевой точке завершился, и его сеансы агентов завершились вместе с ним; снова запустите сеанс в состоянии ended с помощью: lptr agent session attach
error-agent-input-stalled = агент не принимал ввод 5 секунд; предыдущий ввод остался в агенте
error-agent-session-ended = агент этого сеанса завершился; снова запустите его с помощью: lptr agent session attach
error-agent-no-resume-form = у агента custom нет формы возобновления, поэтому его сеанс нельзя запустить снова; запустите новый с помощью: lptr agent session new
error-agent-native-id-unknown = собственный ID этого сеанса неизвестен, поэтому его нельзя запустить снова; запустите новый с помощью: lptr agent session new
error-agent-not-a-git-tree = каталог сеанса не является рабочим деревом git, поэтому --branch не применяется
error-agent-tree-dirty = в отслеживаемых файлах каталога сеанса есть изменения; выполните commit или stash перед --branch
error-agent-branch-not-found = ветка не существует; доступные ветки: { $detail }
error-agent-checkout-failed = сбой git checkout: { $detail }
error-agent-checkout-timeout = команда git checkout превысила лимит в 60 секунд, и служба остановила её. Каталог сеанса может находиться между двумя ветками; проверьте его с помощью: git status
error-agent-branch-name = имя ветки, начинающееся с '-', недопустимо
error-agent-git-unavailable = git отсутствует в пути поиска службы на целевой точке
error-agent-session-not-found = на целевой точке нет сеанса агента с таким именем или ID. Для ID заключите '$' и ID в кавычки командной оболочки, например '$3fa9c01b'.
error-agent-name-in-use = на целевой точке уже существует сеанс с таким именем; сеансы агентов и сеансы терминала используют одно пространство имён
usage-agent-session-cwd-absolute = путь --cwd "{ $path }" не является абсолютным; укажите полный путь на точке
usage-agent-session-native-agent = для сеанса в форме @<native-id> требуется --agent <agent>
usage-agent-session-watch-point = agent session list --watch отслеживает только сеансы этой точки. Запустите эту команду без точки и без --network.
usage-agent-session-watch-all = agent session list --watch не отслеживает сеансы в состоянии saved из хранилищ агентов. Запустите эту команду без --all.
usage-agent-session-prompt-both = укажите запрос как аргумент или через --stdin, но не обоими способами
usage-agent-session-prompt-none = укажите запрос как аргумент или через --stdin
usage-agent-session-prompt-too-large = запрос содержит { $bytes } байт; предел составляет 1000000 байт
service-unit-written = файл службы записан: { $path }
service-unit-rewritten = файл службы перезаписан: { $path }; служба перезапустится с новым путём
service-plist-rewritten = файл plist перезаписан: { $path }; служба перезапустится с новым путём
service-linger-refused = предупреждение: хост отказался включить режим linger; служба остановится при последнем выходе из системы, пока не будет выполнена эта команда: loginctl enable-linger { $user }
service-uninstalled = файл службы удалён: { $path }; каталог данных остался
service-manager-started = { $name } включена и запущена
service-manager-stopped = { $name } остановлена и отключена; она останется остановленной после перезагрузки
service-manager-restarted = { $name } перезапущена
service-manager-line = диспетчер служб: { $kind }, { $fields }
service-manager-unknown = диспетчер служб: неизвестен ({ $reason })
service-manager-not-installed = не установлена
service-manager-installed = установлена
service-manager-enabled = включена
service-manager-disabled = отключена
service-manager-pid = pid { $pid }
service-manager-restarts = перезапуски: { $count }
service-manager-last-exit = код последнего завершения: { $code }
service-manager-last-signal = сигнал последнего завершения: { $signal }
service-binary-line = двоичный файл: { $path }, версия на диске { $disk }, запущена { $running }
service-binary-missing-line = binary: файл { $path } отсутствует, запущена сборка { $running }
service-value-unknown = неизвестно
service-holder-line = holder: { $build }
msg-service-upgrade-help = Переведите установленную службу и её процесс-владелец сеансов на сборку по пути из файла службы. Все сеансы сохранятся.
msg-service-upgrade-json-help = Выведите результат в формате JSON.
msg-service-upgrade-not-installed = служба не установлена; ничего не изменилось. Чтобы установить службу, выполните: lptr service install
msg-service-upgrade-outside-manager = служба работает вне диспетчера служб; вторая служба не запускается и ничего не изменилось
msg-service-upgrade-other-binary = в файле службы указан путь { $path }, который не ведёт к этой программе; ничего не изменилось
msg-service-upgrade-current = сборка { $build } уже используется; ничего не изменилось
msg-service-upgraded =
    { $count ->
        [one] служба перешла с { $before } на { $after }; { $count } сеанс продолжает работу
        [few] служба перешла с { $before } на { $after }; { $count } сеанса продолжают работу
        [many] служба перешла с { $before } на { $after }; { $count } сеансов продолжают работу
       *[other] служба перешла с { $before } на { $after }; { $count } сеанса продолжают работу
    }
error-service-socket-not-started = { $error }; запуск lptr-holder.socket после его остановки тоже не удался: { $start }
error-service-upgrade-count-unknown = число сеансов неизвестно: { $cause }
error-service-upgrade-sessions-open =
    { $count ->
        [one] на этой точке открыт { $count } сеанс, и это обновление завершит его; ничего не изменилось
        [few] на этой точке открыты { $count } сеанса, и это обновление завершит их; ничего не изменилось
        [many] на этой точке открыто { $count } сеансов, и это обновление завершит их; ничего не изменилось
       *[other] на этой точке открыто { $count } сеанса, и это обновление завершит их; ничего не изменилось
    }
service-count-doubt-other-process = ответил процесс, который не является основным процессом службы
service-count-doubt-no-credential = система не указала процесс для соединения со службой
service-count-doubt-no-answer = служба не дала пригодного ответа
service-count-doubt-holder-lock = процесс-владелец сеансов работает, но ни одна служба не отвечает
service-count-doubt-holder-state = служба не может получить список сеансов своего процесса-владельца сеансов
msg-completions-help = Выведите скрипт автодополнения для оболочки. Затем клавиша Tab дополняет команды, подкоманды и параметры lptr.
msg-completions-shell-help = Оболочка для скрипта.
msg-service-other-build-notice = notice: служба использует сборку { $service }, а этот lptr использует сборку { $client }. Чтобы перевести службу на эту сборку, выполните: lptr service upgrade
service-manual-setup = { $reason }; далее идёт текст файла службы для ручной настройки
error-service-no-runtime-dir = XDG_RUNTIME_DIR не задана; из этого сеанса нельзя подключиться к пользовательскому диспетчеру служб
error-service-no-user-manager = на этом хосте нет пользовательского диспетчера systemd ({ $condition })
service-condition-no-systemctl = systemctl отсутствует в PATH
service-condition-manager-state = systemctl --user is-system-running ответила «{ $state }»
error-service-foreground = служба работает вне диспетчера служб; сначала остановите эту службу, затем снова выполните команду
error-service-not-installed = служба не установлена; выполните: lptr service install
error-service-manager-failed = { $tool } завершилась с кодом { $code }
error-service-manager-failed-detail = { $tool } завершилась с кодом { $code }: { $detail }
error-service-manager-unsupported = диспетчер служб этой платформы ещё не поддерживается; выполните: lptr service run
error-service-bootout-past-bound = через { $secs } секунд после launchctl bootout launchd всё ещё удерживает агента; launchd сообщает состояние { $state }
error-service-start-silent = служба не ответила за { $secs } секунд после запуска; диспетчер служб сообщает состояние { $state }; проверьте: lptr service status
error-service-sessions-open =
    { $count ->
        [one] на этой точке открыт один сеанс, и эта команда завершит его; снова выполните её с --force
       *[other] на этой точке открыты сеансы ({ $count }), и эта команда завершит их; снова выполните её с --force
    }
service-force-help = завершить открытые сеансы этой точки (Linux).
service-force-help-reinstall = завершить открытые сеансы этой точки, если установка завершает процесс-владелец сеансов (Linux).
service-help-example = пример: { $command }.
service-run-about = запустить службу на переднем плане.
service-run-log-level-help = уровень журнала этого запуска: info, debug или trace. RUST_LOG переопределяет его; ключ log_level в service.toml задаёт значение по умолчанию.
service-run-log-level-unknown = неизвестный уровень журнала «{ $value }»; используйте info, debug или trace
service-logs-about = читать журнал службы из системного журнала.
service-logs-lines-help = показать последние N строк (по умолчанию 100).
service-logs-follow-help = продолжать читать новые строки.
service-logs-since-help = показать строки после интервала (10m, 2h, 1d) или метки времени (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS).
service-logs-since-invalid = «{ $value }» не является интервалом (<N>m, <N>h, <N>d) или меткой времени (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS)
service-logs-json-help = выводить по одному объекту JSON в строке.
error-service-sessions-unknown = число сеансов неизвестно: служба не сообщила его за { $secs } секунд или процесс-владелец сеансов работает без службы; эта команда может завершить открытые сеансы; снова выполните её с --force
error-service-no-home = HOME не задана; папка файла службы неизвестна
error-service-io-run-tool = не удалось запустить { $tool }: { $error }
error-service-io-binary-path = не удалось прочитать путь к запущенному двоичному файлу: { $error }
error-service-io-create-folder = не удалось создать { $path }: { $error }
error-service-io-write-file = не удалось записать { $path }: { $error }
error-service-io-remove-file = не удалось удалить { $path }: { $error }
error-service-tool-missing = { $tool } отсутствует в PATH; журнал службы читается через этот инструмент
error-service-busy = служба не приняла соединение. Перезапустите её: lptr service run

# The management of an EasyTier network
usage-network-duplicate-peer = URL-адрес узла { $url } указан дважды
error-network-type-exists = у этой точки уже есть сеть типа { $type }. Точка может иметь только одну сеть этого типа.
error-network-type-unsupported = сеть { $name } является сетью Tailcat и не позволяет установить связь. Установите связь между точками через Local, Tailscale или EasyTier.
usage-network-relay = значение ретрансляции "{ $value }" не является ни "public", ни DNS-именем
msg-network-add-tailcat-help = добавить сеть Tailcat. Для неё не нужны учётная запись и сервер управления.
msg-network-add-relay-help = источник ретрансляции: "public" для бесплатных серверов ретрансляции Tailscale или DNS-имя вашего сервера ретрансляции. Значение по умолчанию — "public".
msg-network-tailcat-notice =
    notice: эта сеть использует бесплатные серверы ретрансляции Tailscale (tailcat.dev).
      Они ограничивают скорость передачи данных и не гарантируют доступность. Tailscale может прекратить доступ в любой момент.
      Сервер ретрансляции видит ключи туннеля, сетевые адреса и время передачи данных ваших точек.
      Он не может читать ваши данные: LoopTier шифрует все данные из конца в конец.
      Собственный сервер ретрансляции: lptr network set <name> --relay <host>
label-cause = Причина
label-tunnel-address = Адрес туннеля
label-relay = Ретрансляция
label-relay-region = Регион ретрансляции
msg-network-state = "{ $name }": { $state }
msg-network-restarted = сеть "{ $name }" перезапущена ({ $state })
msg-network-sessions-closed = сеансов закрыто: { $count }
error-network-stopped = сеть "{ $name }" находится в состоянии stopped. Чтобы запустить её, выполните `lptr network up { $name }`.
msg-network-up-help = запустить экземпляр сетевого профиля в состоянии stopped.
msg-network-down-help = остановить экземпляр сетевого профиля и оставить его в состоянии stopped. Сеансы через эту сеть завершатся.
msg-network-reconnect-help = перезапустить экземпляр сетевого профиля. Сеансы через эту сеть завершатся.
msg-network-add-peer-help = URL-адрес узла для подключения. Повторите флаг, чтобы добавить другие узлы. Без узла этот профиль является первым узлом сети.
msg-network-set-help = изменить поля сетевого профиля. Запущенный экземпляр перезапустится, а его сеансы завершатся.
msg-network-set-name-help = новое отображаемое имя профиля.
msg-network-set-secret-help = прочитать новый секрет сети из стандартного ввода.
msg-network-set-peer-help = URL-адрес узла из нового списка. Повторите флаг, чтобы добавить другие узлы. Этот список заменит сохранённый список.
msg-network-set-address-help = новый виртуальный адрес: "auto" или CIDR.
msg-network-remove-help = удалить сетевой профиль вместе с его экземпляром, каталогом состояния и записями маршрутов. Сеансы через эту сеть завершатся.
usage-network-set-no-field = для network set требуется хотя бы одно поле: --name, --secret-stdin, --peer, --address или --hostname
msg-network-changed = изменено: { $fields }
msg-network-peer-url = Узел: { $url }
msg-network-peer-status = Узел: { $url } ({ $status })
msg-network-peer-cause = Узел: { $url } ({ $status }: { $cause })
label-enabled = Включён
header-path = ПУТЬ

# The login and the management of a Tailscale network
label-login-url = URL-адрес входа
label-control = Управление
label-health = Работоспособность
label-control-server = Сервер управления
msg-network-login-help = выполнить вход узла в сеть Tailscale. Команда выводит URL-адрес входа и ждёт, пока узел присоединится к сети.
msg-network-logout-help = выполнить выход узла из сети Tailscale. Сервер управления аннулирует ключ узла. Сеансы через эту сеть завершатся.
msg-network-login-key-help = прочитать ключ аутентификации из стандартного ввода. Узел присоединится к сети без браузера.
msg-network-login-timeout-help = максимальное время ожидания в секундах. Значение по умолчанию — 0: без ограничения. Вход продолжится после истечения этого времени.
msg-network-login-url = Выполните вход по адресу: { $url }
msg-network-login-state = "{ $name }": { $state }
msg-network-login-done = сеть "{ $name }" перешла в состояние joined ({ $state }): { $ips }
msg-network-login-joined = сеть "{ $name }" уже находится в состоянии joined; ничего не изменилось. Чтобы снова выполнить вход, запустите `lptr network logout { $name }`, а затем `lptr network login { $name }`.
msg-network-login-hint = выполните `lptr network login { $name }`, чтобы войти.
msg-network-logout-done = выполнен выход из сети "{ $name }" ({ $state })
msg-network-logout-key-stays = машина { $hostname } остаётся на сервере управления с действующим ключом. Администратор может удалить её на этом сервере.
msg-network-identity-changed = идентификационные данные узла изменились: на сервере управления появилась новая машина; старая машина остаётся с аннулированным ключом, пока администратор не удалит её
error-login-failed = не удалось выполнить вход: { $detail }
error-login-timeout = вход не завершился за { $secs } с. Вход продолжается. Выполните `lptr network show { $name }`, чтобы прочитать URL-адрес входа.
error-logout-failed = не удалось выполнить выход: { $detail }. Ключ узла остаётся действительным на сервере управления.
error-needs-auth = сеть "{ $name }" находится в состоянии { $state }. Выполните `lptr network login { $name }`, чтобы войти.
error-control-server-change = сервер управления сети нельзя изменить. Выполните `lptr network logout`, а затем `lptr network login`, или выполните `lptr network remove`, а затем `lptr network add`.
msg-network-set-hostname-help = новое имя хоста узла Tailscale. Узел сразу применит его, а его сеансы останутся активными.
msg-network-set-relay-help = новый источник ретрансляции сети Tailcat: "public" для бесплатных серверов ретрансляции Tailscale или DNS-имя вашего сервера ретрансляции. Сервер туннеля перезапускается.
msg-network-relay-changed =
    warning: токен этой сети изменился. Точка, у которой есть только старый токен, не имеет пути Tailcat.
      Всем связанным точкам нужен одинаковый источник ретрансляции. До этого каждая точка отклоняет предложение другой с причиной "relay_differs".
error-join-failed-relay-saved =
    не удалось присоединиться: { $detail }. Новый источник ретрансляции сохранён и будет использован при следующем запуске.
    { msg-network-relay-changed }
