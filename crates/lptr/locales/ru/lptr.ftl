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
error-accept = ошибка приёма соединения: { $detail }
warn-discovery-unavailable = { $detail }; обнаружение недоступно для этого запуска, служба продолжает работу без него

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
msg-handshake-rejections-one = отклонено рукопожатий за последнюю секунду: 1
msg-handshake-rejections = отклонено рукопожатий за последнюю секунду: { $count }
error-ping-connection-failed = не удалось подключиться к узлу

# -- Internal error codes --
error-internal = внутренняя ошибка: { $detail }
error-handshake = ошибка рукопожатия: { $detail }
error-invalid-params = недопустимые параметры команды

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
msg-process-exited = the process { $id } ended by itself with code { $code }
msg-process-still-running = the terminal session { $id } ended, and its shell still runs as process { $pid }
label-session = Session
