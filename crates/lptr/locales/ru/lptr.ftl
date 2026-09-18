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
error-identity-v1 = идентификация имеет устаревший формат версии 1. Переместите эти три объекта в другое место, затем снова запустите службу: { $identity }, { $trust }, { $paths }. Сетевые профили останутся на месте. После перемещения снова сопрягите устройства.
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
error-no-link = целевая точка не сопряжена. Сначала выполните `lptr control request <point>`.
error-prefix-empty = аргумент точки пуст
error-prefix-too-long = аргумент точки слишком длинный (символов: { $len }, максимум { $max })
error-prefix-too-short = префикс точки слишком короткий (символов: { $len }, минимум { $min })
error-prefix-not-base32 = аргумент точки содержит символы вне алфавита base32
error-already-pending = запрос на сопряжение уже ожидает ответа
error-link-exists = цель уже сопряжена
error-cooldown-active = действует задержка: до следующей попытки осталось секунд: { $remaining }
error-request-not-found = запрос не найден: { $id }
error-wrong-state = запрос { $id } находится в состоянии { $state }, ожидалось { $expected }
error-wrong-pick = неверный выбор при проверке. Сопряжение не завершено.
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
msg-no-control-links = нет сопряжённых точек
msg-no-grant-requests = нет ожидающих запросов
status-online = в сети
status-offline = не в сети
msg-link-complete = сопряжено с { $peer }
msg-link-failed = сопряжение не удалось: { $detail }
msg-point-removed = точка удалена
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
status-links-line = links: { $control } control, { $grant } grant, { $online } online
status-discovery-line = обнаружение: анонс { $adv }
service-status-stopped = служба: остановлена. Запустите: lptr service run
service-status-not-responding = служба: не отвечает
msg-wrong-pick = неверный выбор: сопряжение не завершено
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

error-wire-responder-exited = обработчик сопряжения завершился раньше, чем закончился обмен
error-expected-input = ожидалось сообщение с выбором
msg-link-cancelled = запрос на сопряжение отменён
msg-link-cancelled-by-requester = инициатор отменил запрос на сопряжение

error-peer-rejected = узел отклонил соединение. Возможно, узел удалил это устройство. Выполните `lptr point remove <point>` и отправьте новый `lptr control request`.
error-dial-failed = не удалось подключиться: { $detail }
error-dial-walk-timeout =
    { $secs ->
        [one] ни один кандидат не ответил за { $secs } секунду
        [few] ни один кандидат не ответил за { $secs } секунды
       *[other] ни один кандидат не ответил за { $secs } секунд
    }
msg-discovery-no-point = поблизости нет точек
msg-discovery-points-nearby = точек поблизости: { $count }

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
