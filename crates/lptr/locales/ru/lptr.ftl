# Russian catalog for LoopTier CLI. Mirrors en/lptr.ftl key for key.

# -- Field labels --
label-point-id = ID точки
label-name = Имя
label-public-key = Публичный ключ
label-can-control = Может управлять
label-can-be-controlled = Можно управлять
label-capabilities = Возможности
bool-yes = да
bool-no = нет
capabilities-none = нет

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
error-no-identity = идентификация не найдена. Выполните `lptr service run`, чтобы создать её.

# -- Informational messages --
msg-service-started = служба запущена: { $id } ({ $name })
service-ready = служба готова: { $id }, порт { $port }
error-no-data-dir = не удаётся определить каталог данных
error-service = ошибка службы: { $detail }
error-unexpected-reply = неожиданный ответ
error-create-runtime = создание асинхронной среды выполнения: { $detail }
error-signal-handler = обработчик сигналов: { $detail }
error-accept = ошибка приёма соединения: { $detail }
warn-registration-unavailable = { $detail }; служба повторит попытку в фоновом режиме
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

# -- Paths output --
header-network = СЕТЬ
header-latency = ЗАДЕРЖКА
msg-no-paths = нет путей

# -- IPC errors --
error-not-paired = целевая точка не сопряжена. Сначала выполните `lptr pair request <point>`.
error-prefix-empty = аргумент точки пуст
error-prefix-too-long = аргумент точки слишком длинный (символов: { $len }, максимум { $max })
error-prefix-too-short = префикс точки слишком короткий (символов: { $len }, минимум { $min })
error-prefix-not-base32 = аргумент точки содержит символы вне алфавита base32
error-already-pending = запрос на сопряжение уже ожидает ответа
error-already-paired = цель уже сопряжена
error-cooldown-active = действует задержка: до следующей попытки осталось секунд: { $remaining }
error-request-not-found = запрос не найден: { $id }
error-wrong-state = запрос { $id } находится в состоянии { $state }, ожидалось { $expected }
error-wrong-pick = неверный выбор при проверке. Сопряжение не завершено.
error-verification-timeout = истекло время окна проверки
error-peer-binding-mismatch = идентификация узла не соответствует цели
error-peer-rejected-ik = узел отклонил соединение. Возможно, он удалил это устройство. Выполните `lptr point remove <point>` и отправьте новый `lptr pair request`.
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
error-transport-generic = ошибка транспорта: { $detail }

# -- Pairing messages --
msg-pair-request-created = запрос на сопряжение { $id } отправлен цели { $target } ({ $secs } с)
msg-verification-emoji = { $emoji } - { $secs } с
header-status = СТАТУС
header-last-seen = ПОСЛЕДНИЙ РАЗ
msg-no-paired-points = нет сопряжённых точек
msg-no-access-requests = нет ожидающих запросов
status-online = в сети
status-offline = не в сети
msg-pair-complete = сопряжено с { $peer }
msg-pair-failed = сопряжение не удалось: { $detail }
msg-pair-pending = запрос { $id }: ожидание ответа цели ({ $secs } с)
msg-point-removed = точка удалена
msg-pick-prompt = Выберите 1, 2 или 3:
msg-pair-denied-or-failed = цель отклонила запрос, либо проверка не удалась
error-needs-service-ipc = для этой команды нужен сокет IPC службы, который пока недоступен
msg-inbound-request-created = входящий запрос на сопряжение { $id } от { $peer }
msg-inbound-expired = срок входящего запроса { $id } истёк (решение не получено)
msg-handshake-rejections-one = отклонено рукопожатий за последнюю секунду: 1
msg-handshake-rejections = отклонено рукопожатий за последнюю секунду: { $count }
error-ping-connection-failed = не удалось подключиться к узлу

# -- Internal error codes --
error-internal = внутренняя ошибка: { $detail }
error-no-session = узел сопряжён, но сессия не активна
error-handshake = ошибка рукопожатия: { $detail }
error-invalid-params = недопустимые параметры команды
error-pair-request-not-implemented = запрос на сопряжение недоступен через IPC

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
status-peers-line = узлы: сопряжено { $paired }, в сети { $online }
status-discovery-line = обнаружение: анонс { $adv }
service-status-stopped = служба: остановлена. Запустите: lptr service run
service-status-not-responding = служба: не отвечает
msg-wrong-pick = неверный выбор: сопряжение не завершено
msg-request-ended = запрос { $id } { $state }

# -- Client connector errors --
error-no-service = служба не работает. Запустите её: lptr service run
error-lost-connection = соединение со службой потеряно
error-protocol = ошибка протокола: { $detail }
error-invalid-pick-number = недопустимый номер выбора
