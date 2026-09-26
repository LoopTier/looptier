# Spanish catalog for LoopTier CLI. Mirrors en/lptr.ftl key for key.

# -- Field labels --
label-point-id = ID del punto
label-name = Nombre
label-public-key = Clave pública
label-key-residency = Residencia de la clave
label-can-control = Puede controlar
label-can-be-controlled = Se puede controlar
label-capabilities = Funciones
bool-yes = sí
bool-no = no
capabilities-none = ninguna
residency-software = software
residency-secure-enclave = Secure Enclave

# -- Error prefix --
error-prefix = error

# -- Daemon and identity errors --
error-trust-store = error del almacén de confianza: { $detail }
error-lock-held = ya hay otra instancia del servicio en ejecución en este directorio de datos
error-io = { $context }: { $detail }
error-corrupt-identity = el archivo de identidad está dañado: { $path }: { $detail }
error-missing-key-with-trust = falta el archivo de clave: { $path }. Existe un archivo de confianza, así que el servicio no creará una identidad nueva. Restaura el archivo de clave o elimina el archivo de confianza para empezar de nuevo.
error-loose-permissions = el archivo de clave { $path } tiene el modo { $mode }; quita el acceso de grupo y de otros. Ejecuta: chmod go= { $path }
error-loose-dir-permissions = el directorio de identidad { $path } tiene el modo { $mode }; quita el acceso de grupo y de otros. Ejecuta: chmod go= { $path }
error-identity-exists = el archivo de identidad ya existe: { $path }
error-identity-v1 = la identidad usa el formato obsoleto de la versión 1. Mueve estos tres elementos a otra ubicación y, después, vuelve a iniciar el servicio: { $identity }, { $trust }, { $paths }. Los perfiles de red permanecen. Vuelve a vincular los dispositivos después de mover los elementos.
error-identity-signer-unavailable = el archivo de identidad { $path } indica el firmante "{ $signer }". Esta identidad necesita el programa que la creó. El servicio no creará una identidad nueva.

# -- Informational messages --
error-no-data-dir = no se puede determinar el directorio de datos
error-unexpected-reply = respuesta inesperada
error-accept = error al aceptar la conexión: { $detail }
warn-discovery-unavailable = { $detail }; el descubrimiento no está disponible para esta ejecución, el servicio continúa sin él

# -- Discovery output --
header-point = PUNTO
header-address = DIRECCIÓN
header-port = PUERTO
msg-no-points-found = no se encontraron puntos

# -- Ping output --
msg-ping-reply = respuesta
msg-ping-timeout = tiempo de espera agotado
msg-ping-summary = { $sent } sondas enviadas, { $received } recibidas
msg-ping-rtt-label = rtt
msg-ping-no-answer = el peer no respondió

# -- Paths output --
header-network = RED
header-latency = LATENCIA
msg-no-paths = no hay rutas

# -- IPC errors --
error-no-link = el punto de destino no está vinculado. Ejecuta primero `lptr control request <point>`.
error-prefix-empty = el argumento del punto está vacío
error-prefix-too-long = el argumento del punto es demasiado largo ({ $len } caracteres, máximo { $max })
error-prefix-too-short = el prefijo del punto es demasiado corto ({ $len } caracteres, mínimo { $min })
error-prefix-not-base32 = el argumento del punto contiene caracteres fuera del alfabeto base32
error-already-pending = ya hay una solicitud de vinculación pendiente
error-link-exists = el destino ya está vinculado
error-peer-link-exists = { $peer } informa de que ya existe un vínculo. Ejecuta `lptr grant revoke` en ese punto y vuelve a enviar la solicitud.
error-cooldown-active = tiempo de espera activo: quedan { $remaining } segundos para el próximo intento
error-request-not-found = solicitud no encontrada: { $id }
error-wrong-state = la solicitud { $id } está en el estado { $state }, se esperaba { $expected }
error-wrong-pick = selección de verificación incorrecta. La vinculación no se completó.
error-verification-timeout = la ventana de verificación expiró
error-peer-binding-mismatch = la identidad del peer no coincide con el destino
error-target-not-found = no se encontró ningún destino para "{ $prefix }" en el resultado del descubrimiento
error-version-mismatch = las versiones no coinciden: cliente v{ $client_v }, servidor v{ $server_v }. Reinicia el servicio después de una actualización.
error-unknown-command = comando desconocido "{ $cmd }". Es posible que el servicio tenga una versión anterior. Reinícialo después de una actualización.

# -- Transport errors --
error-transport = error de transporte: { $detail }
error-transport-daemon-unavailable = el demonio DNS-SD no está disponible: { $detail }
error-transport-registration-failed = el registro DNS-SD falló: { $detail }
error-transport-browse-failed = la exploración DNS-SD falló: { $detail }
error-transport-all-unreachable = todas las direcciones del peer son inaccesibles
error-transport-bind-failed = no se pudo vincular al puerto { $port }: { $detail }
error-transport-bind-failed-no-port = no se pudo realizar la vinculación: { $detail }
error-transport-unknown-network = red desconocida "{ $detail }"; solo está disponible "local"

# -- Link messages --
msg-overlay-peer-id = peer: { $peer }
msg-verification-emoji = { $emoji } - { $secs } s
header-status = ESTADO
header-last-seen = ÚLTIMA VEZ VISTO
msg-no-control-links = no hay vínculos de control
msg-no-grants = no hay autorizaciones
msg-no-grant-requests = no hay solicitudes pendientes
status-online = en línea
status-offline = sin conexión
msg-link-complete = vinculado con { $peer }
msg-link-failed = la vinculación falló: { $detail }
msg-point-removed = punto eliminado
msg-point-removed-hint = para volver a vincular el punto, ejecuta `lptr control request <point>` o `lptr grant add <point>`
msg-pick-prompt = Elige 1, 2 o 3:
msg-link-denied-or-failed = el destino rechazó la solicitud o la verificación falló
msg-handshake-rejections-one = 1 handshake rechazado en el último segundo
msg-handshake-rejections = { $count } handshakes rechazados en el último segundo
error-ping-connection-failed = la conexión con el peer falló

# -- Internal error codes --
error-internal = error interno: { $detail }
error-handshake = error de handshake: { $detail }
error-invalid-params = parámetros de comando no válidos

# -- Network output --
header-type = TIPO
header-state = ESTADO
header-peer-name = NOMBRE
header-presence = PRESENCIA
label-state = Estado
label-type = Tipo
label-interface-type = Tipo de interfaz
label-interface-name = Nombre de interfaz
label-local-ip = IP local
label-discovery = Descubrimiento
label-permission = Permiso
label-settings-path = Configuración
label-ips = IPs
label-tailnet = Tailnet
label-auth-state = Estado de autenticación
label-virtual-ip = IP virtual
label-hostname = Nombre de host
label-network-name = Nombre de red
label-version = Versión
msg-network-peers-title = Peers de red
msg-no-network-peers = no hay peers de red
msg-network-added = se añadió "{ $name }" ({ $state })
error-unknown-network-name = red desconocida "{ $name }"; perfiles conocidos: { $known }
error-peers-local = `network peers` no se aplica a local. Usa `point discover` en su lugar.
error-secret-empty = el secreto está vacío; envíalo a la entrada estándar
error-duplicate-name = ya existe un perfil llamado "{ $name }"
error-join-failed = error al unirse: { $detail }

# -- SAS emoji names (64 entries, protocol v1) --
emoji-00 = perro
emoji-01 = gato
emoji-02 = león
emoji-03 = caballo
emoji-04 = unicornio
emoji-05 = cerdo
emoji-06 = elefante
emoji-07 = conejo
emoji-08 = panda
emoji-09 = gallo
emoji-10 = pingüino
emoji-11 = tortuga
emoji-12 = pez
emoji-13 = pulpo
emoji-14 = mariposa
emoji-15 = flor
emoji-16 = árbol
emoji-17 = cactus
emoji-18 = seta
emoji-19 = globo
emoji-20 = luna
emoji-21 = nube
emoji-22 = fuego
emoji-23 = plátano
emoji-24 = manzana
emoji-25 = fresa
emoji-26 = maíz
emoji-27 = pizza
emoji-28 = tarta
emoji-29 = corazón
emoji-30 = emoticono
emoji-31 = robot
emoji-32 = sombrero
emoji-33 = gafas
emoji-34 = llave inglesa
emoji-35 = papá noel
emoji-36 = pulgar arriba
emoji-37 = paraguas
emoji-38 = reloj de arena
emoji-39 = reloj
emoji-40 = regalo
emoji-41 = bombilla
emoji-42 = libro
emoji-43 = lápiz
emoji-44 = clip
emoji-45 = tijeras
emoji-46 = candado
emoji-47 = llave
emoji-48 = martillo
emoji-49 = teléfono
emoji-50 = bandera
emoji-51 = tren
emoji-52 = bicicleta
emoji-53 = avión
emoji-54 = cohete
emoji-55 = trofeo
emoji-56 = bola
emoji-57 = guitarra
emoji-58 = trompeta
emoji-59 = campana
emoji-60 = ancla
emoji-61 = cascos
emoji-62 = carpeta
emoji-63 = alfiler

# -- Status screen --
status-service-line = servicio: { $state } (v{ $version }, tiempo de actividad { $uptime } s)
status-links-line = vínculos: { $control } de control, { $grant } de autorización, { $online } en línea
status-discovery-line = descubrimiento: anuncio { $adv }
service-status-stopped = servicio: detenido. Inicia con: lptr service run
service-status-not-responding = servicio: no responde
msg-wrong-pick = selección incorrecta: la vinculación no se completó
msg-request-ended = solicitud { $id } { $state }

# -- Client connector errors --
error-no-service = no hay ningún servicio en ejecución. Inicia uno con: lptr service run
error-service-no-reply =
    { $secs ->
        [one] el servicio no respondió en { $secs } segundo. Reinícialo con: lptr service run
       *[other] el servicio no respondió en { $secs } segundos. Reinícialo con: lptr service run
    }
error-lost-connection = se perdió la conexión con el servicio
error-protocol = error de protocolo: { $detail }
error-invalid-pick-number = número de selección no válido

error-wire-responder-exited = el respondedor de vinculación finalizó antes de que terminara el intercambio
error-expected-input = se esperaba un mensaje de entrada de selección
msg-link-cancelled = la solicitud de vinculación fue cancelada
msg-link-cancelled-by-requester = el solicitante canceló la solicitud de vinculación

error-peer-rejected = el peer rechazó la conexión. Es posible que el peer haya eliminado este dispositivo. Ejecuta `lptr point remove <point>` y envía una nueva `lptr control request`.
error-dial-failed = la conexión falló: { $detail }
error-dial-walk-timeout =
    { $secs ->
        [one] ningún candidato respondió en { $secs } segundo
       *[other] ningún candidato respondió en { $secs } segundos
    }
# -- Link and grant output --
header-link = VÍNCULO
header-kind = TIPO
header-request-id = ID
header-remaining = RESTANTE
header-since = DESDE
header-granted = AUTORIZADO
header-processes = PROCESOS
link-none = -
link-control = control
link-grant = autorización
link-both = ambos
kind-control = control
kind-grant = autorización
error-no-grant = no hay ninguna autorización para ese punto
error-no-provider = el punto de destino no proporciona { $capability }
msg-grant-exists = { $peer } ya controla este punto
msg-grant-complete = { $peer } ahora puede controlar este punto
msg-grant-revoked = se eliminó la autorización de { $peer } ({ $name })
msg-grant-revoke-counts = sesiones cerradas: { $sessions }, procesos finalizados: { $processes }
label-granted = Autorizado
label-status = Estado
label-address = Dirección
label-network = Red
label-processes = Procesos
status-requests-line = solicitudes: { $pending } pendientes
status-sessions-line = sesiones: { $sessions }
status-processes-line = procesos: { $processes }

# -- Removed commands --
usage-removed-use-control = se eliminó este comando. Usa `control` en su lugar.
usage-removed-use-grant = se eliminó este comando. Usa `grant` en su lugar.
usage-point-list-removed = se eliminó `point list`. Usa `control list`, `grant list` o `point discover`.

msg-discovery-no-point = no hay ningún punto cerca
msg-discovery-points-nearby = { $count } puntos cerca

# -- The terminal command --
error-cwd-missing = el directorio de trabajo no existe en el punto de destino
error-cwd-unreadable = el punto de destino no puede leer ese directorio de trabajo
error-spawn-failed = el punto de destino no pudo iniciar el comando
error-session-lost = la conexión con el punto de destino terminó
error-exec-no-words = no hay ningún comando después de `--`
error-service-stopped-mid-stream = el servicio se detuvo mientras el comando se ejecutaba
msg-exec-ended-by-signal = el comando terminó con la señal { $number } ({ $name })
msg-exec-stopped = el comando se detuvo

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
header-controller = CONTROLADOR
header-started = INICIADO
header-command = COMANDO
msg-no-processes = no hay procesos
error-process-not-found = ningún proceso de este servicio tiene ese ID
state-starting = iniciando
state-running = activo
state-ending = finalizando
kind-terminal = terminal
kind-agent = agente
label-process-id = ID del proceso
label-controller = Controlador
label-started = Iniciado
label-command = Comando
label-directory = Directorio
label-pid = PID
msg-process-stopped = el proceso { $id } terminó con la señal { $number } ({ $name })
msg-process-exited = the process { $id } ended by itself with code { $code }
msg-process-still-running = the terminal session { $id } ended, and its shell still runs as process { $pid }
label-session = Session
