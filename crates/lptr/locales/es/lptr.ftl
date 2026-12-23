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
error-ping-connection-failed = la conexión con el peer falló

# -- Internal error codes --
error-internal = error interno: { $detail }
error-handshake = error de handshake: { $detail }
error-invalid-params = parámetros de comando no válidos
error-invalid-params-detail = parámetros de comando no válidos: { $detail }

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
error-peer-version =
    { $upgrade ->
        [self] el peer usa la versión de protocolo { $theirs } y este punto usa la versión de protocolo { $ours }. Actualiza lptr en este punto.
       *[peer] el peer usa la versión de protocolo { $theirs } y este punto usa la versión de protocolo { $ours }. Actualiza lptr en el peer.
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
header-shell = INTÉRPRETE
header-directory = DIRECTORIO
header-created = CREADA
header-attached = CONECTADOS
msg-terminal-list-empty = no se ejecuta ninguna sesión de terminal en el punto de destino
msg-terminal-holder-needs-restart = el proceso que mantiene las sesiones de terminal en el punto de destino usa otra versión. Reinicia el proceso para usar sus sesiones de terminal.
error-session-not-found = no se ejecuta ninguna sesión de terminal con ese nombre o ID en el punto de destino. Para un ID, escribe '$' y el ID juntos entre comillas simples, como '$3fa9c01b'.
error-result-not-found = no hay ningún resultado pendiente para ese identificador en el punto de destino. Cada resultado solo se puede leer una vez y se elimina cuando termina su sesión de terminal.
error-result-restarted = esta lectura del resultado terminó porque se reinició el proceso que mantiene las sesiones del punto de destino. Ejecuta de nuevo el comando para leer el resultado.
error-name-in-use = ya se ejecuta una sesión de terminal con ese nombre en el punto de destino
error-shell-invalid = el intérprete no existe en el punto de destino o no se puede ejecutar
error-pty-unavailable = el punto de destino no pudo abrir un dispositivo de terminal
error-resource-exhausted = el punto de destino no tiene ningún proceso ni descriptor de archivo libre para la sesión
error-size-too-large = el tamaño del terminal está fuera de los límites: entre 1 y 10000 columnas, entre 1 y 10000 filas y un máximo de 16 MiB para las celdas
error-holder-version = el proceso que mantiene las sesiones de terminal en el punto de destino usa otra versión. Reinicia el proceso para usar sus sesiones de terminal.
error-holder-lost = el proceso que mantiene las sesiones de terminal en el punto de destino terminó y sus sesiones de terminal ya no existen
error-holder-lock = el proceso que mantiene las sesiones del punto aún conserva su bloqueo 5 segundos después de detenerlo. Sus procesos pueden seguir ejecutándose; vuelve a detenerlo más tarde.
error-holder-unavailable = el proceso que mantiene las sesiones en el punto de destino no se inició. El registro del servicio en el punto de destino indica la causa.
error-control-client = un cliente de control no envía teclas
error-not-a-terminal = este comando necesita un terminal en la entrada y en la salida. Usa `terminal new -d` para iniciar una sesión sin terminal.
error-detach-keys-invalid = la secuencia de teclas de desconexión "{ $keys }" no es válida. Usa una lista de teclas separadas por comas, como ctrl-\,d, o el valor none.
error-config-invalid = el archivo de configuración { $path } contiene un valor no válido para { $key }
msg-attach-hint = conectado a la sesión de terminal { $name }. Pulsa { $keys } para desconectarte.
msg-attach-hint-off = conectado a la sesión de terminal { $name }. La tecla de desconexión está desactivada.
msg-detach-pending = tecla de desconexión: completa { $keys } o pulsa otra tecla para enviar ambas
msg-detached = desconectado de la sesión de terminal { $name }
msg-session-ended-code = la sesión de terminal terminó: su intérprete salió con el código { $code }
msg-session-ended-signal = la sesión de terminal terminó: su intérprete terminó con la señal { $signal }
msg-session-stopped = se detuvo la sesión de terminal { $name }
msg-session-ended-still-running = la sesión de terminal terminó: su intérprete continúa ejecutándose como el proceso { $pid }
label-session-id = ID de sesión
label-shell = Intérprete
label-created = Creada
label-attached = Conectados
label-creator = Creador
label-client = Cliente
kind-interactive = interactivo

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
msg-process-exited = el proceso { $id } terminó por sí solo con el código { $code }
msg-process-still-running = la sesión de terminal { $id } terminó y su intérprete continúa ejecutándose como el proceso { $pid }
label-session = Sesión

## The default Point and the network flag (English until the translation lands)
error-config-read = no se puede leer el archivo de configuración { $path }: { $detail }
error-config-syntax = el archivo de configuración { $path } no es un documento TOML válido. Corrige el archivo o elimínalo.
error-config-write = no se puede escribir en el archivo de configuración { $path }: { $detail }
error-no-config-dir = no se puede determinar el directorio de configuración. Establece LPTR_CONFIG_DIR en un directorio.
error-no-default-point = no se ha proporcionado ningún punto, LPTR_POINT no está definida y no hay ningún punto predeterminado establecido. Proporciona un punto o establece uno predeterminado con `lptr point use <point>`.
error-no-path-on-network = no hay ninguna ruta al punto en la red { $network }. Redes con una ruta: { $available }
error-point-ambiguous = "{ $prefix }" coincide con más de un punto: { $matches }. Proporciona más caracteres del ID del punto.
error-point-source-config = el punto se obtuvo del punto predeterminado de { $path }. Ejecuta `lptr point use <point>` para establecer otro punto predeterminado o `lptr point use --clear`.
error-point-source-env = el punto "{ $value }" se obtuvo de la variable LPTR_POINT. Cambia la variable o elimínala del entorno.
error-point-unknown = ningún punto controlado por este punto coincide con "{ $prefix }". Ejecuta `lptr control list` para verlos.
error-session-on-other-network = la sesión con el punto funciona a través de la red { $network } y tiene un flujo abierto. Cierra primero ese flujo u omite --network.
header-active = ACTIVA
state-draining = drenando
msg-default-point-cleared = se eliminó el punto predeterminado { $name } ({ $short }). Ahora no hay ningún punto predeterminado establecido.
msg-default-point-none = no hay ningún punto predeterminado establecido
msg-default-point-none-set = no se había establecido ningún punto predeterminado
msg-default-point-removed = el punto eliminado era el punto predeterminado. Ahora no hay ningún punto predeterminado establecido.
msg-default-point-set = el punto predeterminado ahora es { $name } ({ $short })
msg-default-point-show = punto predeterminado: { $name } ({ $short }), origen: { $source }
msg-default-point-show-env = punto predeterminado: { $value }, origen: { $source }
msg-point-from-config = punto: { $name } ({ $short })
msg-point-from-env = punto: { $value } (LPTR_POINT)

# Remote files
error-file-exists = { $path } ya existe
error-file-hash-mismatch = el SHA-256 de { $path } difiere entre los dos extremos
error-file-io = la operación de archivo falló en { $path } (error { $errno })
error-file-name-invalid = el nombre no es válido en el punto de destino: { $path }
error-file-no-space = el disco está lleno (ENOSPC) en { $path }
error-file-not-a-file = { $path } no es un archivo
error-file-not-a-folder = { $path } no es una carpeta
error-file-not-empty = la carpeta { $path } no está vacía
error-file-not-found = { $path } no existe en el punto de destino
error-file-permission-denied = permiso denegado: { $path }
error-file-protected-folder = macOS protege { $path }. En el punto de destino, permite LoopTier en Ajustes del Sistema > Privacidad y seguridad > Archivos y carpetas
error-file-special = { $path } es una FIFO, un dispositivo o un socket
error-file-target-silent = el punto de destino no envió nada durante 10 segundos, por lo que el comando se detuvo
header-modified = MODIFICADO
header-size = TAMAÑO
kind-file = archivo
kind-folder = carpeta
kind-link = enlace
kind-other = otro
label-children = Elementos
label-kind = Tipo
label-mode = Modo
label-modified = Modificado
label-path = Ruta
label-size = Tamaño
label-target = Destino del enlace
msg-file-moved = { $from } movido a { $to }
msg-file-plan-more = y { $count } ruta(s) más
msg-file-plan-move = movería { $path }
msg-file-plan-remove = eliminaría { $path }
msg-file-progress = { $bytes } bytes, { $rate } bytes/s, { $secs } s
msg-file-removed = { $path } eliminado: { $count } ruta(s) en total
msg-file-rm-stopped = se detuvo la eliminación de { $path }: { $count } ruta(s) eliminada(s), el resto permanece
msg-file-rm-stopped-no-count = se detuvo la eliminación. El punto de destino no envió ningún recuento en 5 segundos.
msg-file-tree-skipped = { $status } { $rel }: { $reason }
usage-file-json-stdout = --json no funciona con - como archivo local. Quita --json o indica un archivo local.
usage-file-mv-cross-point = file mv trabaja en un solo punto. El origen y el destino nombran dos puntos.
usage-file-mv-empty-path = file mv necesita una ruta en ambos lados. Una ruta vacía no nombra ningún archivo. Para nombrar la carpeta personal, escribe ~.
usage-file-recursive-stdin = - (stdin) no funciona con --recursive. Indica una carpeta local.
usage-file-recursive-stdout = - (stdout) no funciona con --recursive. Indica una carpeta local.
usage-file-rm-empty-path = file rm necesita una ruta. Una ruta vacía no nombra ningún archivo. Para nombrar la carpeta personal, escribe ~.

# Clipboard
error-clipboard-busy = el portapapeles del punto está ocupado; ejecuta el comando de nuevo
error-clipboard-empty = el portapapeles del punto está vacío
error-clipboard-empty-text = el texto está vacío; vaciar el portapapeles no es un comando
error-clipboard-hash-mismatch = el elemento del portapapeles cambió en el camino y su hash no coincide; ejecuta el comando de nuevo
error-clipboard-image-only = el portapapeles del punto contiene una imagen y no texto; usa --image <path> para guardar la imagen
error-clipboard-image-stdout-json = --json y --image - escriben ambos en la salida estándar; indica una ruta de archivo en --image
error-clipboard-no-data-control = la sesión gráfica del punto no da al servicio acceso al portapapeles; una sesión GNOME no ofrece el protocolo data-control
error-clipboard-no-display = el punto no tiene sesión gráfica, así que no tiene portapapeles; inicia una sesión de escritorio en el punto
error-clipboard-no-text = indica el texto, --stdin o --file <path>
error-clipboard-not-png = la imagen no es un archivo PNG; el portapapeles solo admite imágenes PNG
error-clipboard-not-text = el texto no es UTF-8 válido; el portapapeles solo admite texto UTF-8
error-clipboard-pasteboard-denied = macOS rechazó la lectura del pasteboard; permite el servicio en el ajuste «Pegar desde otras apps»
error-clipboard-text-and-input = con --stdin o --file, indica solo el punto
error-clipboard-watch-image-folder = con --watch, --image toma una carpeta, no -
msg-clipboard-progress = { $bytes } bytes, { $rate } bytes/s, { $secs } s
msg-clipboard-watch-busy = se omitió un cambio: el portapapeles del punto siguió ocupado
msg-clipboard-watch-item = seq { $seq } de { $origin }: { $type }, { $size } bytes
msg-clipboard-watch-mixed = seq { $seq } de { $origin }: texto, { $text } bytes, e imagen, { $image } bytes
msg-clipboard-watch-skipped = seq { $seq } de { $origin }: se omitió un elemento oculto o transitorio; --include-concealed lo muestra

# The service commands and the watch form
error-service-older = el servicio usa una versión anterior a esta línea de comandos. Reinícialo después de una actualización.
header-change = CAMBIO
kind-change-added = añadido
kind-change-updated = actualizado
kind-change-removed = eliminado
error-watch-lagged = la supervisión se quedó atrás de los cambios del servicio. Iníciala de nuevo para obtener un estado actualizado.
error-terminal-list-watch-point = terminal list --watch sigue únicamente las sesiones de este punto. Ejecútalo sin un punto y sin --network.
msg-terminal-holder-running = el proceso que mantiene las sesiones de terminal de este punto está en ejecución
msg-terminal-holder-absent = no se ejecuta ningún proceso que mantenga sesiones de terminal en este punto
msg-terminal-list-empty-here = no se ejecuta ninguna sesión de terminal en este punto
msg-terminal-holder-needs-restart-here = el proceso que mantiene las sesiones de terminal de este punto usa otra versión. Reinicia el proceso para usar sus sesiones de terminal.
msg-terminal-list-watch-help = Muestra el estado y, después, cada cambio hasta que detengas el comando. La supervisión sigue únicamente este punto: LPTR_POINT y el punto predeterminado no se aplican.

# -- The session holder --
msg-holder-help = Reinicia o detén el proceso que mantiene las sesiones de un punto.
msg-holder-restart-help = Cambia el proceso que mantiene las sesiones de un punto al binario instalado sin detenerlo. Cada sesión conserva su intérprete, su pantalla y su historial de desplazamiento.
msg-holder-restart-force-help = Si falla una comprobación, detén el proceso anterior y finaliza sus sesiones. La siguiente solicitud inicia un proceso nuevo.
msg-holder-restart-dry-run-help = Ejecuta solo las comprobaciones del reinicio y no cambies nada.
msg-holder-stop-help = Detén el proceso que mantiene las sesiones de un punto y finaliza todas sus sesiones de terminal y de agente.
msg-holder-stop-force-help = Finaliza las sesiones abiertas junto con el proceso que las mantiene.
msg-holder-stop-dry-run-help = Enumera las sesiones que finalizará la detención y no detengas nada.
msg-holder-restarted =
    { $count ->
        [one] el proceso que mantiene las sesiones pasó de { $before } a { $after } sin detenerse, con { $count } sesión, en { $millis } ms
       *[other] el proceso que mantiene las sesiones pasó de { $before } a { $after } sin detenerse, con { $count } sesiones, en { $millis } ms
    }
msg-holder-restart-forced =
    { $count ->
        [one] la comprobación falló, por lo que el proceso anterior se detuvo y finalizó { $count } sesión; un proceso nuevo atiende el punto
       *[other] la comprobación falló, por lo que el proceso anterior se detuvo y finalizaron { $count } sesiones; un proceso nuevo atiende el punto
    }
msg-holder-none = no se ejecuta ningún proceso que mantenga las sesiones en el punto
msg-holder-stopped =
    { $count ->
        [one] se detuvo el proceso que mantiene las sesiones y finalizó { $count } sesión
       *[other] se detuvo el proceso que mantiene las sesiones y finalizaron { $count } sesiones
    }
msg-holder-stop-dry-run =
    { $count ->
        [0] la detención no finaliza ninguna sesión
        [one] la detención finaliza { $count } sesión:
       *[other] la detención finaliza { $count } sesiones:
    }
msg-holder-session = { $name } (${ $id }), { $kind }
msg-holder-session-terminal = una sesión de terminal
msg-holder-session-agent = una sesión de agente
msg-holder-restart-dry-run =
    { $count ->
        [one] la comprobación se superó: { $count } sesión permanecería al cambiar el proceso que mantiene las sesiones de { $before } a { $after }
       *[other] la comprobación se superó: { $count } sesiones permanecerían al cambiar el proceso que mantiene las sesiones de { $before } a { $after }
    }
msg-holder-restart-dry-run-failed =
    { $count ->
        [0] la comprobación falló; holder restart --force no finalizaría ninguna sesión
        [one] la comprobación falló; holder restart --force finalizaría { $count } sesión:
       *[other] la comprobación falló; holder restart --force finalizaría { $count } sesiones:
    }
msg-holder-old-runs = el proceso anterior sigue ejecutándose con todas las sesiones. Finaliza las sesiones e inicia un proceso nuevo con: lptr holder restart --force
warn-install-holder-socket-kept = advertencia: la unidad de socket del proceso que mantiene las sesiones conserva su texto anterior porque el proceso se ejecuta; las sesiones permanecen. El texto nuevo se aplica al instalar después de que termine el proceso. Finaliza ahora el proceso y sus sesiones con: lptr service install --force
warn-install-holder-check = advertencia: el proceso que mantiene las sesiones conserva la compilación anterior porque falló su comprobación; las sesiones permanecen. Finalízalas e inicia la compilación nueva con: lptr holder restart --force
error-restart-unsupported = el proceso que mantiene las sesiones del punto usa una versión que no se puede reiniciar sin detenerse
error-state-version = el binario nuevo no puede leer el estado guardado del proceso que mantiene las sesiones en ejecución
error-restart-failed = el reinicio del proceso que mantiene las sesiones falló antes de iniciarse el binario nuevo. El registro del proceso en el punto indica el paso.
error-restart-running = hay otro reinicio del proceso que mantiene las sesiones en curso. Vuelve a intentarlo cuando termine.
error-restart-input-stalled = un programa de una sesión no leyó ninguna entrada durante 5 segundos, por lo que no se reinició el proceso que mantiene las sesiones
error-sessions-open = hay sesiones abiertas en el proceso que las mantiene y la detención las finaliza. Enuméralas con --dry-run o finalízalas con --force.
error-service-holder-lock = el proceso que mantiene las sesiones de este punto sigue ejecutándose 5 segundos después de detener el servicio. Finaliza el proceso y ejecuta de nuevo el comando.
error-service-socket-path = la ruta del socket del proceso que mantiene las sesiones, { $path }, supera los 107 bytes. Usa un directorio de datos más corto.

# -- The agent commands --
msg-agent-help = Registra los agentes de programación de un punto y consulta su estado.
msg-agent-list-help = Enumera los agentes de un punto con su disponibilidad.
msg-agent-show-help = Muestra un agente de un punto con sus campos y su disponibilidad.
msg-agent-add-help = Añade un agente al registro de un punto.
msg-agent-set-help = Cambia los campos de un agente de un punto. El ID y el tipo nunca cambian.
msg-agent-remove-help = Elimina un agente del registro de un punto.
msg-agent-point-help = El punto (prefijo o ID completo del dispositivo). Sin este valor, el comando usa LPTR_POINT, el punto predeterminado o este punto.
msg-agent-id-help = El ID del agente: entre 1 y 64 letras minúsculas, dígitos y guiones, sin guiones al principio ni al final.
msg-agent-type-help = El tipo de agente: codex, claude, pi, opencode o custom.
msg-agent-name-help = El nombre visible: entre 1 y 64 caracteres. Dos agentes de un punto nunca comparten nombre, sin distinguir mayúsculas y minúsculas.
msg-agent-exec-help = La ruta absoluta del ejecutable. Un agente de tipo custom la necesita.
msg-agent-arg-help = Un argumento de inicio. Repite la opción para cada argumento, en orden.
msg-agent-env-help = Una variable de entorno del inicio con el formato KEY=VALUE. Repite la opción para cada variable.
msg-agent-no-args-help = Elimina todos los argumentos de inicio.
msg-agent-no-env-help = Elimina todas las variables de entorno.
msg-agent-json-help = Muestra la salida como JSON.
msg-agent-network-help = Abre la sesión únicamente a través de esta red: local o el nombre de un perfil de red.
msg-agent-codex-home-help = La carpeta de inicio de Codex (tipo codex).
msg-agent-profile-help = El perfil de Codex (tipo codex).
msg-agent-config-dir-help = La carpeta de configuración de Claude Code (tipo claude).
msg-agent-permission-mode-help = El modo de permisos de Claude Code: default, acceptEdits, plan, auto o dontAsk (tipo claude).
msg-agent-agent-dir-help = La carpeta del agente Pi (tipo pi).
msg-agent-session-dir-help = La carpeta de sesiones de Pi (tipo pi).
msg-agent-provider-help = El proveedor de Pi (tipo pi).
msg-agent-pi-model-help = El patrón de modelo de Pi, con un máximo de 256 bytes. Un proveedor lo necesita (tipo pi).
msg-agent-thinking-help = El nivel de razonamiento de Pi: default, off, minimal, low, medium, high, xhigh o max (tipo pi).
msg-agent-config-file-help = El archivo de configuración de OpenCode (tipo opencode).
msg-agent-added = se añadió «{ $id }» ({ $type }, { $state })
msg-agent-changed = campos modificados: { $fields }
msg-agent-removed = se eliminó «{ $id }»
msg-agent-none = no hay ningún agente registrado en este punto; añade uno con: lptr agent add
header-agent = AGENTE
header-agent-name = NOMBRE
header-availability = DISPONIBILIDAD
header-version = VERSIÓN
label-agent-id = ID del agente
label-executable = Ejecutable
label-agent-codex-home = Carpeta de inicio de Codex
label-agent-profile = Perfil
label-agent-config-dir = Carpeta de configuración
label-agent-permission-mode = Modo de permisos
label-agent-agent-dir = Carpeta del agente
label-agent-session-dir = Carpeta de sesiones
label-agent-provider = Proveedor
label-agent-pi-model = Modelo
label-agent-thinking = Razonamiento
label-agent-config-file = Archivo de configuración
label-arguments = Argumentos
label-environment = Entorno
label-availability = Disponibilidad
error-agent-duplicate = ya existe un agente con el ID «{ $id }» en este punto
error-agent-duplicate-name = ya existe un agente llamado «{ $name }» en este punto; dos agentes nunca comparten nombre, sin distinguir mayúsculas y minúsculas
error-agent-unknown = ningún agente tiene el ID «{ $id }»; los ID conocidos son: { $known }
error-agent-busy = el agente «{ $id }» tiene sesiones en ejecución: { $sessions }; detenlas primero
error-agent-unknown-type = el punto no reconoce el tipo de agente «{ $type }»; actualiza lptr en ese punto
error-agent-invalid-params = un parámetro del agente incumple su regla: { $detail }
error-agent-registry-invalid = no se puede analizar el registro de agentes: { $detail }; repara el archivo o muévelo
usage-agent-id = el ID de agente «{ $id }» no es válido; usa entre 1 y 64 letras minúsculas, dígitos y guiones, sin guiones al principio ni al final
usage-agent-custom-exec = un agente de tipo custom necesita --exec <path>
usage-agent-exec-absolute = la ruta «{ $path }» de --exec no es absoluta; indica la ruta completa
usage-agent-foreign-field = el tipo { $type } no admite --{ $flag }; sus campos son: { $flags }
usage-agent-select = «{ $value }» no es un valor de --{ $flag }; usa uno de estos valores: { $values }
usage-agent-env-form = «{ $value }» no tiene el formato KEY=VALUE; KEY empieza por una letra o «_» y solo contiene letras, dígitos y «_»
usage-agent-env-repeat = la clave de entorno { $key } aparece dos veces
usage-agent-set-no-field = agent set necesita al menos un campo que cambiar
usage-agent-pi-model-needed = un proveedor de Pi necesita un modelo; indica --pi-model <pattern>
usage-agent-size = la entrada del agente no cabe en el cuerpo de una trama transmitida; usa menos argumentos y valores de entorno, o usa valores más cortos

# -- Agent sessions --
msg-agent-session-help = Inicia, conecta, enumera y detén las sesiones de agente de un punto.
msg-agent-session-new-help = Inicia una sesión de agente en un directorio de un punto y conéctate a ella.
msg-agent-session-attach-help = Conéctate a una sesión de agente de un punto. Una sesión finalizada vuelve a iniciarse con su forma de reanudación.
msg-agent-session-list-help = Enumera las sesiones de agente de un punto.
msg-agent-session-show-help = Muestra una sesión de agente de un punto con su proceso y sus clientes.
msg-agent-session-send-help = Escribe una instrucción en la entrada de una sesión de agente y envía Enter.
msg-agent-session-interrupt-help = Envía la tecla de interrupción del tipo de agente a una sesión de agente.
msg-agent-session-stop-help = Detén una sesión de agente de un punto y elimina su registro.
msg-agent-session-agent-help = El ID del agente.
msg-agent-session-cwd-help = El directorio absoluto de la sesión en el punto.
msg-agent-session-branch-help = La rama existente que se extraerá antes del inicio.
msg-agent-session-name-help = El nombre de la sesión: entre 1 y 64 caracteres, sin ':', sin '.', sin caracteres de control y sin '-' ni '$' al principio.
msg-agent-session-detached-help = Inicia la sesión y vuelve de inmediato, sin conectarte.
msg-agent-session-selector-help = La sesión: su nombre, o '$' y su ID entre comillas del shell.
msg-agent-session-attach-selector-help = La sesión: su nombre, '$' y su ID, o '@' y un ID de sesión nativo con --agent.
msg-agent-session-all-help = Añade las sesiones guardadas de los almacenes de agentes del punto.
msg-agent-session-detach-keys-help = La secuencia de teclas de desconexión con el formato de docker, o none.
msg-agent-session-prompt-help = Una instrucción con un salto de línea se introduce mediante pegado. Escribe después de '--' una instrucción que empiece por '-', por ejemplo: lptr agent session send task-1 -- "-v is a flag".
msg-agent-session-stdin-help = Lee la instrucción completa de la entrada estándar y envíala mediante pegado.
msg-agent-session-list-agent-help = Conserva solo las sesiones de este agente.
msg-file-agent-help = Inicia una sesión de agente en una carpeta de un punto. Una ruta inexistente o un archivo provocan un error antes de crear una sesión.
msg-file-agent-directory-help = La carpeta del punto: [<point>:]<directory>. Se siguen los enlaces a carpetas.
header-branch = RAMA
header-native = NATIVO
state-ended = ended
state-saved = saved
label-agent = Agente
label-branch = Rama
label-duration = Duración
label-holder-session = Sesión del proceso mantenedor
label-native-id = ID nativo
msg-agent-session-started = { $name }
msg-agent-session-sent =
    { $bytes ->
        [one] se envió { $bytes } byte
       *[other] se enviaron { $bytes } bytes
    }
msg-agent-session-interrupted = se envió la tecla de interrupción
msg-agent-session-stopped-signal = el agente terminó a causa de la señal { $signal }
msg-agent-session-stopped-code = el agente terminó por sí solo con el código { $code }
msg-agent-session-stopped-running = la sesión se cerró y el agente sigue en ejecución como proceso { $pid }
msg-agent-session-stopped-ended = se eliminó el registro de la sesión finalizada
msg-agent-session-resumed = la sesión { $name } volvió a iniciarse con la forma de reanudación de su tipo
msg-agent-attach-hint = te conectaste a la sesión de agente { $name }. Pulsa { $keys } para desconectarte.
msg-agent-attach-hint-off = te conectaste a la sesión de agente { $name }. La tecla de desconexión está desactivada.
msg-agent-session-detached = te desconectaste de la sesión de agente { $name }
msg-agent-session-ended-code = la sesión de agente finalizó: su agente salió con el código { $code }
msg-agent-session-ended-signal = la sesión de agente finalizó: su agente terminó con la señal { $signal }
msg-agent-session-ended-early = el agente de la sesión { $name } terminó antes de que te conectaras; consulta su estado de salida con: lptr agent session show { $args }
msg-agent-session-ended-early-resume = el agente de la sesión { $name } terminó antes de que te conectaras; consulta su estado de salida con: lptr agent session show { $args }; vuelve a iniciarlo con: lptr agent session attach { $args }
msg-agent-session-closed = se detuvo la sesión de agente { $name }
msg-agent-session-list-empty = no existe ninguna sesión de agente en el punto de destino; inicia una con: lptr agent session new
msg-agent-session-list-empty-here = no existe ninguna sesión de agente en este punto; inicia una con: lptr agent session new
msg-agent-holder-needs-restart = el proceso que mantiene las sesiones en el punto de destino usa otra versión. Reinícialo para usar sesiones de agente.
msg-agent-holder-needs-restart-here = el proceso que mantiene las sesiones en este punto usa otra versión. Reinícialo para usar sesiones de agente.
msg-agent-store-warning = no se pudieron leer las sesiones guardadas del agente { $agent }: { $detail }
msg-agent-saved-left-out =
    { $count ->
        [one] la lista omite { $count } sesión guardada anterior del agente { $agent }; conéctate a ella con: lptr agent session attach '@<native-id>' --agent { $agent }
       *[other] la lista omite { $count } sesiones guardadas anteriores del agente { $agent }; conéctate a una con: lptr agent session attach '@<native-id>' --agent { $agent }
    }
error-agent-unavailable = el ejecutable del agente no funciona: { $detail }; compruébalo con: lptr agent show
error-agent-not-a-terminal = este comando necesita un terminal para su entrada y su salida. Usa `agent session new -d` para iniciar una sesión sin terminal.
error-agent-holder-version = el proceso que mantiene las sesiones en el punto de destino usa una versión sin sesiones de agente. Reinícialo para iniciar una sesión de agente.
error-agent-holder-lost = el proceso que mantiene las sesiones en el punto de destino terminó y sus sesiones de agente terminaron con él; reinicia una sesión finalizada con: lptr agent session attach
error-agent-input-stalled = el agente no aceptó ninguna entrada durante 5 segundos; la entrada anterior permanece en el agente
error-agent-session-ended = el agente de esta sesión terminó; inícialo de nuevo con: lptr agent session attach
error-agent-no-resume-form = un agente de tipo custom no tiene forma de reanudación, por lo que su sesión no puede volver a iniciarse; inicia otra con: lptr agent session new
error-agent-native-id-unknown = se desconoce el ID de sesión nativo de esta sesión, por lo que no puede volver a iniciarse; inicia otra con: lptr agent session new
error-agent-not-a-git-tree = el directorio de la sesión no es un árbol de trabajo de git, por lo que --branch no se aplica
error-agent-tree-dirty = el directorio de la sesión tiene cambios en archivos con seguimiento; ejecuta commit o stash antes de --branch
error-agent-branch-not-found = la rama no existe; las ramas son: { $detail }
error-agent-checkout-failed = git checkout falló: { $detail }
error-agent-checkout-timeout = git checkout superó su límite de 60 segundos y el servicio lo detuvo. El directorio de la sesión puede estar entre dos ramas; compruébalo con: git status
error-agent-branch-name = no se acepta un nombre de rama que empiece por '-'
error-agent-git-unavailable = git no está en la ruta de búsqueda del servicio del punto de destino
error-agent-session-not-found = no existe ninguna sesión de agente con ese nombre o ID en el punto de destino. Para un ID, escribe '$' y el ID entre comillas del shell, por ejemplo '$3fa9c01b'.
error-agent-name-in-use = ya existe una sesión con ese nombre en el punto de destino; las sesiones de agente y de terminal comparten un espacio de nombres
usage-agent-session-cwd-absolute = la ruta «{ $path }» de --cwd no es absoluta; indica la ruta completa en el punto
usage-agent-session-native-agent = una sesión con la forma @<native-id> necesita --agent <agent>
usage-agent-session-watch-point = agent session list --watch solo sigue las sesiones de este punto. Ejecútalo sin un punto y sin --network.
usage-agent-session-watch-all = agent session list --watch no sigue las sesiones guardadas de los almacenes de agentes. Ejecútalo sin --all.
usage-agent-session-prompt-both = indica la instrucción como argumento o con --stdin, pero no de ambas formas
usage-agent-session-prompt-none = indica la instrucción como argumento o con --stdin
usage-agent-session-prompt-too-large = la instrucción contiene { $bytes } bytes; el límite es de 1000000 bytes
service-unit-written = archivo de unidad escrito: { $path }
service-unit-rewritten = archivo de unidad reescrito: { $path }; el servicio se reinicia con la ruta nueva
service-plist-rewritten = plist reescrito: { $path }; el servicio se reinicia con la ruta nueva
service-linger-refused = advertencia: el host rechazó la persistencia; el servicio se detiene al cerrar la última sesión hasta que se ejecute este comando: loginctl enable-linger { $user }
service-uninstalled = archivo de unidad eliminado: { $path }; el directorio de datos permanece
service-manager-started = se activó e inició { $name }
service-manager-stopped = se detuvo y desactivó { $name }; permanecerá detenido después de reiniciar el sistema
service-manager-restarted = se reinició { $name }
service-manager-line = gestor de servicios: { $kind }, { $fields }
service-manager-unknown = gestor de servicios: desconocido ({ $reason })
service-manager-not-installed = no instalado
service-manager-installed = instalado
service-manager-enabled = activado
service-manager-disabled = desactivado
service-manager-pid = PID { $pid }
service-manager-restarts = reinicios { $count }
service-manager-last-exit = último código de salida { $code }
service-manager-last-signal = última señal de salida { $signal }
service-binary-line = binario: { $path }, versión en disco { $disk }, en ejecución { $running }
service-binary-missing-line = binary: falta { $path }, en ejecución { $running }
service-value-unknown = desconocido
service-holder-line = holder: { $build }
msg-service-upgrade-help = Cambia el servicio instalado y el proceso que mantiene sus sesiones a la compilación en la ruta que indica la unidad. Todas las sesiones siguen activas.
msg-service-upgrade-json-help = Muestra el resultado como JSON.
msg-service-upgrade-not-installed = no hay ningún servicio instalado; no se cambió nada. Para instalar el servicio, ejecuta: lptr service install
msg-service-upgrade-outside-manager = hay un servicio en ejecución fuera del gestor de servicios; no se inicia otro servicio ni se cambió nada
msg-service-upgrade-other-binary = la unidad indica { $path }, que no es este programa; no se cambió nada
msg-service-upgrade-current = la compilación { $build } ya es la actual; no se cambió nada
msg-service-upgraded =
    { $count ->
        [one] el servicio pasó de { $before } a { $after }; { $count } sesión sigue activa
       *[other] el servicio pasó de { $before } a { $after }; { $count } sesiones siguen activas
    }
error-service-socket-not-started = { $error }; también falló el inicio de lptr-holder.socket después de detenerlo: { $start }
error-service-upgrade-count-unknown = no se conoce el número de sesiones: { $cause }
error-service-upgrade-sessions-open =
    { $count ->
        [one] hay una sesión abierta en este punto y esta actualización la finaliza; no se cambió nada
       *[other] hay { $count } sesiones abiertas en este punto y esta actualización las finaliza; no se cambió nada
    }
service-count-doubt-other-process = respondió un proceso que no es el proceso principal de la unidad
service-count-doubt-no-credential = el sistema no indicó ningún proceso para la conexión al servicio
service-count-doubt-no-answer = el servicio no dio ninguna respuesta utilizable
service-count-doubt-holder-lock = hay un proceso que mantiene las sesiones en ejecución y ningún servicio responde
service-count-doubt-holder-state = el servicio no puede enumerar las sesiones del proceso que las mantiene
msg-completions-help = Muestra el script de autocompletado de un intérprete de comandos. La tecla Tab completa entonces los comandos, los subcomandos y las opciones de lptr.
msg-completions-shell-help = El intérprete de comandos del script.
msg-service-other-build-notice = notice: el servicio usa la compilación { $service } y este lptr usa la compilación { $client }. Para cambiar el servicio a esta compilación, ejecuta: lptr service upgrade
service-manual-setup = { $reason }; a continuación se muestra el texto del archivo de unidad para una configuración manual
error-service-no-runtime-dir = XDG_RUNTIME_DIR no está definida; no se puede acceder a ningún gestor de servicios de usuario desde esta sesión
error-service-no-user-manager = no hay ningún gestor de usuario de systemd en este host ({ $condition })
service-condition-no-systemctl = systemctl no está en PATH
service-condition-manager-state = systemctl --user is-system-running respondió "{ $state }"
error-service-foreground = hay un servicio en ejecución fuera del gestor de servicios; detén primero ese servicio y ejecuta de nuevo el comando
error-service-not-installed = el servicio no está instalado; ejecuta: lptr service install
error-service-manager-failed = { $tool } finalizó con el código { $code }
error-service-manager-failed-detail = { $tool } finalizó con el código { $code }: { $detail }
error-service-manager-unsupported = el gestor de servicios de esta plataforma aún no es compatible; ejecuta: lptr service run
error-service-bootout-past-bound = launchd todavía mantiene el agente { $secs } segundos después de launchctl bootout; launchd informa de { $state }
error-service-start-silent = el servicio no respondió en los { $secs } segundos posteriores al inicio; el gestor de servicios informa de { $state }; consulta: lptr service status
error-service-sessions-open =
    { $count ->
        [one] hay una sesión abierta en este punto y este comando la finaliza; ejecútalo de nuevo con --force
       *[other] hay { $count } sesiones abiertas en este punto y este comando las finaliza; ejecútalo de nuevo con --force
    }
service-force-help = Finaliza las sesiones abiertas de este punto (Linux).
service-force-help-reinstall = Finaliza las sesiones abiertas de este punto cuando la instalación finaliza el proceso que mantiene las sesiones (Linux).
service-help-example = Ejemplo: { $command }.
service-run-about = Inicia el servicio en primer plano.
service-run-log-level-help = El nivel de registro de esta ejecución: info, debug o trace. RUST_LOG lo reemplaza; la clave log_level de service.toml es el valor predeterminado.
service-run-log-level-unknown = nivel de registro desconocido "{ $value }"; usa info, debug o trace
service-logs-about = Lee el registro del servicio en el registro del sistema.
service-logs-lines-help = Muestra las últimas N líneas (valor predeterminado: 100).
service-logs-follow-help = Continúa leyendo las líneas nuevas.
service-logs-since-help = Muestra las líneas posteriores a una duración (10m, 2h, 1d) o a una marca de tiempo (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS).
service-logs-since-invalid = "{ $value }" no es una duración (<N>m, <N>h, <N>d) ni una marca de tiempo (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS)
service-logs-json-help = Muestra un objeto JSON por línea.
error-service-sessions-unknown = no se conoce el número de sesiones: el servicio no proporcionó ningún número en { $secs } segundos, o un proceso que mantiene sesiones se ejecuta sin el servicio; este comando puede finalizar sesiones abiertas; ejecútalo de nuevo con --force
error-service-no-home = HOME no está definida; se desconoce la carpeta de la unidad
error-service-io-run-tool = no se puede ejecutar { $tool }: { $error }
error-service-io-binary-path = no se puede leer la ruta del binario en ejecución: { $error }
error-service-io-create-folder = no se puede crear { $path }: { $error }
error-service-io-write-file = no se puede escribir { $path }: { $error }
error-service-io-remove-file = no se puede eliminar { $path }: { $error }
error-service-tool-missing = { $tool } no está en PATH; el registro del servicio se lee con esa herramienta
error-service-busy = el servicio no aceptó la conexión. Reinícialo con: lptr service run

# The management of an EasyTier network
usage-network-duplicate-peer = la URL del peer { $url } aparece dos veces
error-network-type-exists = este punto ya tiene una red de tipo { $type }. Un punto admite una sola red de este tipo.
error-network-type-unsupported = la red { $name } es una red Tailcat y no permite establecer un vínculo a través de ella. Vincula los puntos a través de Local, Tailscale o EasyTier.
usage-network-relay = el valor de retransmisión "{ $value }" no es "public" ni un nombre DNS
msg-network-add-tailcat-help = Añade una red Tailcat. No necesita una cuenta ni un servidor de control.
msg-network-add-relay-help = La fuente de retransmisión: "public" para los servidores de retransmisión gratuitos de Tailscale, o el nombre DNS de tu servidor de retransmisión. El valor predeterminado es "public".
msg-network-tailcat-notice =
    notice: esta red usa los servidores de retransmisión gratuitos de Tailscale (tailcat.dev).
      Limitan la velocidad de transferencia y no garantizan la disponibilidad. Tailscale puede cancelar el acceso en cualquier momento.
      Un servidor de retransmisión ve las claves de túnel, las direcciones de red y los momentos de transmisión de tus puntos.
      No puede leer tus datos: LoopTier cifra todos los datos de extremo a extremo.
      Un servidor de retransmisión propio: lptr network set <name> --relay <host>
label-cause = Causa
label-tunnel-address = Dirección del túnel
label-relay = Retransmisión
label-relay-region = Región de retransmisión
msg-network-state = "{ $name }": { $state }
msg-network-restarted = se reinició "{ $name }" ({ $state })
msg-network-sessions-closed = sesiones cerradas: { $count }
error-network-stopped = la red "{ $name }" tiene el estado stopped. Ejecuta `lptr network up { $name }` para iniciarla.
msg-network-up-help = Inicia la instancia de un perfil de red con el estado stopped.
msg-network-down-help = Detén la instancia de un perfil de red y mantén el perfil en el estado stopped. Las sesiones a través de la red terminan.
msg-network-reconnect-help = Reinicia la instancia de un perfil de red. Las sesiones a través de la red terminan.
msg-network-add-peer-help = Una URL de peer a la que conectarse. Repite la opción para añadir más peers. Sin un peer, el perfil es el primer nodo de la red.
msg-network-set-help = Cambia los campos de un perfil de red. Una instancia en ejecución se reinicia y sus sesiones terminan.
msg-network-set-name-help = El nuevo nombre visible del perfil.
msg-network-set-secret-help = Lee el nuevo secreto de red desde la entrada estándar.
msg-network-set-peer-help = Una URL de peer de la lista nueva. Repite la opción para añadir más peers. La lista reemplaza la lista almacenada.
msg-network-set-address-help = La nueva dirección virtual: "auto" o un CIDR.
msg-network-remove-help = Elimina un perfil de red junto con su instancia, su carpeta de estado y sus registros de ruta. Las sesiones a través de la red terminan.
usage-network-set-no-field = network set necesita al menos un campo: --name, --secret-stdin, --peer, --address o --hostname
msg-network-changed = campos modificados: { $fields }
msg-network-peer-url = Peer: { $url }
msg-network-peer-status = Peer: { $url } ({ $status })
msg-network-peer-cause = Peer: { $url } ({ $status }: { $cause })
label-enabled = Activado
header-path = RUTA

# The login and the management of a Tailscale network
label-login-url = URL de inicio de sesión
label-control = Control
label-health = Estado general
label-control-server = Servidor de control
msg-network-login-help = Inicia la sesión del nodo de una red Tailscale. El comando muestra la URL de inicio de sesión y espera hasta que el nodo se una a la red.
msg-network-logout-help = Cierra la sesión del nodo de una red Tailscale. El servidor de control hace que caduque la clave del nodo. Las sesiones a través de la red terminan.
msg-network-login-key-help = Lee una clave de autenticación desde la entrada estándar. El nodo se une sin un navegador.
msg-network-login-timeout-help = El tiempo máximo de espera en segundos. El valor predeterminado es 0: sin límite. El inicio de sesión continúa después del límite.
msg-network-login-url = Inicia sesión en: { $url }
msg-network-login-state = "{ $name }": { $state }
msg-network-login-done = joined "{ $name }" ({ $state }): { $ips }
msg-network-login-joined = la red "{ $name }" tiene el estado joined; no se modificó nada. Para iniciar sesión de nuevo, ejecuta `lptr network logout { $name }` y después `lptr network login { $name }`.
msg-network-login-hint = Ejecuta `lptr network login { $name }` para iniciar sesión.
msg-network-logout-done = se cerró la sesión de "{ $name }" ({ $state })
msg-network-logout-key-stays = el equipo { $hostname } permanece en el servidor de control con una clave válida. Un administrador puede eliminarlo allí.
msg-network-identity-changed = la identidad del nodo cambió: el servidor de control contiene un equipo nuevo; el equipo anterior permanece caducado hasta que un administrador lo elimine
error-login-failed = el inicio de sesión falló: { $detail }
error-login-timeout = el inicio de sesión no terminó en { $secs } segundos. El inicio de sesión continúa. Ejecuta `lptr network show { $name }` para consultar la URL de inicio de sesión.
error-logout-failed = el cierre de sesión falló: { $detail }. La clave del nodo sigue siendo válida en el servidor de control.
error-needs-auth = la red "{ $name }" tiene el estado { $state }. Ejecuta `lptr network login { $name }` para iniciar sesión.
error-control-server-change = no se puede cambiar el servidor de control de una red. Ejecuta `lptr network logout` y después `lptr network login`, o ejecuta `lptr network remove` y después `lptr network add`.
msg-network-set-hostname-help = El nombre de host nuevo de un nodo Tailscale. El nodo lo aplica mientras se ejecuta y sus sesiones permanecen.
msg-network-set-relay-help = La nueva fuente de retransmisión de una red Tailcat: "public" para los servidores de retransmisión gratuitos de Tailscale, o el nombre DNS de tu servidor de retransmisión. El servidor de túnel se reinicia.
msg-network-relay-changed =
    warning: el token de esta red cambió. Un punto que solo tenga el token anterior no tiene ninguna ruta Tailcat.
      Cada punto vinculado necesita la misma fuente de retransmisión. Hasta entonces, cada punto rechaza la oferta del otro con la causa "relay_differs".
error-join-failed-relay-saved =
    error al unirse: { $detail }. La nueva fuente de retransmisión está guardada y se usará en el próximo inicio.
    { msg-network-relay-changed }
