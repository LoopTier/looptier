# Italian locale for the LoopTier CLI.
# Source of truth: locales/en/lptr.ftl. Keep keys in the same order.

# -- Field labels --
label-point-id = ID punto
label-name = Nome
label-public-key = Chiave pubblica
label-key-residency = Residenza della chiave
label-can-control = Può controllare
label-can-be-controlled = Può essere controllato
label-capabilities = Funzionalità
bool-yes = sì
bool-no = no
capabilities-none = nessuna
residency-software = software
residency-secure-enclave = Secure Enclave

# -- Error prefix --
error-prefix = errore

# -- Daemon and identity errors --
error-trust-store = errore dell'archivio di attendibilità: { $detail }
error-lock-held = un'altra istanza del servizio è in esecuzione in questa directory dei dati
error-io = { $context }: { $detail }
error-corrupt-identity = il file di identità è corrotto: { $path }: { $detail }
error-missing-key-with-trust = il file della chiave è mancante: { $path }. Esiste un file di attendibilità, quindi il servizio non crea una nuova identità. Ripristinare il file della chiave o rimuovere il file di attendibilità per ricominciare da zero.
error-loose-permissions = il file della chiave { $path } ha permessi { $mode }; è necessario rimuovere l'accesso di gruppo e di altri utenti. Eseguire: chmod go= { $path }
error-loose-dir-permissions = la directory di identità { $path } ha permessi { $mode }; è necessario rimuovere l'accesso di gruppo e di altri utenti. Eseguire: chmod go= { $path }
error-identity-exists = il file di identità esiste già: { $path }
error-identity-v1 = l'identità è nel formato ritirato della versione 1. Spostare altrove questi tre elementi, quindi riavviare il servizio: { $identity }, { $trust }, { $paths }. I profili di rete restano. Collegare di nuovo i dispositivi dopo lo spostamento.
error-identity-signer-unavailable = il file di identità { $path } specifica il firmatario "{ $signer }". Questa identità richiede il programma che l'ha creata. Il servizio non creerà una nuova identità.

# -- Informational messages --
error-no-data-dir = impossibile determinare la directory dei dati
error-unexpected-reply = risposta imprevista
error-accept = errore di accettazione: { $detail }
warn-discovery-unavailable = { $detail }; il rilevamento non è disponibile per questa esecuzione, il servizio continua senza di esso

# -- Discovery output --
header-point = PUNTO
header-address = INDIRIZZO
header-port = PORTA
msg-no-points-found = nessun punto trovato

# -- Ping output --
msg-ping-reply = risposta
msg-ping-timeout = timeout
msg-ping-summary = { $sent } sonde inviate, { $received } ricevute
msg-ping-rtt-label = rtt
msg-ping-no-answer = il peer non ha risposto

# -- Paths output --
header-network = RETE
header-latency = LATENZA
msg-no-paths = nessun percorso

# -- IPC errors --
error-no-link = non esiste alcun collegamento con il punto di destinazione. Eseguire prima `lptr control request <point>`.
error-prefix-empty = l'argomento del punto è vuoto
error-prefix-too-long = l'argomento del punto è troppo lungo ({ $len } caratteri, massimo { $max })
error-prefix-too-short = il prefisso del punto è troppo corto ({ $len } caratteri, minimo { $min })
error-prefix-not-base32 = l'argomento del punto contiene caratteri esterni all'alfabeto base32
error-already-pending = una richiesta di collegamento è già in sospeso
error-link-exists = esiste già un collegamento con la destinazione
error-peer-link-exists = { $peer } segnala un collegamento esistente. Eseguire `lptr grant revoke` su quel punto, quindi inviare di nuovo la richiesta.
error-cooldown-active = periodo di attesa attivo: mancano { $remaining } secondi al prossimo tentativo
error-request-not-found = richiesta non trovata: { $id }
error-wrong-state = la richiesta { $id } è nello stato { $state }, previsto { $expected }
error-wrong-pick = scelta di verifica errata. Il collegamento non è stato completato.
error-verification-timeout = la finestra di verifica è scaduta
error-peer-binding-mismatch = l'identità del peer non corrisponde alla destinazione
error-target-not-found = nessuna destinazione trovata per "{ $prefix }" nel risultato del rilevamento
error-version-mismatch = mancata corrispondenza di versione: client v{ $client_v }, server v{ $server_v }. Riavviare il servizio dopo un aggiornamento.
error-unknown-command = comando sconosciuto "{ $cmd }". Il servizio potrebbe essere una versione precedente. Riavviarlo dopo un aggiornamento.

# -- Transport errors --
error-transport = errore di trasporto: { $detail }
error-transport-daemon-unavailable = il demone DNS-SD non è disponibile: { $detail }
error-transport-registration-failed = registrazione DNS-SD non riuscita: { $detail }
error-transport-browse-failed = ricerca DNS-SD non riuscita: { $detail }
error-transport-all-unreachable = tutti gli indirizzi del peer non sono raggiungibili
error-transport-bind-failed = bind non riuscito sulla porta { $port }: { $detail }
error-transport-bind-failed-no-port = bind non riuscito: { $detail }
error-transport-unknown-network = rete sconosciuta "{ $detail }"; è disponibile solo "local"

# -- Status screen --
status-service-line = servizio: { $state } (v{ $version }, tempo di attività { $uptime }s)
status-links-line = collegamenti: { $control } controllo, { $grant } autorizzazione, { $online } online
status-discovery-line = rilevamento: annuncio { $adv }
service-status-stopped = servizio: arrestato. Avviare con: lptr service run
service-status-not-responding = servizio: non risponde
msg-wrong-pick = scelta errata: il collegamento non è stato completato
msg-request-ended = richiesta { $id } { $state }

# -- Link messages --
msg-overlay-peer-id = peer: { $peer }
msg-verification-emoji = { $emoji } - { $secs }s
header-status = STATO
header-last-seen = ULTIMO AVVISTAMENTO
msg-no-control-links = nessun collegamento di controllo
msg-no-grants = nessuna autorizzazione
msg-no-grant-requests = nessuna richiesta in sospeso
status-online = online
status-offline = offline
msg-link-complete = collegamento completato con { $peer }
msg-link-failed = collegamento non riuscito: { $detail }
msg-point-removed = punto rimosso
msg-point-removed-hint = per collegare di nuovo il punto, eseguire `lptr control request <point>` o `lptr grant add <point>`
msg-pick-prompt = Scegliere 1, 2 o 3:
msg-link-denied-or-failed = la destinazione ha rifiutato o la verifica non è riuscita
msg-link-cancelled = la richiesta di collegamento è stata annullata
msg-link-cancelled-by-requester = il richiedente ha annullato la richiesta di collegamento
msg-handshake-rejections-one = 1 handshake rifiutato nell'ultimo secondo
msg-handshake-rejections = { $count } handshake rifiutati nell'ultimo secondo
error-ping-connection-failed = connessione al peer non riuscita

# -- Client connector errors --
error-no-service = nessun servizio è in esecuzione. Avviarlo con: lptr service run
error-service-no-reply =
    { $secs ->
        [one] il servizio non ha risposto entro { $secs } secondo. Riavviarlo con: lptr service run
       *[other] il servizio non ha risposto entro { $secs } secondi. Riavviarlo con: lptr service run
    }
error-lost-connection = connessione al servizio persa
error-protocol = errore di protocollo: { $detail }
error-invalid-pick-number = numero di scelta non valido

# -- Internal error codes --
error-internal = errore interno: { $detail }
error-handshake = errore di handshake: { $detail }
error-invalid-params = parametri del comando non validi
error-expected-input = previsto un messaggio di input di scelta
error-wire-responder-exited = il risponditore del collegamento è uscito prima che lo scambio si completasse
error-peer-rejected = il peer ha rifiutato la connessione. Il peer potrebbe aver rimosso questo dispositivo. Eseguire `lptr point remove <point>` e inviare una nuova `lptr control request`.
error-dial-failed = connessione non riuscita: { $detail }
error-dial-walk-timeout =
    { $secs ->
        [one] nessun candidato ha risposto entro { $secs } secondo
       *[other] nessun candidato ha risposto entro { $secs } secondi
    }

# -- Network output --
header-type = TIPO
header-state = STATO
header-peer-name = NOME
header-presence = PRESENZA
label-state = Stato
label-type = Tipo
label-interface-type = Tipo di interfaccia
label-interface-name = Nome dell'interfaccia
label-local-ip = IP locale
label-discovery = Rilevamento
label-permission = Autorizzazione
label-settings-path = Impostazioni
label-ips = IP
label-tailnet = Tailnet
label-auth-state = Stato di autenticazione
label-virtual-ip = IP virtuale
label-hostname = Nome host
label-network-name = Nome della rete
label-version = Versione
msg-network-peers-title = Peer di rete
msg-no-network-peers = nessun peer di rete
msg-network-added = aggiunta "{ $name }" ({ $state })
error-unknown-network-name = rete sconosciuta "{ $name }"; profili noti: { $known }
error-peers-local = `network peers` non si applica a local. Usare invece `point discover`.
error-secret-empty = il segreto è vuoto; inviarlo tramite stdin
error-duplicate-name = esiste già un profilo denominato "{ $name }"
error-join-failed = adesione non riuscita: { $detail }

# -- SAS emoji names (64 entries, protocol v1) --
emoji-00 = cane
emoji-01 = gatto
emoji-02 = leone
emoji-03 = cavallo
emoji-04 = unicorno
emoji-05 = maiale
emoji-06 = elefante
emoji-07 = coniglio
emoji-08 = panda
emoji-09 = gallo
emoji-10 = pinguino
emoji-11 = tartaruga
emoji-12 = pesce
emoji-13 = polpo
emoji-14 = farfalla
emoji-15 = fiore
emoji-16 = albero
emoji-17 = cactus
emoji-18 = fungo
emoji-19 = globo
emoji-20 = luna
emoji-21 = nuvola
emoji-22 = fuoco
emoji-23 = banana
emoji-24 = mela
emoji-25 = fragola
emoji-26 = mais
emoji-27 = pizza
emoji-28 = torta
emoji-29 = cuore
emoji-30 = faccina sorridente
emoji-31 = robot
emoji-32 = cappello
emoji-33 = occhiali
emoji-34 = chiave inglese
emoji-35 = babbo natale
emoji-36 = pollice alzato
emoji-37 = ombrello
emoji-38 = clessidra
emoji-39 = orologio
emoji-40 = regalo
emoji-41 = lampadina
emoji-42 = libro
emoji-43 = matita
emoji-44 = graffetta
emoji-45 = forbici
emoji-46 = lucchetto
emoji-47 = chiave
emoji-48 = martello
emoji-49 = telefono
emoji-50 = bandiera
emoji-51 = treno
emoji-52 = bicicletta
emoji-53 = aeroplano
emoji-54 = razzo
emoji-55 = trofeo
emoji-56 = palla
emoji-57 = chitarra
emoji-58 = trombetta
emoji-59 = campana
emoji-60 = ancora
emoji-61 = cuffie
emoji-62 = cartella
emoji-63 = puntina

# -- Link and grant output --
header-link = COLLEGAMENTO
header-kind = TIPO
header-request-id = ID
header-remaining = RIMANENTE
header-since = DAL
header-granted = CONCESSA
header-processes = PROCESSI
link-none = -
link-control = controllo
link-grant = autorizzazione
link-both = entrambi
kind-control = controllo
kind-grant = autorizzazione
error-no-grant = non esiste alcuna autorizzazione per quel punto
error-no-provider = il punto di destinazione non fornisce la funzionalità { $capability }
msg-grant-exists = { $peer } controlla già questo punto
msg-grant-complete = { $peer } può ora controllare questo punto
msg-grant-revoked = l'autorizzazione concessa a { $peer } ({ $name }) è stata revocata
msg-grant-revoke-counts = sessioni chiuse: { $sessions }, processi terminati: { $processes }
label-granted = Concessa
label-status = Stato
label-address = Indirizzo
label-network = Rete
label-processes = Processi
status-requests-line = richieste: { $pending } in sospeso
status-sessions-line = sessioni: { $sessions }
status-processes-line = processi: { $processes }

# -- Removed commands --
usage-removed-use-control = questo comando è stato rimosso. Usare invece `control`.
usage-removed-use-grant = questo comando è stato rimosso. Usare invece `grant`.
usage-point-list-removed = `point list` è stato rimosso. Usare `control list`, `grant list` o `point discover`.

msg-discovery-no-point = nessun punto nelle vicinanze
msg-discovery-points-nearby = { $count } punti nelle vicinanze

# -- The terminal command --
error-cwd-missing = la directory di lavoro non esiste sul punto di destinazione
error-cwd-unreadable = il punto di destinazione non può leggere quella directory di lavoro
error-spawn-failed = il punto di destinazione non è riuscito ad avviare il comando
error-session-lost = la connessione al punto di destinazione si è interrotta
error-exec-no-words = nessun comando segue `--`
error-service-stopped-mid-stream = il servizio si è arrestato mentre il comando era in esecuzione
msg-exec-ended-by-signal = il comando è terminato con il segnale { $number } ({ $name })
msg-exec-stopped = il comando si è arrestato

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
header-controller = CONTROLLANTE
header-started = AVVIATO
header-command = COMANDO
msg-no-processes = nessun processo
error-process-not-found = nessun processo di questo servizio ha quell'ID
state-starting = avvio
state-running = esecuzione
state-ending = terminazione
kind-terminal = terminale
kind-agent = agente
label-process-id = ID processo
label-controller = Controllante
label-started = Avviato
label-command = Comando
label-directory = Directory
label-pid = PID
msg-process-stopped = il processo { $id } è terminato con il segnale { $number } ({ $name })
msg-process-exited = the process { $id } ended by itself with code { $code }
msg-process-still-running = the terminal session { $id } ended, and its shell still runs as process { $pid }
label-session = Session
