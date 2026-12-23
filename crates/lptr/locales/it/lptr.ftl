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
error-invalid-params-detail = parametri del comando non validi: { $detail }
error-expected-input = previsto un messaggio di input di scelta
error-wire-responder-exited = il risponditore del collegamento è uscito prima che lo scambio si completasse
error-peer-rejected = il peer ha rifiutato la connessione. Il peer potrebbe aver rimosso questo dispositivo. Eseguire `lptr point remove <point>` e inviare una nuova `lptr control request`.
error-dial-failed = connessione non riuscita: { $detail }
error-dial-walk-timeout =
    { $secs ->
        [one] nessun candidato ha risposto entro { $secs } secondo
       *[other] nessun candidato ha risposto entro { $secs } secondi
    }
error-peer-version =
    { $upgrade ->
        [self] il peer usa la versione del protocollo { $theirs } e questo punto usa la versione del protocollo { $ours }. Aggiornare lptr su questo punto.
       *[peer] il peer usa la versione del protocollo { $theirs } e questo punto usa la versione del protocollo { $ours }. Aggiornare lptr sul peer.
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
header-shell = INTERPRETE
header-directory = DIRECTORY
header-created = CREATA
header-attached = CONNESSI
msg-terminal-list-empty = nessuna sessione terminale è in esecuzione sul punto di destinazione
msg-terminal-holder-needs-restart = il processo che mantiene le sessioni terminali sul punto di destinazione usa una versione diversa. Riavviare il processo per usare le sue sessioni terminali.
error-session-not-found = nessuna sessione terminale con quel nome o ID è in esecuzione sul punto di destinazione. Per un ID, scrivere '$' e l'ID insieme tra apici singoli, come '$3fa9c01b'.
error-result-not-found = nessun risultato associato a quell'identificatore è in attesa sul punto di destinazione. Un risultato può essere letto una sola volta e viene rimosso al termine della sua sessione terminale.
error-result-restarted = questa lettura del risultato è terminata perché il processo che mantiene le sessioni sul punto di destinazione è stato riavviato. Eseguire di nuovo il comando per leggere il risultato.
error-name-in-use = una sessione terminale con quel nome è già in esecuzione sul punto di destinazione
error-shell-invalid = l'interprete dei comandi non esiste sul punto di destinazione o non può essere eseguito
error-pty-unavailable = il punto di destinazione non è riuscito ad aprire un dispositivo terminale
error-resource-exhausted = il punto di destinazione non ha processi o descrittori di file liberi per la sessione
error-size-too-large = le dimensioni del terminale superano i limiti: da 1 a 10000 colonne, da 1 a 10000 righe e al massimo 16 MiB per le celle
error-holder-version = il processo che mantiene le sessioni terminali sul punto di destinazione usa una versione diversa. Riavviare il processo per usare le sue sessioni terminali.
error-holder-lost = il processo che mantiene le sessioni terminali sul punto di destinazione è terminato e le sue sessioni terminali non sono più disponibili
error-holder-lock = il processo che mantiene le sessioni sul punto conserva ancora il proprio blocco 5 secondi dopo l'arresto. I suoi processi possono essere ancora in esecuzione; arrestarlo di nuovo più tardi.
error-holder-unavailable = il processo che mantiene le sessioni sul punto di destinazione non è stato avviato. Il log del servizio sul punto di destinazione indica la causa.
error-control-client = un client di controllo non invia tasti
error-not-a-terminal = questo comando richiede un terminale in input e in output. Usare `terminal new -d` per avviare una sessione senza terminale.
error-detach-keys-invalid = la sequenza di tasti di disconnessione "{ $keys }" non è valida. Usare un elenco di tasti separati da virgole, come ctrl-\,d, o il valore none.
error-config-invalid = il file di configurazione { $path } contiene un valore non valido per { $key }
msg-attach-hint = connessione stabilita con la sessione terminale { $name }. Premere { $keys } per disconnettersi.
msg-attach-hint-off = connessione stabilita con la sessione terminale { $name }. Il tasto di disconnessione è disattivato.
msg-detach-pending = tasto di disconnessione: completare { $keys } o premere un altro tasto per inviarli entrambi
msg-detached = connessione alla sessione terminale { $name } terminata
msg-session-ended-code = la sessione terminale è terminata: il suo interprete dei comandi è uscito con il codice { $code }
msg-session-ended-signal = la sessione terminale è terminata: il suo interprete dei comandi è terminato con il segnale { $signal }
msg-session-stopped = la sessione terminale { $name } è stata arrestata
msg-session-ended-still-running = la sessione terminale è terminata: il suo interprete dei comandi è ancora in esecuzione come processo { $pid }
label-session-id = ID sessione
label-shell = Interprete
label-created = Creata
label-attached = Connessi
label-creator = Creatore
label-client = Client
kind-interactive = interattivo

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
msg-process-exited = il processo { $id } è terminato da solo con il codice { $code }
msg-process-still-running = la sessione terminale { $id } è terminata e il suo interprete dei comandi è ancora in esecuzione come processo { $pid }
label-session = Sessione

## The default Point and the network flag (English until the translation lands)
error-config-read = impossibile leggere il file di configurazione { $path }: { $detail }
error-config-syntax = il file di configurazione { $path } non è un documento TOML valido. Correggere il file o rimuoverlo.
error-config-write = impossibile scrivere il file di configurazione { $path }: { $detail }
error-no-config-dir = impossibile determinare la directory di configurazione. Impostare LPTR_CONFIG_DIR su una directory.
error-no-default-point = non è stato specificato alcun punto, LPTR_POINT non è impostata e non è impostato alcun punto predefinito. Specificare un punto o impostarne uno predefinito con `lptr point use <point>`.
error-no-path-on-network = nessun percorso conduce al punto tramite la rete { $network }. Reti con un percorso: { $available }
error-point-ambiguous = "{ $prefix }" corrisponde a più di un punto: { $matches }. Specificare altri caratteri dell'ID punto.
error-point-source-config = il punto proviene dal punto predefinito in { $path }. Eseguire `lptr point use <point>` per impostare un altro punto predefinito o `lptr point use --clear`.
error-point-source-env = il punto "{ $value }" proviene dalla variabile LPTR_POINT. Modificare la variabile o rimuoverla dall'ambiente.
error-point-unknown = nessun punto controllato da questo punto corrisponde a "{ $prefix }". Eseguire `lptr control list` per visualizzarli.
error-session-on-other-network = la sessione con il punto viene eseguita tramite la rete { $network } e ha un flusso aperto. Terminare prima tale flusso oppure omettere --network.
header-active = ATTIVO
state-draining = svuotamento
msg-default-point-cleared = il punto predefinito { $name } ({ $short }) è stato rimosso. Ora non è impostato alcun punto predefinito.
msg-default-point-none = non è impostato alcun punto predefinito
msg-default-point-none-set = non era impostato alcun punto predefinito
msg-default-point-removed = il punto rimosso era il punto predefinito. Ora non è impostato alcun punto predefinito.
msg-default-point-set = il punto predefinito è ora { $name } ({ $short })
msg-default-point-show = punto predefinito: { $name } ({ $short }), origine: { $source }
msg-default-point-show-env = punto predefinito: { $value }, origine: { $source }
msg-point-from-config = Punto: { $name } ({ $short })
msg-point-from-env = Punto: { $value } (LPTR_POINT)

# Remote files
error-file-exists = { $path } esiste già
error-file-hash-mismatch = lo SHA-256 di { $path } differisce tra le due estremità
error-file-io = l'operazione sul file non è riuscita in { $path } (errore { $errno })
error-file-name-invalid = il nome non è valido sul punto di destinazione: { $path }
error-file-no-space = il disco è pieno (ENOSPC) in { $path }
error-file-not-a-file = { $path } non è un file
error-file-not-a-folder = { $path } non è una cartella
error-file-not-empty = la cartella { $path } non è vuota
error-file-not-found = { $path } non esiste sul punto di destinazione
error-file-permission-denied = permesso negato: { $path }
error-file-protected-folder = macOS protegge { $path }. Sul punto di destinazione, consentire LoopTier in Impostazioni di Sistema > Privacy e sicurezza > File e cartelle
error-file-special = { $path } è una FIFO, un dispositivo o un socket
error-file-target-silent = il punto di destinazione non ha inviato nulla per 10 secondi, quindi il comando si è fermato
header-modified = MODIFICATO
header-size = DIMENSIONE
kind-file = file
kind-folder = cartella
kind-link = collegamento
kind-other = altro
label-children = Elementi
label-kind = Tipo
label-mode = Modalità
label-modified = Modificato
label-path = Percorso
label-size = Dimensione
label-target = Destinazione del collegamento
msg-file-moved = { $from } spostato in { $to }
msg-file-plan-more = e altri { $count } percorso/i
msg-file-plan-move = sposterebbe { $path }
msg-file-plan-remove = rimuoverebbe { $path }
msg-file-progress = { $bytes } byte, { $rate } byte/s, { $secs } s
msg-file-removed = { $path } rimosso: { $count } percorso/i in totale
msg-file-rm-stopped = rimozione di { $path } interrotta: { $count } percorso/i rimosso/i, il resto resta
msg-file-rm-stopped-no-count = rimozione interrotta. Il punto di destinazione non ha inviato un conteggio entro 5 secondi.
msg-file-tree-skipped = { $status } { $rel }: { $reason }
usage-file-json-stdout = --json non funziona con - come file locale. Omettere --json oppure indicare un file locale.
usage-file-mv-cross-point = file mv opera su un solo punto. L'origine e la destinazione indicano due punti.
usage-file-mv-empty-path = file mv richiede un percorso su entrambi i lati. Un percorso vuoto non indica alcun file. Per indicare la cartella home, scrivere ~.
usage-file-recursive-stdin = - (stdin) non funziona con --recursive. Indicare una cartella locale.
usage-file-recursive-stdout = - (stdout) non funziona con --recursive. Indicare una cartella locale.
usage-file-rm-empty-path = file rm richiede un percorso. Un percorso vuoto non indica alcun file. Per indicare la cartella home, scrivere ~.

# Clipboard
error-clipboard-busy = gli appunti del punto sono occupati; eseguire di nuovo il comando
error-clipboard-empty = gli appunti del punto sono vuoti
error-clipboard-empty-text = il testo è vuoto; svuotare gli appunti non è un comando
error-clipboard-hash-mismatch = l'elemento degli appunti è cambiato durante il trasferimento e il suo hash non corrisponde; eseguire di nuovo il comando
error-clipboard-image-only = gli appunti del punto contengono un'immagine e nessun testo; usare --image <path> per salvare l'immagine
error-clipboard-image-stdout-json = --json e --image - scrivono entrambi sull'output standard; indicare a --image un percorso di file
error-clipboard-no-data-control = la sessione grafica del punto non dà al servizio alcun accesso agli appunti; una sessione GNOME non offre il protocollo data-control
error-clipboard-no-display = il punto non ha una sessione grafica, quindi non ha appunti; accedere a una sessione desktop sul punto
error-clipboard-no-text = indicare il testo, --stdin oppure --file <path>
error-clipboard-not-png = l'immagine non è un file PNG; gli appunti accettano solo immagini PNG
error-clipboard-not-text = il testo non è UTF-8 valido; gli appunti accettano solo testo UTF-8
error-clipboard-pasteboard-denied = macOS ha rifiutato la lettura del pasteboard; consentire il servizio nell'impostazione «Incolla da altre app»
error-clipboard-text-and-input = con --stdin o --file, indicare solo il punto
error-clipboard-watch-image-folder = con --watch, --image accetta una cartella, non -
msg-clipboard-progress = { $bytes } byte, { $rate } byte/s, { $secs } s
msg-clipboard-watch-busy = una modifica è stata saltata: gli appunti del punto sono rimasti occupati
msg-clipboard-watch-item = seq { $seq } da { $origin }: { $type }, { $size } byte
msg-clipboard-watch-mixed = seq { $seq } da { $origin }: testo, { $text } byte, e immagine, { $image } byte
msg-clipboard-watch-skipped = seq { $seq } da { $origin }: un elemento nascosto o transitorio è stato saltato; --include-concealed lo mostra

# The service commands and the watch form
error-service-older = il servizio usa una versione precedente rispetto a questa riga di comando. Riavviarlo dopo un aggiornamento.
header-change = MODIFICA
kind-change-added = aggiunta
kind-change-updated = aggiornata
kind-change-removed = rimossa
error-watch-lagged = il monitoraggio è rimasto indietro rispetto alle modifiche del servizio. Avviarlo di nuovo per ottenere uno stato aggiornato.
error-terminal-list-watch-point = terminal list --watch segue solo le sessioni di questo punto. Eseguirlo senza un punto e senza --network.
msg-terminal-holder-running = il processo che mantiene le sessioni terminali di questo punto è in esecuzione
msg-terminal-holder-absent = nessun processo che mantiene le sessioni terminali è in esecuzione su questo punto
msg-terminal-list-empty-here = nessuna sessione terminale è in esecuzione su questo punto
msg-terminal-holder-needs-restart-here = il processo che mantiene le sessioni terminali di questo punto usa un'altra versione. Riavviare il processo per usare le sue sessioni terminali.
msg-terminal-list-watch-help = Visualizzare lo stato, quindi ogni modifica, fino all'arresto del comando. Il monitoraggio segue solo questo punto: LPTR_POINT e il punto predefinito non si applicano.

# -- The session holder --
msg-holder-help = Riavviare o arrestare il processo che mantiene le sessioni di un punto.
msg-holder-restart-help = Passare il processo che mantiene le sessioni di un punto al binario installato senza arrestarlo. Ogni sessione mantiene l'interprete, lo schermo e la cronologia di scorrimento.
msg-holder-restart-force-help = Quando un controllo non riesce, arrestare il vecchio processo e terminare le sue sessioni. La richiesta successiva avvia quindi un nuovo processo.
msg-holder-restart-dry-run-help = Eseguire solo i controlli del riavvio e non modificare nulla.
msg-holder-stop-help = Arrestare il processo che mantiene le sessioni di un punto e terminare tutte le sue sessioni terminali e dell'agente.
msg-holder-stop-force-help = Terminare le sessioni aperte insieme al processo che le mantiene.
msg-holder-stop-dry-run-help = Elencare le sessioni terminate dall'arresto e non arrestare nulla.
msg-holder-restarted =
    { $count ->
        [one] il processo che mantiene le sessioni è passato da { $before } a { $after } senza arrestarsi, con { $count } sessione, in { $millis } ms
       *[other] il processo che mantiene le sessioni è passato da { $before } a { $after } senza arrestarsi, con { $count } sessioni, in { $millis } ms
    }
msg-holder-restart-forced =
    { $count ->
        [one] il controllo non è riuscito, quindi il vecchio processo è stato arrestato e { $count } sessione è terminata; un nuovo processo serve il punto
       *[other] il controllo non è riuscito, quindi il vecchio processo è stato arrestato e { $count } sessioni sono terminate; un nuovo processo serve il punto
    }
msg-holder-none = nessun processo che mantiene le sessioni è in esecuzione sul punto
msg-holder-stopped =
    { $count ->
        [one] il processo che mantiene le sessioni è stato arrestato e { $count } sessione è terminata
       *[other] il processo che mantiene le sessioni è stato arrestato e { $count } sessioni sono terminate
    }
msg-holder-stop-dry-run =
    { $count ->
        [0] l'arresto non termina alcuna sessione
        [one] l'arresto termina { $count } sessione:
       *[other] l'arresto termina { $count } sessioni:
    }
msg-holder-session = { $name } (${ $id }), { $kind }
msg-holder-session-terminal = una sessione terminale
msg-holder-session-agent = una sessione dell'agente
msg-holder-restart-dry-run =
    { $count ->
        [one] il controllo è riuscito: { $count } sessione rimarrebbe quando il processo che mantiene le sessioni passa da { $before } a { $after }
       *[other] il controllo è riuscito: { $count } sessioni rimarrebbero quando il processo che mantiene le sessioni passa da { $before } a { $after }
    }
msg-holder-restart-dry-run-failed =
    { $count ->
        [0] il controllo non è riuscito; holder restart --force non terminerebbe alcuna sessione
        [one] il controllo non è riuscito; holder restart --force terminerebbe { $count } sessione:
       *[other] il controllo non è riuscito; holder restart --force terminerebbe { $count } sessioni:
    }
msg-holder-old-runs = il vecchio processo è ancora in esecuzione con tutte le sessioni. Terminare le sessioni e avviare un nuovo processo con: lptr holder restart --force
warn-install-holder-socket-kept = avviso: l'unità socket del processo che mantiene le sessioni conserva il testo precedente perché il processo è in esecuzione; le sessioni rimangono. Il nuovo testo si applica a un'installazione successiva alla fine del processo. Per terminare ora il processo e le sue sessioni, eseguire: lptr service install --force
warn-install-holder-check = avviso: il processo che mantiene le sessioni conserva la build precedente perché il controllo non è riuscito; le sessioni rimangono. Per terminarle e avviare la nuova build, eseguire: lptr holder restart --force
error-restart-unsupported = il processo che mantiene le sessioni sul punto usa una versione che non può riavviarsi senza arrestarsi
error-state-version = il nuovo binario non può leggere lo stato salvato del processo che mantiene le sessioni in esecuzione
error-restart-failed = il riavvio del processo che mantiene le sessioni non è riuscito prima dell'avvio del nuovo binario. Il log del processo sul punto indica il passaggio.
error-restart-running = è in corso un altro riavvio del processo che mantiene le sessioni. Riprovare al termine.
error-restart-input-stalled = un programma in una sessione non ha letto input per 5 secondi, quindi il processo che mantiene le sessioni non è stato riavviato
error-sessions-open = alcune sessioni sono aperte nel processo che le mantiene e l'arresto le termina. Elencarle con --dry-run o terminarle con --force.
error-service-holder-lock = il processo che mantiene le sessioni di questo punto è ancora in esecuzione 5 secondi dopo l'arresto del servizio. Terminare il processo, quindi eseguire di nuovo il comando.
error-service-socket-path = il percorso del socket del processo che mantiene le sessioni, { $path }, supera 107 byte. Usare una directory dei dati più breve.

# -- The agent commands --
msg-agent-help = Registrare gli agenti di programmazione di un punto e leggerne lo stato.
msg-agent-list-help = Elencare gli agenti di un punto con la relativa disponibilità.
msg-agent-show-help = Mostrare un agente di un punto con i suoi campi e la sua disponibilità.
msg-agent-add-help = Aggiungere un agente al registro di un punto.
msg-agent-set-help = Modificare i campi di un agente di un punto. L'ID e il tipo non cambiano mai.
msg-agent-remove-help = Rimuovere un agente dal registro di un punto.
msg-agent-point-help = Il punto (prefisso o ID dispositivo completo). Senza questo valore, il comando usa LPTR_POINT, il punto predefinito o questo punto.
msg-agent-id-help = L'ID dell'agente: da 1 a 64 lettere minuscole, cifre e trattini, senza trattino all'inizio o alla fine.
msg-agent-type-help = Il tipo di agente: codex, claude, pi, opencode o custom.
msg-agent-name-help = Il nome visualizzato: da 1 a 64 caratteri. Due agenti di un punto non condividono mai un nome, senza distinzione tra maiuscole e minuscole.
msg-agent-exec-help = Il percorso assoluto dell'eseguibile. È necessario per un agente di tipo custom.
msg-agent-arg-help = Un argomento di avvio. Ripetere l'opzione per ogni argomento, nell'ordine.
msg-agent-env-help = Una variabile di ambiente per l'avvio, nel formato KEY=VALUE. Ripetere l'opzione per ogni variabile.
msg-agent-no-args-help = Rimuovere tutti gli argomenti di avvio.
msg-agent-no-env-help = Rimuovere tutte le variabili di ambiente.
msg-agent-json-help = Visualizzare l'output come JSON.
msg-agent-network-help = Aprire la sessione solo su questa rete: local o il nome di un profilo di rete.
msg-agent-codex-home-help = La cartella home di Codex (tipo codex).
msg-agent-profile-help = Il profilo Codex (tipo codex).
msg-agent-config-dir-help = La cartella di configurazione di Claude Code (tipo claude).
msg-agent-permission-mode-help = La modalità di autorizzazione di Claude Code: default, acceptEdits, plan, auto o dontAsk (tipo claude).
msg-agent-agent-dir-help = La cartella dell'agente Pi (tipo pi).
msg-agent-session-dir-help = La cartella delle sessioni Pi (tipo pi).
msg-agent-provider-help = Il fornitore di Pi (tipo pi).
msg-agent-pi-model-help = Lo schema del modello Pi, di massimo 256 byte. È necessario per un fornitore (tipo pi).
msg-agent-thinking-help = Il livello di ragionamento di Pi: default, off, minimal, low, medium, high, xhigh o max (tipo pi).
msg-agent-config-file-help = Il file di configurazione di OpenCode (tipo opencode).
msg-agent-added = aggiunto "{ $id }" ({ $type }, { $state })
msg-agent-changed = campi modificati: { $fields }
msg-agent-removed = rimosso "{ $id }"
msg-agent-none = nessun agente è registrato su questo punto; aggiungerne uno con: lptr agent add
header-agent = AGENTE
header-agent-name = NOME
header-availability = DISPONIBILITÀ
header-version = VERSIONE
label-agent-id = ID agente
label-executable = Eseguibile
label-agent-codex-home = Cartella home di Codex
label-agent-profile = Profilo
label-agent-config-dir = Cartella di configurazione
label-agent-permission-mode = Modalità di autorizzazione
label-agent-agent-dir = Cartella dell'agente
label-agent-session-dir = Cartella delle sessioni
label-agent-provider = Fornitore
label-agent-pi-model = Modello
label-agent-thinking = Ragionamento
label-agent-config-file = File di configurazione
label-arguments = Argomenti
label-environment = Ambiente
label-availability = Disponibilità
error-agent-duplicate = su questo punto esiste già un agente con l'ID "{ $id }"
error-agent-duplicate-name = su questo punto esiste già un agente denominato "{ $name }"; due agenti non condividono mai un nome, senza distinzione tra maiuscole e minuscole
error-agent-unknown = nessun agente ha l'ID "{ $id }"; gli ID noti sono: { $known }
error-agent-busy = l'agente "{ $id }" ha sessioni in esecuzione: { $sessions }; arrestarle prima
error-agent-unknown-type = il tipo di agente "{ $type }" è sconosciuto al punto; aggiornare lptr su tale punto
error-agent-invalid-params = un parametro dell'agente viola la relativa regola: { $detail }
error-agent-registry-invalid = il registro degli agenti non può essere analizzato: { $detail }; correggere il file o spostarlo
usage-agent-id = l'ID agente "{ $id }" non è valido; usare da 1 a 64 lettere minuscole, cifre e trattini, senza trattino all'inizio o alla fine
usage-agent-custom-exec = un agente di tipo custom richiede --exec <path>
usage-agent-exec-absolute = il percorso "{ $path }" di --exec non è assoluto; indicare il percorso completo
usage-agent-foreign-field = il tipo { $type } non accetta --{ $flag }; i suoi campi sono: { $flags }
usage-agent-select = "{ $value }" non è un valore di --{ $flag }; usare uno dei seguenti valori: { $values }
usage-agent-env-form = "{ $value }" non è nel formato KEY=VALUE; KEY inizia con una lettera o "_" e contiene solo lettere, cifre e "_"
usage-agent-env-repeat = la chiave di ambiente { $key } è specificata due volte
usage-agent-set-no-field = agent set richiede almeno un campo da modificare
usage-agent-pi-model-needed = un fornitore Pi richiede un modello; specificare --pi-model <pattern>
usage-agent-size = la voce dell'agente non entra nel corpo di un frame trasmesso; usare meno argomenti e valori di ambiente o usarne di più brevi

# -- Agent sessions --
msg-agent-session-help = Avviare, collegare, elencare e arrestare le sessioni dell'agente di un punto.
msg-agent-session-new-help = Avviare una sessione dell'agente in una directory di un punto e collegarsi.
msg-agent-session-attach-help = Collegarsi a una sessione dell'agente di un punto. Una sessione terminata si riavvia con il relativo formato di ripresa.
msg-agent-session-list-help = Elencare le sessioni dell'agente di un punto.
msg-agent-session-show-help = Mostrare una sessione dell'agente di un punto con il relativo processo e i relativi client.
msg-agent-session-send-help = Scrivere un prompt nell'input di una sessione dell'agente, quindi inviare Enter.
msg-agent-session-interrupt-help = Inviare il tasto di interruzione del tipo di agente a una sessione dell'agente.
msg-agent-session-stop-help = Arrestare una sessione dell'agente di un punto e rimuoverne il record.
msg-agent-session-agent-help = L'ID dell'agente.
msg-agent-session-cwd-help = La directory assoluta della sessione sul punto.
msg-agent-session-branch-help = Il branch esistente da estrarre prima dell'avvio.
msg-agent-session-name-help = Il nome della sessione: da 1 a 64 caratteri, senza ':', '.', caratteri di controllo, '-' o '$' iniziali.
msg-agent-session-detached-help = Avviare la sessione e tornare subito, senza collegarsi.
msg-agent-session-selector-help = La sessione: il nome oppure '$' e l'ID tra virgolette della shell.
msg-agent-session-attach-selector-help = La sessione: il nome, '$' e l'ID oppure '@' e un ID sessione nativo con --agent.
msg-agent-session-all-help = Aggiungere le sessioni salvate dagli archivi degli agenti sul punto.
msg-agent-session-detach-keys-help = La sequenza di tasti di disconnessione nel formato docker oppure none.
msg-agent-session-prompt-help = Un prompt con un avanzamento riga viene inserito in modalità incolla. Scrivere dopo '--' un prompt che inizia con '-', ad esempio: lptr agent session send task-1 -- "-v is a flag".
msg-agent-session-stdin-help = Leggere l'intero prompt dall'input standard e inviarlo in modalità incolla.
msg-agent-session-list-agent-help = Mantenere solo le sessioni di questo agente.
msg-file-agent-help = Avviare una sessione dell'agente in una cartella di un punto. Un percorso mancante o un file causa un errore prima della creazione della sessione.
msg-file-agent-directory-help = La cartella sul punto: [<point>:]<directory>. Un collegamento a una cartella viene seguito.
header-branch = BRANCH
header-native = NATIVO
state-ended = ended
state-saved = saved
label-agent = Agente
label-branch = Branch
label-duration = Durata
label-holder-session = Sessione del processo di mantenimento
label-native-id = ID nativo
msg-agent-session-started = { $name }
msg-agent-session-sent =
    { $bytes ->
        [one] inviato { $bytes } byte
       *[other] inviati { $bytes } byte
    }
msg-agent-session-interrupted = tasto di interruzione inviato
msg-agent-session-stopped-signal = l'agente è terminato con il segnale { $signal }
msg-agent-session-stopped-code = l'agente è terminato da solo con il codice { $code }
msg-agent-session-stopped-running = la sessione è stata chiusa e l'agente è ancora in esecuzione come processo { $pid }
msg-agent-session-stopped-ended = il record della sessione terminata è stato rimosso
msg-agent-session-resumed = la sessione { $name } è stata riavviata con il formato di ripresa del relativo tipo
msg-agent-attach-hint = collegato alla sessione dell'agente { $name }. Premere { $keys } per scollegarsi.
msg-agent-attach-hint-off = collegato alla sessione dell'agente { $name }. Il tasto di disconnessione è disattivato.
msg-agent-session-detached = disconnesso dalla sessione dell'agente { $name }
msg-agent-session-ended-code = la sessione dell'agente è terminata: l'agente è uscito con il codice { $code }
msg-agent-session-ended-signal = la sessione dell'agente è terminata: l'agente è terminato con il segnale { $signal }
msg-agent-session-ended-early = l'agente della sessione { $name } è terminato prima del collegamento; leggerne lo stato di uscita con: lptr agent session show { $args }
msg-agent-session-ended-early-resume = l'agente della sessione { $name } è terminato prima del collegamento; leggerne lo stato di uscita con: lptr agent session show { $args }; avviarlo di nuovo con: lptr agent session attach { $args }
msg-agent-session-closed = la sessione dell'agente { $name } è stata arrestata
msg-agent-session-list-empty = non esiste alcuna sessione dell'agente sul punto di destinazione; avviarne una con: lptr agent session new
msg-agent-session-list-empty-here = non esiste alcuna sessione dell'agente su questo punto; avviarne una con: lptr agent session new
msg-agent-holder-needs-restart = il processo che mantiene le sessioni sul punto di destinazione usa un'altra versione. Riavviare il processo per usare le sessioni dell'agente.
msg-agent-holder-needs-restart-here = il processo che mantiene le sessioni su questo punto usa un'altra versione. Riavviare il processo per usare le sessioni dell'agente.
msg-agent-store-warning = impossibile leggere le sessioni salvate dell'agente { $agent }: { $detail }
msg-agent-saved-left-out =
    { $count ->
        [one] l'elenco omette { $count } sessione salvata precedente dell'agente { $agent }; collegarsi con: lptr agent session attach '@<native-id>' --agent { $agent }
       *[other] l'elenco omette { $count } sessioni salvate precedenti dell'agente { $agent }; collegarsi a una con: lptr agent session attach '@<native-id>' --agent { $agent }
    }
error-agent-unavailable = l'eseguibile dell'agente non viene avviato: { $detail }; controllarlo con: lptr agent show
error-agent-not-a-terminal = questo comando richiede un terminale per l'input e l'output. Usare `agent session new -d` per avviare una sessione senza terminale.
error-agent-holder-version = il processo che mantiene le sessioni sul punto di destinazione usa una versione senza sessioni dell'agente. Riavviare il processo per avviare una sessione dell'agente.
error-agent-holder-lost = il processo che mantiene le sessioni sul punto di destinazione è terminato insieme alle sessioni dell'agente; riavviare una sessione terminata con: lptr agent session attach
error-agent-input-stalled = l'agente non ha accettato input per 5 secondi; l'input precedente rimane nell'agente
error-agent-session-ended = l'agente di questa sessione è terminato; riavviarlo con: lptr agent session attach
error-agent-no-resume-form = un agente di tipo custom non ha un formato di ripresa, quindi la sessione non può riavviarsi; avviarne una nuova con: lptr agent session new
error-agent-native-id-unknown = l'ID sessione nativo di questa sessione è sconosciuto, quindi la sessione non può riavviarsi; avviarne una nuova con: lptr agent session new
error-agent-not-a-git-tree = la directory della sessione non è un albero di lavoro git, quindi --branch non si applica
error-agent-tree-dirty = la directory della sessione contiene modifiche ai file tracciati; eseguire commit o stash prima di --branch
error-agent-branch-not-found = il branch non esiste; i branch sono: { $detail }
error-agent-checkout-failed = git checkout non riuscito: { $detail }
error-agent-checkout-timeout = git checkout ha superato il limite di 60 secondi e il servizio lo ha arrestato. La directory della sessione può trovarsi tra due branch; controllarla con: git status
error-agent-branch-name = un nome di branch che inizia con '-' non è accettato
error-agent-git-unavailable = git non è presente nel percorso di ricerca del servizio sul punto di destinazione
error-agent-session-not-found = nessuna sessione dell'agente con quel nome o ID esiste sul punto di destinazione. Per un ID, scrivere '$' e l'ID tra virgolette della shell, ad esempio '$3fa9c01b'.
error-agent-name-in-use = sul punto di destinazione esiste già una sessione con quel nome; le sessioni dell'agente e le sessioni terminali condividono uno spazio dei nomi
usage-agent-session-cwd-absolute = il percorso "{ $path }" di --cwd non è assoluto; indicare il percorso completo sul punto
usage-agent-session-native-agent = una sessione nel formato @<native-id> richiede --agent <agent>
usage-agent-session-watch-point = agent session list --watch segue solo le sessioni di questo punto. Eseguire il comando senza un punto e senza --network.
usage-agent-session-watch-all = agent session list --watch non segue le sessioni salvate degli archivi degli agenti. Eseguire il comando senza --all.
usage-agent-session-prompt-both = fornire il prompt come argomento o con --stdin, non entrambi
usage-agent-session-prompt-none = fornire il prompt come argomento o con --stdin
usage-agent-session-prompt-too-large = il prompt contiene { $bytes } byte; il limite è 1000000 byte
service-unit-written = file dell'unità scritto: { $path }
service-unit-rewritten = file dell'unità riscritto: { $path }; il servizio viene riavviato con il nuovo percorso
service-plist-rewritten = plist riscritto: { $path }; il servizio viene riavviato con il nuovo percorso
service-linger-refused = avviso: l'host ha rifiutato la persistenza; il servizio si arresta all'ultima disconnessione finché non viene eseguito questo comando: loginctl enable-linger { $user }
service-uninstalled = file dell'unità rimosso: { $path }; la directory dei dati rimane
service-manager-started = { $name } abilitato e avviato
service-manager-stopped = { $name } arrestato e disabilitato; rimane arrestato dopo un riavvio del sistema
service-manager-restarted = { $name } riavviato
service-manager-line = gestore dei servizi: { $kind }, { $fields }
service-manager-unknown = gestore dei servizi: sconosciuto ({ $reason })
service-manager-not-installed = non installato
service-manager-installed = installato
service-manager-enabled = abilitato
service-manager-disabled = disabilitato
service-manager-pid = PID { $pid }
service-manager-restarts = riavvii { $count }
service-manager-last-exit = ultimo codice di uscita { $code }
service-manager-last-signal = ultimo segnale di uscita { $signal }
service-binary-line = binario: { $path }, versione sul disco { $disk }, versione in esecuzione { $running }
service-binary-missing-line = binary: { $path } non è presente, build in esecuzione { $running }
service-value-unknown = sconosciuto
service-holder-line = holder: { $build }
msg-service-upgrade-help = Passare il servizio installato e il processo che mantiene le sue sessioni alla build nel percorso indicato dall'unità. Ogni sessione rimane attiva.
msg-service-upgrade-json-help = Stampare il risultato in formato JSON.
msg-service-upgrade-not-installed = nessun servizio è installato; nessuna modifica. Per installare il servizio, eseguire: lptr service install
msg-service-upgrade-outside-manager = un servizio è in esecuzione al di fuori del gestore dei servizi; non viene avviato un secondo servizio e non cambia nulla
msg-service-upgrade-other-binary = l'unità indica { $path }, che non è questo programma; nessuna modifica
msg-service-upgrade-current = la build { $build } è già quella attuale; nessuna modifica
msg-service-upgraded =
    { $count ->
        [one] il servizio è passato da { $before } a { $after }; { $count } sessione rimane attiva
       *[other] il servizio è passato da { $before } a { $after }; { $count } sessioni rimangono attive
    }
error-service-socket-not-started = { $error }; anche l'avvio di lptr-holder.socket dopo il suo arresto non è riuscito: { $start }
error-service-upgrade-count-unknown = il numero di sessioni è sconosciuto: { $cause }
error-service-upgrade-sessions-open =
    { $count ->
        [one] una sessione è aperta su questo punto e questo aggiornamento la termina; nessuna modifica
       *[other] { $count } sessioni sono aperte su questo punto e questo aggiornamento le termina; nessuna modifica
    }
service-count-doubt-other-process = ha risposto un processo diverso dal processo principale dell'unità
service-count-doubt-no-credential = il sistema non ha indicato alcun processo per la connessione al servizio
service-count-doubt-no-answer = il servizio non ha fornito una risposta utilizzabile
service-count-doubt-holder-lock = un processo che mantiene le sessioni è in esecuzione e nessun servizio risponde
service-count-doubt-holder-state = il servizio non può elencare le sessioni del processo che le mantiene
msg-completions-help = Stampare lo script di completamento di un interprete dei comandi. Il tasto Tab completa quindi i comandi, i sottocomandi e le opzioni di lptr.
msg-completions-shell-help = L’interprete dei comandi dello script.
msg-service-other-build-notice = notice: il servizio usa la build { $service } e questo lptr usa la build { $client }. Per passare il servizio a questa build, eseguire: lptr service upgrade
service-manual-setup = { $reason }; segue il testo del file dell'unità per la configurazione manuale
error-service-no-runtime-dir = XDG_RUNTIME_DIR non è impostata; da questa sessione non è raggiungibile alcun gestore dei servizi utente
error-service-no-user-manager = nessun gestore utente systemd su questo host ({ $condition })
service-condition-no-systemctl = systemctl non è in PATH
service-condition-manager-state = systemctl --user is-system-running ha risposto "{ $state }"
error-service-foreground = un servizio è in esecuzione al di fuori del gestore dei servizi; arrestare prima tale servizio, quindi eseguire di nuovo il comando
error-service-not-installed = il servizio non è installato; eseguire: lptr service install
error-service-manager-failed = { $tool } è terminato con il codice { $code }
error-service-manager-failed-detail = { $tool } è terminato con il codice { $code }: { $detail }
error-service-manager-unsupported = il gestore dei servizi di questa piattaforma non è ancora supportato; eseguire: lptr service run
error-service-bootout-past-bound = launchd mantiene ancora l'agente { $secs } secondi dopo launchctl bootout; launchd segnala { $state }
error-service-start-silent = il servizio non ha risposto entro { $secs } secondi dall'avvio; il gestore dei servizi segnala { $state }; consultare: lptr service status
error-service-sessions-open =
    { $count ->
        [one] una sessione è aperta su questo punto e questo comando la termina; eseguirlo di nuovo con --force
       *[other] { $count } sessioni sono aperte su questo punto e questo comando le termina; eseguirlo di nuovo con --force
    }
service-force-help = Terminare le sessioni aperte di questo punto (Linux).
service-force-help-reinstall = Terminare le sessioni aperte di questo punto quando l'installazione termina il processo che mantiene le sessioni (Linux).
service-help-example = Esempio: { $command }.
service-run-about = Avviare il servizio in primo piano.
service-run-log-level-help = Il livello di log di questa esecuzione: info, debug o trace. RUST_LOG lo sostituisce; la chiave log_level di service.toml è il valore predefinito.
service-run-log-level-unknown = livello di log sconosciuto "{ $value }"; usare info, debug o trace
service-logs-about = Leggere il log del servizio nel log di sistema.
service-logs-lines-help = Mostrare le ultime N righe (valore predefinito: 100).
service-logs-follow-help = Continuare a leggere le nuove righe.
service-logs-since-help = Mostrare le righe successive a una durata (10m, 2h, 1d) o a un timestamp (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS).
service-logs-since-invalid = "{ $value }" non è una durata (<N>m, <N>h, <N>d) o un timestamp (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS)
service-logs-json-help = Mostrare un oggetto JSON per riga.
error-service-sessions-unknown = il numero di sessioni non è noto: il servizio non ha fornito alcun numero entro { $secs } secondi oppure un processo che mantiene le sessioni è in esecuzione senza il servizio; questo comando può terminare sessioni aperte; eseguirlo di nuovo con --force
error-service-no-home = HOME non è impostata; la cartella dell'unità è sconosciuta
error-service-io-run-tool = impossibile eseguire { $tool }: { $error }
error-service-io-binary-path = impossibile leggere il percorso del binario in esecuzione: { $error }
error-service-io-create-folder = impossibile creare { $path }: { $error }
error-service-io-write-file = impossibile scrivere { $path }: { $error }
error-service-io-remove-file = impossibile rimuovere { $path }: { $error }
error-service-tool-missing = { $tool } non è in PATH; il log del servizio viene letto tramite questo strumento
error-service-busy = il servizio non ha accettato la connessione. Riavviarlo con: lptr service run

# The management of an EasyTier network
usage-network-duplicate-peer = l'URL del peer { $url } compare due volte
error-network-type-exists = questo punto ha già una rete di tipo { $type }. Un punto può avere una sola rete di questo tipo.
error-network-type-unsupported = la rete { $name } è una rete Tailcat e non consente di stabilire un collegamento. Collegare i punti tramite Local, Tailscale o EasyTier.
usage-network-relay = il valore di inoltro "{ $value }" non è "public" né un nome DNS
msg-network-add-tailcat-help = Aggiungere una rete Tailcat. Non richiede un account né un server di controllo.
msg-network-add-relay-help = La fonte di inoltro: "public" per i server di inoltro gratuiti di Tailscale, oppure il nome DNS del proprio server di inoltro. Il valore predefinito è "public".
msg-network-tailcat-notice =
    notice: questa rete usa i server di inoltro gratuiti di Tailscale (tailcat.dev).
      Limitano la velocità dei dati e non garantiscono la disponibilità. Tailscale può interrompere l'accesso in qualsiasi momento.
      Un server di inoltro vede le chiavi del tunnel, gli indirizzi di rete e gli orari di trasmissione dei punti dell'utente.
      Non può leggere i dati: LoopTier cifra tutti i dati da un'estremità all'altra.
      Per usare un proprio server di inoltro: lptr network set <name> --relay <host>
label-cause = Causa
label-tunnel-address = Indirizzo del tunnel
label-relay = Inoltro
label-relay-region = Regione di inoltro
msg-network-state = "{ $name }": { $state }
msg-network-restarted = rete "{ $name }" riavviata ({ $state })
msg-network-sessions-closed = sessioni chiuse: { $count }
error-network-stopped = la rete "{ $name }" è nello stato stopped. Eseguire `lptr network up { $name }` per avviarla.
msg-network-up-help = Avviare l'istanza di un profilo di rete nello stato stopped.
msg-network-down-help = Arrestare l'istanza di un profilo di rete e mantenere il profilo nello stato stopped. Le sessioni sulla rete terminano.
msg-network-reconnect-help = Riavviare l'istanza di un profilo di rete. Le sessioni sulla rete terminano.
msg-network-add-peer-help = Un URL del peer da contattare. Ripetere l'opzione per aggiungere altri peer. Senza un peer, il profilo è il primo nodo della rete.
msg-network-set-help = Modificare i campi di un profilo di rete. Un'istanza in esecuzione viene riavviata e le sue sessioni terminano.
msg-network-set-name-help = Il nuovo nome visualizzato del profilo.
msg-network-set-secret-help = Leggere il nuovo segreto di rete da stdin.
msg-network-set-peer-help = Un URL di un peer nel nuovo elenco. Ripetere l'opzione per aggiungere altri peer. L'elenco sostituisce quello memorizzato.
msg-network-set-address-help = Il nuovo indirizzo virtuale: "auto" o un CIDR.
msg-network-remove-help = Rimuovere un profilo di rete con la sua istanza, la sua cartella di stato e i suoi record di instradamento. Le sessioni sulla rete terminano.
usage-network-set-no-field = network set richiede almeno un campo: --name, --secret-stdin, --peer, --address o --hostname
msg-network-changed = campi modificati: { $fields }
msg-network-peer-url = Peer: { $url }
msg-network-peer-status = Peer: { $url } ({ $status })
msg-network-peer-cause = Peer: { $url } ({ $status }: { $cause })
label-enabled = Abilitato
header-path = PERCORSO

# The login and the management of a Tailscale network
label-login-url = URL di accesso
label-control = Controllo
label-health = Integrità
label-control-server = Server di controllo
msg-network-login-help = Eseguire l'accesso del nodo a una rete Tailscale. Il comando mostra l'URL di accesso e attende che il nodo si unisca alla rete.
msg-network-logout-help = Disconnettere il nodo da una rete Tailscale. Il server di controllo fa scadere la chiave del nodo. Le sessioni sulla rete terminano.
msg-network-login-key-help = Leggere una chiave di autenticazione da stdin. Il nodo si unisce alla rete senza un browser.
msg-network-login-timeout-help = Il tempo massimo di attesa in secondi. Il valore predefinito è 0: nessun limite. L'accesso continua dopo il limite.
msg-network-login-url = Accedere all'indirizzo: { $url }
msg-network-login-state = "{ $name }": { $state }
msg-network-login-done = joined "{ $name }" ({ $state }): { $ips }
msg-network-login-joined = la rete "{ $name }" è nello stato joined; non è cambiato nulla. Per accedere di nuovo, eseguire `lptr network logout { $name }` e poi `lptr network login { $name }`.
msg-network-login-hint = Eseguire `lptr network login { $name }` per accedere.
msg-network-logout-done = disconnessione da "{ $name }" completata ({ $state })
msg-network-logout-key-stays = il computer { $hostname } rimane sul server di controllo con una chiave valida. Un amministratore può rimuoverlo dal server.
msg-network-identity-changed = l'identità del nodo è cambiata: il server di controllo contiene un nuovo computer; il vecchio computer rimane scaduto finché un amministratore non lo rimuove
error-login-failed = accesso non riuscito: { $detail }
error-login-timeout = l'accesso non è terminato entro { $secs } secondi. L'accesso continua. Eseguire `lptr network show { $name }` per leggere l'URL di accesso.
error-logout-failed = disconnessione non riuscita: { $detail }. La chiave del nodo rimane valida sul server di controllo.
error-needs-auth = la rete "{ $name }" è nello stato { $state }. Eseguire `lptr network login { $name }` per accedere.
error-control-server-change = il server di controllo di una rete non può essere modificato. Eseguire `lptr network logout` e poi `lptr network login`, oppure eseguire `lptr network remove` e poi `lptr network add`.
msg-network-set-hostname-help = Il nuovo nome host di un nodo Tailscale. Il nodo lo applica mentre è in esecuzione e le sue sessioni rimangono attive.
msg-network-set-relay-help = La nuova fonte di inoltro di una rete Tailcat: "public" per i server di inoltro gratuiti di Tailscale, oppure il nome DNS del proprio server di inoltro. Il server del tunnel viene riavviato.
msg-network-relay-changed =
    warning: il token di questa rete è cambiato. Un punto che ha solo il vecchio token non ha alcun percorso Tailcat.
      Ogni punto collegato richiede la stessa fonte di inoltro. Fino ad allora, ogni punto rifiuta l'offerta dell'altro con la causa "relay_differs".
error-join-failed-relay-saved =
    adesione non riuscita: { $detail }. La nuova fonte di inoltro è salvata e verrà usata al prossimo avvio.
    { msg-network-relay-changed }
