# French catalog for LoopTier CLI. Mirrors en/lptr.ftl key for key.

# -- Field labels --
label-point-id = ID du point
label-name = Nom
label-public-key = Clé publique
label-key-residency = Emplacement de la clé
label-can-control = Peut contrôler
label-can-be-controlled = Peut être contrôlé
label-capabilities = Capacités
bool-yes = oui
bool-no = non
capabilities-none = aucune
residency-software = logiciel
residency-secure-enclave = Secure Enclave

# -- Error prefix --
error-prefix = erreur

# -- Daemon and identity errors --
error-trust-store = erreur du magasin de confiance : { $detail }
error-lock-held = une autre instance du service est déjà en cours d'exécution dans ce répertoire de données
error-io = { $context } : { $detail }
error-corrupt-identity = le fichier d'identité est corrompu : { $path } : { $detail }
error-missing-key-with-trust = le fichier de clé est manquant : { $path }. Un fichier de confiance existe, le service ne créera donc pas de nouvelle identité. Restaurez le fichier de clé ou supprimez le fichier de confiance pour repartir à zéro.
error-loose-permissions = le fichier de clé { $path } a le mode { $mode } ; l'accès pour le groupe et les autres doit être retiré. Exécutez : chmod go= { $path }
error-loose-dir-permissions = le répertoire d'identité { $path } a le mode { $mode } ; l'accès pour le groupe et les autres doit être retiré. Exécutez : chmod go= { $path }
error-identity-exists = le fichier d'identité existe déjà : { $path }
error-identity-v1 = l'identité est au format obsolète de la version 1. Déplacez ces trois éléments, puis redémarrez le service : { $identity }, { $trust }, { $paths }. Les profils réseau restent en place. Rétablissez les liens entre les Points après le déplacement.
error-identity-signer-unavailable = le fichier d'identité { $path } désigne le signataire "{ $signer }". Cette identité nécessite le programme qui l'a créée. Le service ne créera pas de nouvelle identité.

# -- Informational messages --
error-no-data-dir = impossible de déterminer le répertoire de données
error-unexpected-reply = réponse inattendue
error-accept = erreur d'acceptation : { $detail }
warn-discovery-unavailable = { $detail } ; la découverte est indisponible pour cette exécution, le service continue sans elle

# -- Discovery output --
header-point = POINT
header-address = ADRESSE
header-port = PORT
msg-no-points-found = aucun point trouvé

# -- Ping output --
msg-ping-reply = réponse
msg-ping-timeout = délai dépassé
msg-ping-summary = { $sent } sondes envoyées, { $received } reçues
msg-ping-rtt-label = rtt
msg-ping-no-answer = le pair n'a pas répondu

# -- Paths output --
header-network = RÉSEAU
header-latency = LATENCE
msg-no-paths = aucune route

# -- IPC errors --
error-no-link = aucun lien n'existe avec le point cible. Exécutez d'abord `lptr control request <point>`.
error-prefix-empty = l'argument du point est vide
error-prefix-too-long = l'argument du point est trop long ({ $len } caractères, maximum { $max })
error-prefix-too-short = le préfixe du point est trop court ({ $len } caractères, minimum { $min })
error-prefix-not-base32 = l'argument du point contient des caractères hors de l'alphabet base32
error-already-pending = une demande de lien est déjà en attente
error-link-exists = un lien avec la cible existe déjà
error-peer-link-exists = { $peer } signale qu'un lien existe déjà. Exécutez `lptr grant revoke` sur ce point, puis renvoyez la demande.
error-cooldown-active = délai de sécurité actif : { $remaining } secondes restantes avant la prochaine tentative
error-request-not-found = demande introuvable : { $id }
error-wrong-state = la demande { $id } est dans l'état { $state }, { $expected } était attendu
error-wrong-pick = mauvais choix de vérification. Le lien n'a pas été établi.
error-verification-timeout = la fenêtre de vérification a expiré
error-peer-binding-mismatch = l'identité du pair ne correspond pas à la cible
error-target-not-found = aucune cible trouvée pour "{ $prefix }" dans le résultat de la découverte
error-version-mismatch = versions incompatibles : client v{ $client_v }, serveur v{ $server_v }. Redémarrez le service après une mise à niveau.
error-unknown-command = commande inconnue "{ $cmd }". Le service a peut-être une version plus ancienne. Redémarrez-le après une mise à niveau.

# -- Transport errors --
error-transport = erreur de transport : { $detail }
error-transport-daemon-unavailable = le service DNS-SD est indisponible : { $detail }
error-transport-registration-failed = l'enregistrement DNS-SD a échoué : { $detail }
error-transport-browse-failed = la recherche DNS-SD a échoué : { $detail }
error-transport-all-unreachable = toutes les adresses du pair sont inaccessibles
error-transport-bind-failed = la liaison au port { $port } a échoué : { $detail }
error-transport-bind-failed-no-port = la liaison a échoué : { $detail }
error-transport-unknown-network = réseau inconnu "{ $detail }" ; seul "local" est disponible

# -- Link messages --
msg-overlay-peer-id = pair : { $peer }
msg-verification-emoji = { $emoji } - { $secs } s
header-status = STATUT
header-last-seen = DERNIÈRE ACTIVITÉ
msg-no-control-links = aucun lien de contrôle
msg-no-grants = aucune autorisation
msg-no-grant-requests = aucune demande en attente
status-online = en ligne
status-offline = hors ligne
msg-link-complete = lien établi avec { $peer }
msg-link-failed = le lien a échoué : { $detail }
msg-point-removed = point supprimé
msg-point-removed-hint = pour rétablir le lien avec le point, exécutez `lptr control request <point>` ou `lptr grant add <point>`
msg-pick-prompt = Choisissez 1, 2 ou 3 :
msg-link-denied-or-failed = la cible a refusé, ou la vérification a échoué
msg-handshake-rejections-one = 1 négociation rejetée au cours de la dernière seconde
msg-handshake-rejections = { $count } négociations rejetées au cours de la dernière seconde
error-ping-connection-failed = la connexion au pair a échoué

# -- Internal error codes --
error-internal = erreur interne : { $detail }
error-handshake = erreur de négociation : { $detail }
error-invalid-params = paramètres de commande invalides

# -- Network output --
header-type = TYPE
header-state = ÉTAT
header-peer-name = NOM
header-presence = PRÉSENCE
label-state = État
label-type = Type
label-interface-type = Type d'interface
label-interface-name = Nom de l'interface
label-local-ip = IP locale
label-discovery = Découverte
label-permission = Autorisation
label-settings-path = Paramètres
label-ips = IP
label-tailnet = Tailnet
label-auth-state = État de l'authentification
label-virtual-ip = IP virtuelle
label-hostname = Nom d'hôte
label-network-name = Nom du réseau
label-version = Version
msg-network-peers-title = Pairs du réseau
msg-no-network-peers = aucun pair sur le réseau
msg-network-added = réseau "{ $name }" ajouté ({ $state })
error-unknown-network-name = réseau inconnu "{ $name }" ; profils connus : { $known }
error-peers-local = `network peers` ne s'applique pas au réseau local. Utilisez plutôt `point discover`.
error-secret-empty = le secret est vide ; transmettez-le à l'entrée standard
error-duplicate-name = un profil nommé "{ $name }" existe déjà
error-join-failed = échec de la connexion au réseau : { $detail }

# -- SAS emoji names (64 entries, protocol v1) --
emoji-00 = chien
emoji-01 = chat
emoji-02 = lion
emoji-03 = cheval
emoji-04 = licorne
emoji-05 = cochon
emoji-06 = éléphant
emoji-07 = lapin
emoji-08 = panda
emoji-09 = coq
emoji-10 = manchot
emoji-11 = tortue
emoji-12 = poisson
emoji-13 = poulpe
emoji-14 = papillon
emoji-15 = fleur
emoji-16 = arbre
emoji-17 = cactus
emoji-18 = champignon
emoji-19 = globe
emoji-20 = lune
emoji-21 = nuage
emoji-22 = feu
emoji-23 = banane
emoji-24 = pomme
emoji-25 = fraise
emoji-26 = maïs
emoji-27 = pizza
emoji-28 = gâteau
emoji-29 = cœur
emoji-30 = sourire
emoji-31 = robot
emoji-32 = chapeau
emoji-33 = lunettes
emoji-34 = clé à molette
emoji-35 = père noël
emoji-36 = pouce en l’air
emoji-37 = parapluie
emoji-38 = sablier
emoji-39 = réveil
emoji-40 = cadeau
emoji-41 = ampoule
emoji-42 = livre
emoji-43 = crayon
emoji-44 = trombone
emoji-45 = ciseaux
emoji-46 = cadenas
emoji-47 = clé
emoji-48 = marteau
emoji-49 = téléphone
emoji-50 = drapeau
emoji-51 = train
emoji-52 = vélo
emoji-53 = avion
emoji-54 = fusée
emoji-55 = trophée
emoji-56 = ballon
emoji-57 = guitare
emoji-58 = trompette
emoji-59 = cloche
emoji-60 = ancre
emoji-61 = casque audio
emoji-62 = dossier
emoji-63 = punaise

# -- Status screen --
status-service-line = service : { $state } (v{ $version }, durée de fonctionnement { $uptime } s)
status-links-line = liens : { $control } contrôle, { $grant } autorisation, { $online } en ligne
status-discovery-line = découverte : annonce { $adv }
service-status-stopped = service : arrêté. Démarrez avec : lptr service run
service-status-not-responding = service : ne répond pas
msg-wrong-pick = mauvais choix : le lien n'a pas été établi
msg-request-ended = demande { $id } { $state }

# -- Client connector errors --
error-no-service = aucun service n'est en cours d'exécution. Démarrez-le avec : lptr service run
error-service-no-reply =
    { $secs ->
        [one] le service n'a pas répondu en { $secs } seconde. Redémarrez-le avec : lptr service run
       *[other] le service n'a pas répondu en { $secs } secondes. Redémarrez-le avec : lptr service run
    }
error-lost-connection = la connexion au service a été perdue
error-protocol = erreur de protocole : { $detail }
error-invalid-pick-number = numéro de choix invalide

error-wire-responder-exited = le répondeur du lien s'est arrêté avant la fin de l'échange
error-expected-input = un message de saisie de choix était attendu
msg-link-cancelled = la demande de lien a été annulée
msg-link-cancelled-by-requester = le demandeur a annulé la demande de lien

error-peer-rejected = le pair a rejeté la connexion. Le pair a peut-être supprimé cet appareil. Exécutez `lptr point remove <point>`, puis envoyez une nouvelle `lptr control request`.
error-dial-failed = la connexion a échoué : { $detail }
error-dial-walk-timeout =
    { $secs ->
        [one] aucun candidat n'a répondu en { $secs } seconde
       *[other] aucun candidat n'a répondu en { $secs } secondes
    }
# -- Link and grant output --
header-link = LIEN
header-kind = TYPE
header-request-id = ID
header-remaining = RESTANT
header-since = DEPUIS
header-granted = AUTORISÉ
header-processes = PROCESSUS
link-none = -
link-control = contrôle
link-grant = autorisation
link-both = les deux
kind-control = contrôle
kind-grant = autorisation
error-no-grant = aucune autorisation n'existe pour ce point
error-no-provider = le point cible ne fournit pas la capacité { $capability }
msg-grant-exists = { $peer } contrôle déjà ce point
msg-grant-complete = { $peer } peut maintenant contrôler ce point
msg-grant-revoked = l'autorisation accordée à { $peer } ({ $name }) est supprimée
msg-grant-revoke-counts = sessions fermées : { $sessions }, processus arrêtés : { $processes }
label-granted = Autorisé depuis
label-status = Statut
label-address = Adresse
label-network = Réseau
label-processes = Processus
status-requests-line = demandes : { $pending } en attente
status-sessions-line = sessions : { $sessions }
status-processes-line = processus : { $processes }

# -- Removed commands --
usage-removed-use-control = cette commande a été supprimée. Utilisez `control` à la place.
usage-removed-use-grant = cette commande a été supprimée. Utilisez `grant` à la place.
usage-point-list-removed = la commande `point list` a été supprimée. Utilisez `control list`, `grant list` ou `point discover`.

msg-discovery-no-point = aucun point à proximité
msg-discovery-points-nearby = { $count } points à proximité

# -- The terminal command --
error-cwd-missing = le répertoire de travail n'existe pas sur le point cible
error-cwd-unreadable = le point cible ne peut pas lire ce répertoire de travail
error-spawn-failed = le point cible n'a pas pu démarrer la commande
error-session-lost = la connexion au point cible s'est terminée
error-exec-no-words = aucune commande ne suit `--`
error-service-stopped-mid-stream = le service s'est arrêté pendant l'exécution de la commande
msg-exec-ended-by-signal = la commande s'est terminée avec le signal { $number } ({ $name })
msg-exec-stopped = la commande s'est arrêtée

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
header-controller = CONTRÔLEUR
header-started = DÉMARRÉ
header-command = COMMANDE
msg-no-processes = aucun processus
error-process-not-found = aucun processus de ce service ne porte cet ID
state-starting = démarrage
state-running = exécution
state-ending = terminaison
kind-terminal = terminal
kind-agent = agent
label-process-id = ID du processus
label-controller = Contrôleur
label-started = Démarré
label-command = Commande
label-directory = Répertoire
label-pid = PID
msg-process-stopped = le processus { $id } s'est terminé avec le signal { $number } ({ $name })
msg-process-exited = the process { $id } ended by itself with code { $code }
msg-process-still-running = the terminal session { $id } ended, and its shell still runs as process { $pid }
label-session = Session
