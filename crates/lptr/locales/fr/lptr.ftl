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
error-identity-v1 = l'identité est au format obsolète de la version 1. Déplacez ces trois éléments, puis redémarrez le service : { $identity }, { $trust }, { $paths }. Les profils réseau restent en place. Appairez de nouveau les appareils après le déplacement.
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
error-no-link = le point cible n'est pas appairé. Exécutez d'abord `lptr control request <point>`.
error-prefix-empty = l'argument du point est vide
error-prefix-too-long = l'argument du point est trop long ({ $len } caractères, maximum { $max })
error-prefix-too-short = le préfixe du point est trop court ({ $len } caractères, minimum { $min })
error-prefix-not-base32 = l'argument du point contient des caractères hors de l'alphabet base32
error-already-pending = une demande d'appairage est déjà en attente
error-link-exists = la cible est déjà appairée
error-cooldown-active = délai de sécurité actif : { $remaining } secondes restantes avant la prochaine tentative
error-request-not-found = demande introuvable : { $id }
error-wrong-state = la demande { $id } est dans l'état { $state }, { $expected } était attendu
error-wrong-pick = mauvais choix de vérification. L'appairage n'a pas abouti.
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
msg-no-control-links = aucun point appairé
msg-no-grant-requests = aucune demande en attente
status-online = en ligne
status-offline = hors ligne
msg-link-complete = appairé avec { $peer }
msg-link-failed = l'appairage a échoué : { $detail }
msg-point-removed = point supprimé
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
status-links-line = links: { $control } control, { $grant } grant, { $online } online
status-discovery-line = découverte : annonce { $adv }
service-status-stopped = service : arrêté. Démarrez avec : lptr service run
service-status-not-responding = service : ne répond pas
msg-wrong-pick = mauvais choix : l'appairage n'a pas abouti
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

error-wire-responder-exited = le répondeur d'appairage s'est arrêté avant la fin de l'échange
error-expected-input = un message de saisie de choix était attendu
msg-link-cancelled = la demande d'appairage a été annulée
msg-link-cancelled-by-requester = le demandeur a annulé la demande d'appairage

error-peer-rejected = le pair a rejeté la connexion. Le pair a peut-être supprimé cet appareil. Exécutez `lptr point remove <point>`, puis envoyez une nouvelle `lptr control request`.
error-dial-failed = la connexion a échoué : { $detail }
error-dial-walk-timeout =
    { $secs ->
        [one] aucun candidat n'a répondu en { $secs } seconde
       *[other] aucun candidat n'a répondu en { $secs } secondes
    }
msg-discovery-no-point = aucun point à proximité
msg-discovery-points-nearby = { $count } points à proximité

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
