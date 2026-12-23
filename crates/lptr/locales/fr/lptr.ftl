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
error-ping-connection-failed = la connexion au pair a échoué

# -- Internal error codes --
error-internal = erreur interne : { $detail }
error-handshake = erreur de négociation : { $detail }
error-invalid-params = paramètres de commande invalides
error-invalid-params-detail = paramètres de commande invalides : { $detail }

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
error-peer-version =
    { $upgrade ->
        [self] le pair utilise la version de protocole { $theirs } et ce point utilise la version de protocole { $ours }. Mettez lptr à niveau sur ce point.
       *[peer] le pair utilise la version de protocole { $theirs } et ce point utilise la version de protocole { $ours }. Mettez lptr à niveau sur le pair.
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
header-shell = INTERPRÉTEUR
header-directory = RÉPERTOIRE
header-created = CRÉÉE
header-attached = CONNECTÉS
msg-terminal-list-empty = aucune session de terminal ne s'exécute sur le point cible
msg-terminal-holder-needs-restart = le processus qui maintient les sessions de terminal sur le point cible utilise une autre version. Redémarrez ce processus pour utiliser ses sessions de terminal.
error-session-not-found = aucune session de terminal avec ce nom ou cet ID ne s'exécute sur le point cible. Pour un ID, écrivez '$' et l'ID ensemble entre guillemets simples, comme '$3fa9c01b'.
error-result-not-found = aucun résultat associé à cet identifiant n'est en attente sur le point cible. Un résultat ne peut être lu qu'une fois et disparaît avec sa session de terminal.
error-result-restarted = cette lecture du résultat s'est terminée, car le processus qui maintient les sessions du point cible a redémarré. Exécutez de nouveau la commande pour lire le résultat.
error-name-in-use = une session de terminal portant ce nom s'exécute déjà sur le point cible
error-shell-invalid = l'interpréteur de commandes n'existe pas sur le point cible ou ne peut pas s'exécuter
error-pty-unavailable = le point cible n'a pas pu ouvrir de périphérique terminal
error-resource-exhausted = le point cible ne dispose d'aucun processus ni d'aucun descripteur de fichier libre pour la session
error-size-too-large = la taille du terminal dépasse les limites : de 1 à 10000 colonnes, de 1 à 10000 lignes et au plus 16 MiB pour les cellules
error-holder-version = le processus qui maintient les sessions de terminal sur le point cible utilise une autre version. Redémarrez ce processus pour utiliser ses sessions de terminal.
error-holder-lost = le processus qui maintient les sessions de terminal sur le point cible s'est terminé et ses sessions de terminal ont disparu
error-holder-lock = le processus qui maintient les sessions du point conserve encore son verrou 5 secondes après son arrêt. Ses processus peuvent encore s'exécuter ; arrêtez-le de nouveau plus tard.
error-holder-unavailable = le processus qui maintient les sessions sur le point cible n'a pas démarré. Le journal du service sur le point cible indique la cause.
error-control-client = un client de contrôle n'envoie aucune touche
error-not-a-terminal = cette commande nécessite un terminal pour son entrée et sa sortie. Utilisez `terminal new -d` pour démarrer une session sans terminal.
error-detach-keys-invalid = la séquence de touches de déconnexion "{ $keys }" n'est pas valide. Utilisez une liste de touches séparées par des virgules, comme ctrl-\,d, ou la valeur none.
error-config-invalid = le fichier de configuration { $path } contient une valeur non valide pour { $key }
msg-attach-hint = connecté à la session de terminal { $name }. Appuyez sur { $keys } pour vous déconnecter.
msg-attach-hint-off = connecté à la session de terminal { $name }. La touche de déconnexion est désactivée.
msg-detach-pending = touche de déconnexion : terminez { $keys } ou appuyez sur une autre touche pour envoyer les deux
msg-detached = déconnecté de la session de terminal { $name }
msg-session-ended-code = la session de terminal s'est terminée : son interpréteur de commandes s'est terminé avec le code { $code }
msg-session-ended-signal = la session de terminal s'est terminée : son interpréteur de commandes s'est terminé avec le signal { $signal }
msg-session-stopped = la session de terminal { $name } a été arrêtée
msg-session-ended-still-running = la session de terminal s'est terminée : son interpréteur de commandes s'exécute encore comme processus { $pid }
label-session-id = ID de session
label-shell = Interpréteur
label-created = Créée
label-attached = Connectés
label-creator = Créateur
label-client = Client
kind-interactive = interactif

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
msg-process-exited = le processus { $id } s'est terminé de lui-même avec le code { $code }
msg-process-still-running = la session de terminal { $id } s'est terminée et son interpréteur de commandes s'exécute encore comme processus { $pid }
label-session = Session

## The default Point and the network flag (English until the translation lands)
error-config-read = impossible de lire le fichier de configuration { $path } : { $detail }
error-config-syntax = le fichier de configuration { $path } n'est pas un document TOML valide. Corrigez le fichier ou supprimez-le.
error-config-write = impossible d'écrire le fichier de configuration { $path } : { $detail }
error-no-config-dir = impossible de déterminer le répertoire de configuration. Attribuez un répertoire à LPTR_CONFIG_DIR.
error-no-default-point = aucun point n'est indiqué, LPTR_POINT n'est pas définie et aucun point par défaut n'est défini. Indiquez un point ou définissez-en un par défaut avec `lptr point use <point>`.
error-no-path-on-network = aucune route ne mène au point sur le réseau { $network }. Réseaux avec une route : { $available }
error-point-ambiguous = "{ $prefix }" correspond à plusieurs points : { $matches }. Indiquez plus de caractères de l'ID du point.
error-point-source-config = le point provient du point par défaut défini dans { $path }. Exécutez `lptr point use <point>` pour définir un autre point par défaut, ou `lptr point use --clear`.
error-point-source-env = le point "{ $value }" provient de la variable LPTR_POINT. Modifiez la variable ou supprimez-la de l'environnement.
error-point-unknown = aucun point contrôlé par ce point ne correspond à "{ $prefix }". Exécutez `lptr control list` pour les afficher.
error-session-on-other-network = la session avec le point passe par le réseau { $network } et a un flux ouvert. Fermez d'abord ce flux ou omettez --network.
header-active = ACTIVE
state-draining = drainage
msg-default-point-cleared = le point par défaut { $name } ({ $short }) a été supprimé. Aucun point par défaut n'est maintenant défini.
msg-default-point-none = aucun point par défaut n'est défini
msg-default-point-none-set = aucun point par défaut n'était défini
msg-default-point-removed = le point supprimé était le point par défaut. Aucun point par défaut n'est maintenant défini.
msg-default-point-set = le point par défaut est maintenant { $name } ({ $short })
msg-default-point-show = point par défaut : { $name } ({ $short }), source : { $source }
msg-default-point-show-env = point par défaut : { $value }, source : { $source }
msg-point-from-config = point : { $name } ({ $short })
msg-point-from-env = point : { $value } (LPTR_POINT)

# Remote files
error-file-exists = { $path } existe déjà
error-file-hash-mismatch = le SHA-256 de { $path } diffère entre les deux extrémités
error-file-io = l'opération sur le fichier a échoué à { $path } (erreur { $errno })
error-file-name-invalid = le nom n'est pas valide sur le point cible : { $path }
error-file-no-space = le disque est plein (ENOSPC) à { $path }
error-file-not-a-file = { $path } n'est pas un fichier
error-file-not-a-folder = { $path } n'est pas un dossier
error-file-not-empty = le dossier { $path } n'est pas vide
error-file-not-found = { $path } n'existe pas sur le point cible
error-file-permission-denied = permission refusée : { $path }
error-file-protected-folder = macOS protège { $path }. Sur le point cible, autorisez LoopTier dans Réglages Système > Confidentialité et sécurité > Fichiers et dossiers
error-file-special = { $path } est une FIFO, un périphérique ou un socket
error-file-target-silent = le point cible n'a rien envoyé pendant 10 secondes, donc la commande s'est arrêtée
header-modified = MODIFIÉ
header-size = TAILLE
kind-file = fichier
kind-folder = dossier
kind-link = lien
kind-other = autre
label-children = Éléments
label-kind = Type
label-mode = Mode
label-modified = Modifié
label-path = Chemin
label-size = Taille
label-target = Cible du lien
msg-file-moved = { $from } déplacé vers { $to }
msg-file-plan-more = et { $count } chemin(s) de plus
msg-file-plan-move = déplacerait { $path }
msg-file-plan-remove = supprimerait { $path }
msg-file-progress = { $bytes } octets, { $rate } octets/s, { $secs } s
msg-file-removed = { $path } supprimé : { $count } chemin(s) au total
msg-file-rm-stopped = suppression de { $path } arrêtée : { $count } chemin(s) supprimé(s), le reste demeure
msg-file-rm-stopped-no-count = suppression arrêtée. Le point cible n'a envoyé aucun total en 5 secondes.
msg-file-tree-skipped = { $status } { $rel } : { $reason }
usage-file-json-stdout = --json ne fonctionne pas avec - comme fichier local. Omettez --json ou indiquez un fichier local.
usage-file-mv-cross-point = file mv agit sur un seul point. La source et la cible désignent deux points.
usage-file-mv-empty-path = file mv exige un chemin des deux côtés. Un chemin vide ne désigne aucun fichier. Pour désigner le dossier personnel, écrivez ~.
usage-file-recursive-stdin = - (stdin) ne fonctionne pas avec --recursive. Indiquez un dossier local.
usage-file-recursive-stdout = - (stdout) ne fonctionne pas avec --recursive. Indiquez un dossier local.
usage-file-rm-empty-path = file rm exige un chemin. Un chemin vide ne désigne aucun fichier. Pour désigner le dossier personnel, écrivez ~.

# Clipboard
error-clipboard-busy = le presse-papiers du point est occupé ; exécutez la commande de nouveau
error-clipboard-empty = le presse-papiers du point est vide
error-clipboard-empty-text = le texte est vide ; vider le presse-papiers n'est pas une commande
error-clipboard-hash-mismatch = l'élément du presse-papiers a changé en route et son hash ne correspond pas ; exécutez la commande de nouveau
error-clipboard-image-only = le presse-papiers du point contient une image et pas de texte ; utilisez --image <path> pour enregistrer l'image
error-clipboard-image-stdout-json = --json et --image - écrivent tous deux sur la sortie standard ; donnez à --image un chemin de fichier
error-clipboard-no-data-control = la session graphique du point ne donne au service aucun accès au presse-papiers ; une session GNOME n'offre pas le protocole data-control
error-clipboard-no-display = le point n'a pas de session graphique, donc pas de presse-papiers ; ouvrez une session de bureau sur le point
error-clipboard-no-text = donnez le texte, --stdin ou --file <path>
error-clipboard-not-png = l'image n'est pas un fichier PNG ; le presse-papiers accepte uniquement les images PNG
error-clipboard-not-text = le texte n'est pas de l'UTF-8 valide ; le presse-papiers accepte uniquement le texte UTF-8
error-clipboard-pasteboard-denied = macOS a refusé la lecture du pasteboard ; autorisez le service dans le réglage « Coller depuis d'autres apps »
error-clipboard-text-and-input = avec --stdin ou --file, donnez le point seul
error-clipboard-watch-image-folder = avec --watch, --image prend un dossier, pas -
msg-clipboard-progress = { $bytes } octets, { $rate } octets/s, { $secs } s
msg-clipboard-watch-busy = changement ignoré : le presse-papiers du point est resté occupé
msg-clipboard-watch-item = seq { $seq } de { $origin } : { $type }, { $size } octets
msg-clipboard-watch-mixed = seq { $seq } de { $origin } : texte, { $text } octets, et image, { $image } octets
msg-clipboard-watch-skipped = seq { $seq } de { $origin } : élément masqué ou transitoire ignoré ; --include-concealed l'affiche

# The service commands and the watch form
error-service-older = le service utilise une version plus ancienne que cette ligne de commande. Redémarrez-le après une mise à niveau.
header-change = CHANGEMENT
kind-change-added = ajouté
kind-change-updated = actualisé
kind-change-removed = supprimé
error-watch-lagged = la surveillance a pris du retard sur les changements du service. Redémarrez-la pour obtenir un état à jour.
error-terminal-list-watch-point = terminal list --watch suit uniquement les sessions de ce point. Exécutez la commande sans point et sans --network.
msg-terminal-holder-running = le processus qui maintient les sessions de terminal de ce point s'exécute
msg-terminal-holder-absent = aucun processus qui maintient les sessions de terminal ne s'exécute sur ce point
msg-terminal-list-empty-here = aucune session de terminal ne s'exécute sur ce point
msg-terminal-holder-needs-restart-here = le processus qui maintient les sessions de terminal de ce point utilise une autre version. Redémarrez le processus pour utiliser ses sessions de terminal.
msg-terminal-list-watch-help = Affichez l'état, puis chaque changement, jusqu'à l'arrêt de la commande. La surveillance porte uniquement sur ce point : LPTR_POINT et le point par défaut ne s'appliquent pas.

# -- The session holder --
msg-holder-help = Redémarrez ou arrêtez le processus qui maintient les sessions d'un point.
msg-holder-restart-help = Faites passer le processus qui maintient les sessions d'un point au binaire installé sans l'arrêter. Chaque session conserve son interpréteur, son écran et son historique de défilement.
msg-holder-restart-force-help = Si une vérification échoue, arrêtez l'ancien processus et terminez ses sessions. La prochaine requête démarre alors un nouveau processus.
msg-holder-restart-dry-run-help = Exécutez uniquement les vérifications du redémarrage et ne changez rien.
msg-holder-stop-help = Arrêtez le processus qui maintient les sessions d'un point et terminez toutes ses sessions de terminal et d'agent.
msg-holder-stop-force-help = Terminez les sessions ouvertes avec le processus qui les maintient.
msg-holder-stop-dry-run-help = Répertoriez les sessions que l'arrêt termine et n'arrêtez rien.
msg-holder-restarted =
    { $count ->
        [one] le processus qui maintient les sessions est passé de { $before } à { $after } sans s'arrêter, avec { $count } session, en { $millis } ms
       *[other] le processus qui maintient les sessions est passé de { $before } à { $after } sans s'arrêter, avec { $count } sessions, en { $millis } ms
    }
msg-holder-restart-forced =
    { $count ->
        [one] la vérification a échoué, donc l'ancien processus s'est arrêté et { $count } session s'est terminée ; un nouveau processus dessert le point
       *[other] la vérification a échoué, donc l'ancien processus s'est arrêté et { $count } sessions se sont terminées ; un nouveau processus dessert le point
    }
msg-holder-none = aucun processus qui maintient les sessions ne s'exécute sur le point
msg-holder-stopped =
    { $count ->
        [one] le processus qui maintient les sessions s'est arrêté et { $count } session s'est terminée
       *[other] le processus qui maintient les sessions s'est arrêté et { $count } sessions se sont terminées
    }
msg-holder-stop-dry-run =
    { $count ->
        [0] l'arrêt ne termine aucune session
        [one] l'arrêt termine { $count } session :
       *[other] l'arrêt termine { $count } sessions :
    }
msg-holder-session = { $name } (${ $id }), { $kind }
msg-holder-session-terminal = une session de terminal
msg-holder-session-agent = une session d'agent
msg-holder-restart-dry-run =
    { $count ->
        [one] la vérification a réussi : { $count } session resterait lorsque le processus qui maintient les sessions passe de { $before } à { $after }
       *[other] la vérification a réussi : { $count } sessions resteraient lorsque le processus qui maintient les sessions passe de { $before } à { $after }
    }
msg-holder-restart-dry-run-failed =
    { $count ->
        [0] la vérification a échoué ; holder restart --force ne terminerait aucune session
        [one] la vérification a échoué ; holder restart --force terminerait { $count } session :
       *[other] la vérification a échoué ; holder restart --force terminerait { $count } sessions :
    }
msg-holder-old-runs = l'ancien processus s'exécute toujours avec toutes les sessions. Terminez les sessions et démarrez un nouveau processus avec : lptr holder restart --force
warn-install-holder-socket-kept = avertissement : l'unité de socket du processus qui maintient les sessions conserve son ancien texte, car le processus s'exécute ; les sessions restent en place. Le nouveau texte s'applique lors d'une installation après la fin du processus. Terminez maintenant le processus et ses sessions avec : lptr service install --force
warn-install-holder-check = avertissement : le processus qui maintient les sessions conserve la compilation précédente, car sa vérification a échoué ; les sessions restent en place. Terminez-les et démarrez la nouvelle compilation avec : lptr holder restart --force
error-restart-unsupported = le processus qui maintient les sessions du point utilise une version qui ne peut pas redémarrer sans s'arrêter
error-state-version = le nouveau binaire ne peut pas lire l'état enregistré du processus qui maintient les sessions en cours d'exécution
error-restart-failed = le redémarrage du processus qui maintient les sessions a échoué avant le démarrage du nouveau binaire. Le journal du processus sur le point indique l'étape.
error-restart-running = un autre redémarrage du processus qui maintient les sessions est en cours. Réessayez à la fin de celui-ci.
error-restart-input-stalled = un programme d'une session n'a lu aucune entrée pendant 5 secondes, donc le processus qui maintient les sessions n'a pas redémarré
error-sessions-open = des sessions sont ouvertes dans le processus qui les maintient et l'arrêt les termine. Répertoriez-les avec --dry-run ou terminez-les avec --force.
error-service-holder-lock = le processus qui maintient les sessions de ce point s'exécute encore 5 secondes après l'arrêt du service. Terminez le processus, puis exécutez de nouveau la commande.
error-service-socket-path = le chemin du socket du processus qui maintient les sessions, { $path }, dépasse 107 octets. Utilisez un répertoire de données plus court.

# -- The agent commands --
msg-agent-help = Enregistrez les agents de programmation d'un point et consultez leur état.
msg-agent-list-help = Répertoriez les agents d'un point avec leur disponibilité.
msg-agent-show-help = Affichez un agent d'un point avec ses champs et sa disponibilité.
msg-agent-add-help = Ajoutez un agent au registre d'un point.
msg-agent-set-help = Modifiez les champs d'un agent d'un point. L'ID et le type ne changent jamais.
msg-agent-remove-help = Supprimez un agent du registre d'un point.
msg-agent-point-help = Le point (préfixe ou ID complet de l'appareil). Sans cette valeur, la commande utilise LPTR_POINT, le point par défaut ou ce point.
msg-agent-id-help = L'ID de l'agent : 1 à 64 lettres minuscules, chiffres et traits d'union, sans trait d'union au début ni à la fin.
msg-agent-type-help = Le type de l'agent : codex, claude, pi, opencode ou custom.
msg-agent-name-help = Le nom d'affichage : 1 à 64 caractères. Deux agents d'un point ne partagent jamais un nom, sans distinction de casse.
msg-agent-exec-help = Le chemin absolu de l'exécutable. Un agent de type custom en a besoin.
msg-agent-arg-help = Un argument de lancement. Répétez l'option pour chaque argument, dans l'ordre.
msg-agent-env-help = Une variable d'environnement du lancement, au format KEY=VALUE. Répétez l'option pour chaque variable.
msg-agent-no-args-help = Supprimez tous les arguments de lancement.
msg-agent-no-env-help = Supprimez toutes les variables d'environnement.
msg-agent-json-help = Affichez la sortie au format JSON.
msg-agent-network-help = Ouvrez la session uniquement sur ce réseau : local ou le nom d'un profil réseau.
msg-agent-codex-home-help = Le dossier d'accueil de Codex (type codex).
msg-agent-profile-help = Le profil Codex (type codex).
msg-agent-config-dir-help = Le dossier de configuration de Claude Code (type claude).
msg-agent-permission-mode-help = Le mode d'autorisation de Claude Code : default, acceptEdits, plan, auto ou dontAsk (type claude).
msg-agent-agent-dir-help = Le dossier de l'agent Pi (type pi).
msg-agent-session-dir-help = Le dossier des sessions Pi (type pi).
msg-agent-provider-help = Le fournisseur de Pi (type pi).
msg-agent-pi-model-help = Le motif de modèle Pi, limité à 256 octets. Un fournisseur l'exige (type pi).
msg-agent-thinking-help = Le niveau de réflexion de Pi : default, off, minimal, low, medium, high, xhigh ou max (type pi).
msg-agent-config-file-help = Le fichier de configuration d'OpenCode (type opencode).
msg-agent-added = « { $id } » ajouté ({ $type }, { $state })
msg-agent-changed = champs modifiés : { $fields }
msg-agent-removed = « { $id } » supprimé
msg-agent-none = aucun agent n'est enregistré sur ce point ; ajoutez-en un avec : lptr agent add
header-agent = AGENT
header-agent-name = NOM
header-availability = DISPONIBILITÉ
header-version = VERSION
label-agent-id = ID de l'agent
label-executable = Exécutable
label-agent-codex-home = Dossier d'accueil de Codex
label-agent-profile = Profil
label-agent-config-dir = Dossier de configuration
label-agent-permission-mode = Mode d'autorisation
label-agent-agent-dir = Dossier de l'agent
label-agent-session-dir = Dossier des sessions
label-agent-provider = Fournisseur
label-agent-pi-model = Modèle
label-agent-thinking = Réflexion
label-agent-config-file = Fichier de configuration
label-arguments = Arguments
label-environment = Environnement
label-availability = Disponibilité
error-agent-duplicate = un agent avec l'ID « { $id } » existe déjà sur ce point
error-agent-duplicate-name = un agent nommé « { $name } » existe déjà sur ce point ; deux agents ne partagent jamais un nom, sans distinction de casse
error-agent-unknown = aucun agent n'a l'ID « { $id } » ; les ID connus sont : { $known }
error-agent-busy = l'agent « { $id } » a des sessions en cours d'exécution : { $sessions } ; arrêtez-les d'abord
error-agent-unknown-type = le point ne connaît pas le type d'agent « { $type } » ; mettez à jour lptr sur ce point
error-agent-invalid-params = un paramètre de l'agent enfreint sa règle : { $detail }
error-agent-registry-invalid = le registre des agents ne peut pas être analysé : { $detail } ; réparez le fichier ou déplacez-le
usage-agent-id = l'ID d'agent « { $id } » n'est pas valide ; utilisez 1 à 64 lettres minuscules, chiffres et traits d'union, sans trait d'union au début ni à la fin
usage-agent-custom-exec = un agent de type custom exige --exec <path>
usage-agent-exec-absolute = le chemin « { $path } » de --exec n'est pas absolu ; donnez le chemin complet
usage-agent-foreign-field = le type { $type } n'accepte pas --{ $flag } ; ses champs sont : { $flags }
usage-agent-select = « { $value } » n'est pas une valeur de --{ $flag } ; utilisez l'une des valeurs suivantes : { $values }
usage-agent-env-form = « { $value } » n'est pas au format KEY=VALUE ; KEY commence par une lettre ou « _ » et contient uniquement des lettres, des chiffres et « _ »
usage-agent-env-repeat = la clé d'environnement { $key } est donnée deux fois
usage-agent-set-no-field = agent set exige au moins un champ à modifier
usage-agent-pi-model-needed = un fournisseur Pi exige un modèle ; donnez --pi-model <pattern>
usage-agent-size = l'entrée de l'agent ne tient pas dans le corps d'une trame transmise ; utilisez des arguments et des valeurs d'environnement moins nombreux ou plus courts

# -- Agent sessions --
msg-agent-session-help = Démarrez, connectez, répertoriez et arrêtez les sessions d'agent d'un point.
msg-agent-session-new-help = Démarrez une session d'agent dans un répertoire d'un point et connectez-vous à cette session.
msg-agent-session-attach-help = Connectez-vous à une session d'agent d'un point. Une session terminée redémarre avec sa forme de reprise.
msg-agent-session-list-help = Répertoriez les sessions d'agent d'un point.
msg-agent-session-show-help = Affichez une session d'agent d'un point avec son processus et ses clients.
msg-agent-session-send-help = Écrivez une instruction dans l'entrée d'une session d'agent, puis envoyez Enter.
msg-agent-session-interrupt-help = Envoyez la touche d'interruption du type d'agent à une session d'agent.
msg-agent-session-stop-help = Arrêtez une session d'agent d'un point et supprimez son enregistrement.
msg-agent-session-agent-help = L'ID de l'agent.
msg-agent-session-cwd-help = Le répertoire absolu de la session sur le point.
msg-agent-session-branch-help = La branche existante à extraire avant le démarrage.
msg-agent-session-name-help = Le nom de la session : 1 à 64 caractères, sans ':', sans '.', sans caractère de contrôle et sans '-' ni '$' au début.
msg-agent-session-detached-help = Démarrez la session et revenez immédiatement, sans vous connecter.
msg-agent-session-selector-help = La session : son nom, ou '$' et son ID entre guillemets d'interpréteur de commandes.
msg-agent-session-attach-selector-help = La session : son nom, '$' et son ID, ou '@' et un ID de session natif avec --agent.
msg-agent-session-all-help = Ajoutez les sessions enregistrées des magasins d'agents du point.
msg-agent-session-detach-keys-help = La séquence de touches de déconnexion au format docker, ou none.
msg-agent-session-prompt-help = Une instruction avec un saut de ligne est saisie en mode collage. Écrivez après '--' une instruction qui commence par '-', par exemple : lptr agent session send task-1 -- "-v is a flag".
msg-agent-session-stdin-help = Lisez toute l'instruction depuis l'entrée standard et envoyez-la en mode collage.
msg-agent-session-list-agent-help = Conservez uniquement les sessions de cet agent.
msg-file-agent-help = Démarrez une session d'agent dans un dossier d'un point. Un chemin absent ou un fichier provoque un échec avant la création d'une session.
msg-file-agent-directory-help = Le dossier sur le point : [<point>:]<directory>. Un lien vers un dossier est suivi.
header-branch = BRANCHE
header-native = NATIF
state-ended = ended
state-saved = saved
label-agent = Agent
label-branch = Branche
label-duration = Durée
label-holder-session = Session du processus de maintien
label-native-id = ID natif
msg-agent-session-started = { $name }
msg-agent-session-sent =
    { $bytes ->
        [one] { $bytes } octet envoyé
       *[other] { $bytes } octets envoyés
    }
msg-agent-session-interrupted = touche d'interruption envoyée
msg-agent-session-stopped-signal = l'agent s'est terminé avec le signal { $signal }
msg-agent-session-stopped-code = l'agent s'est terminé de lui-même avec le code { $code }
msg-agent-session-stopped-running = la session s'est fermée et l'agent s'exécute toujours en tant que processus { $pid }
msg-agent-session-stopped-ended = l'enregistrement de la session terminée a disparu
msg-agent-session-resumed = la session { $name } a redémarré avec la forme de reprise de son type
msg-agent-attach-hint = connecté à la session d'agent { $name }. Appuyez sur { $keys } pour vous déconnecter.
msg-agent-attach-hint-off = connecté à la session d'agent { $name }. La touche de déconnexion est désactivée.
msg-agent-session-detached = déconnecté de la session d'agent { $name }
msg-agent-session-ended-code = la session d'agent s'est terminée : son agent a quitté avec le code { $code }
msg-agent-session-ended-signal = la session d'agent s'est terminée : son agent s'est terminé avec le signal { $signal }
msg-agent-session-ended-early = l'agent de la session { $name } s'est arrêté avant que vous vous y connectiez ; consultez son état de sortie avec : lptr agent session show { $args }
msg-agent-session-ended-early-resume = l'agent de la session { $name } s'est arrêté avant que vous vous y connectiez ; consultez son état de sortie avec : lptr agent session show { $args } ; redémarrez-le avec : lptr agent session attach { $args }
msg-agent-session-closed = la session d'agent { $name } a été arrêtée
msg-agent-session-list-empty = aucune session d'agent n'existe sur le point cible ; démarrez-en une avec : lptr agent session new
msg-agent-session-list-empty-here = aucune session d'agent n'existe sur ce point ; démarrez-en une avec : lptr agent session new
msg-agent-holder-needs-restart = le processus qui maintient les sessions sur le point cible utilise une autre version. Redémarrez-le pour utiliser les sessions d'agent.
msg-agent-holder-needs-restart-here = le processus qui maintient les sessions sur ce point utilise une autre version. Redémarrez-le pour utiliser les sessions d'agent.
msg-agent-store-warning = les sessions enregistrées de l'agent { $agent } n'ont pas pu être lues : { $detail }
msg-agent-saved-left-out =
    { $count ->
        [one] la liste omet { $count } ancienne session enregistrée de l'agent { $agent } ; connectez-vous à celle-ci avec : lptr agent session attach '@<native-id>' --agent { $agent }
       *[other] la liste omet { $count } anciennes sessions enregistrées de l'agent { $agent } ; connectez-vous à l'une d'elles avec : lptr agent session attach '@<native-id>' --agent { $agent }
    }
error-agent-unavailable = l'exécutable de l'agent ne fonctionne pas : { $detail } ; vérifiez-le avec : lptr agent show
error-agent-not-a-terminal = cette commande exige un terminal pour son entrée et sa sortie. Utilisez `agent session new -d` pour démarrer une session sans terminal.
error-agent-holder-version = le processus qui maintient les sessions sur le point cible utilise une version sans sessions d'agent. Redémarrez-le pour démarrer une session d'agent.
error-agent-holder-lost = le processus qui maintient les sessions sur le point cible s'est terminé avec ses sessions d'agent ; redémarrez une session terminée avec : lptr agent session attach
error-agent-input-stalled = l'agent n'a accepté aucune entrée pendant 5 secondes ; l'entrée précédente reste dans l'agent
error-agent-session-ended = l'agent de cette session s'est terminé ; redémarrez-le avec : lptr agent session attach
error-agent-no-resume-form = un agent de type custom n'a pas de forme de reprise, donc sa session ne peut pas redémarrer ; démarrez-en une nouvelle avec : lptr agent session new
error-agent-native-id-unknown = l'ID de session natif de cette session est inconnu, donc elle ne peut pas redémarrer ; démarrez-en une nouvelle avec : lptr agent session new
error-agent-not-a-git-tree = le répertoire de la session n'est pas un arbre de travail git, donc --branch ne s'applique pas
error-agent-tree-dirty = le répertoire de la session contient des modifications de fichiers suivis ; exécutez commit ou stash avant --branch
error-agent-branch-not-found = la branche n'existe pas ; les branches sont : { $detail }
error-agent-checkout-failed = échec de git checkout : { $detail }
error-agent-checkout-timeout = git checkout a dépassé sa limite de 60 secondes et le service l'a arrêté. Le répertoire de la session peut se trouver entre deux branches ; vérifiez-le avec : git status
error-agent-branch-name = un nom de branche qui commence par '-' n'est pas accepté
error-agent-git-unavailable = git ne se trouve pas dans le chemin de recherche du service sur le point cible
error-agent-session-not-found = aucune session d'agent avec ce nom ou cet ID n'existe sur le point cible. Pour un ID, écrivez '$' et l'ID entre guillemets d'interpréteur de commandes, par exemple '$3fa9c01b'.
error-agent-name-in-use = une session avec ce nom existe déjà sur le point cible ; les sessions d'agent et de terminal partagent un même espace de noms
usage-agent-session-cwd-absolute = le chemin « { $path } » de --cwd n'est pas absolu ; donnez le chemin complet sur le point
usage-agent-session-native-agent = une session de la forme @<native-id> exige --agent <agent>
usage-agent-session-watch-point = agent session list --watch suit uniquement les sessions de ce point. Exécutez cette commande sans point et sans --network.
usage-agent-session-watch-all = agent session list --watch ne suit pas les sessions enregistrées des magasins d'agents. Exécutez cette commande sans --all.
usage-agent-session-prompt-both = donnez l'instruction comme argument ou avec --stdin, pas les deux
usage-agent-session-prompt-none = donnez l'instruction comme argument ou avec --stdin
usage-agent-session-prompt-too-large = l'instruction contient { $bytes } octets ; la limite est de 1000000 octets
service-unit-written = fichier d'unité écrit : { $path }
service-unit-rewritten = fichier d'unité réécrit : { $path } ; le service redémarre avec le nouveau chemin
service-plist-rewritten = plist réécrit : { $path } ; le service redémarre avec le nouveau chemin
service-linger-refused = avertissement : l'hôte a refusé la persistance ; le service s'arrête à la dernière déconnexion jusqu'à l'exécution de cette commande : loginctl enable-linger { $user }
service-uninstalled = fichier d'unité supprimé : { $path } ; le répertoire de données reste en place
service-manager-started = { $name } activé et démarré
service-manager-stopped = { $name } arrêté et désactivé ; il reste arrêté après un redémarrage du système
service-manager-restarted = { $name } redémarré
service-manager-line = gestionnaire de services : { $kind }, { $fields }
service-manager-unknown = gestionnaire de services : inconnu ({ $reason })
service-manager-not-installed = non installé
service-manager-installed = installé
service-manager-enabled = activé
service-manager-disabled = désactivé
service-manager-pid = PID { $pid }
service-manager-restarts = redémarrages { $count }
service-manager-last-exit = dernier code de sortie { $code }
service-manager-last-signal = dernier signal de sortie { $signal }
service-binary-line = binaire : { $path }, version sur le disque { $disk }, version en cours d'exécution { $running }
service-binary-missing-line = binary: { $path } est absent, compilation en cours d'exécution { $running }
service-value-unknown = inconnu
service-holder-line = holder: { $build }
msg-service-upgrade-help = Faites passer le service installé et le processus qui maintient ses sessions à la compilation au chemin indiqué par l'unité. Chaque session reste active.
msg-service-upgrade-json-help = Affichez le résultat au format JSON.
msg-service-upgrade-not-installed = aucun service n'est installé ; rien n'a changé. Pour installer le service, exécutez : lptr service install
msg-service-upgrade-outside-manager = un service s'exécute hors du gestionnaire de services ; aucun second service ne démarre et rien n'a changé
msg-service-upgrade-other-binary = l'unité indique { $path }, qui n'est pas ce programme ; rien n'a changé
msg-service-upgrade-current = la compilation { $build } est déjà la compilation actuelle ; rien n'a changé
msg-service-upgraded =
    { $count ->
        [one] le service est passé de { $before } à { $after } ; { $count } session reste active
       *[other] le service est passé de { $before } à { $after } ; { $count } sessions restent actives
    }
error-service-socket-not-started = { $error } ; le démarrage de lptr-holder.socket après son arrêt a aussi échoué : { $start }
error-service-upgrade-count-unknown = le nombre de sessions est inconnu : { $cause }
error-service-upgrade-sessions-open =
    { $count ->
        [one] { $count } session est ouverte sur ce point et cette mise à niveau la termine ; rien n'a changé
       *[other] { $count } sessions sont ouvertes sur ce point et cette mise à niveau les termine ; rien n'a changé
    }
service-count-doubt-other-process = un processus autre que le processus principal de l'unité a répondu
service-count-doubt-no-credential = le système n'a indiqué aucun processus pour la connexion au service
service-count-doubt-no-answer = le service n'a donné aucune réponse exploitable
service-count-doubt-holder-lock = un processus qui maintient les sessions s'exécute et aucun service ne répond
service-count-doubt-holder-state = le service ne peut pas lister les sessions du processus qui les maintient
msg-completions-help = Affichez le script de complétion d'un interpréteur de commandes. La touche Tab complète alors les commandes, les sous-commandes et les options de lptr.
msg-completions-shell-help = L’interpréteur de commandes du script.
msg-service-other-build-notice = notice: le service utilise la compilation { $service } et ce lptr utilise la compilation { $client }. Pour faire passer le service à cette compilation, exécutez : lptr service upgrade
service-manual-setup = { $reason } ; le texte du fichier d'unité suit pour une configuration manuelle
error-service-no-runtime-dir = XDG_RUNTIME_DIR n'est pas définie ; aucun gestionnaire de services utilisateur n'est accessible depuis cette session
error-service-no-user-manager = aucun gestionnaire d'utilisateur systemd sur cet hôte ({ $condition })
service-condition-no-systemctl = systemctl n'est pas dans PATH
service-condition-manager-state = systemctl --user is-system-running a répondu « { $state } »
error-service-foreground = un service s'exécute hors du gestionnaire de services ; arrêtez d'abord ce service, puis exécutez de nouveau la commande
error-service-not-installed = le service n'est pas installé ; exécutez : lptr service install
error-service-manager-failed = { $tool } s'est terminé avec le code { $code }
error-service-manager-failed-detail = { $tool } s'est terminé avec le code { $code } : { $detail }
error-service-manager-unsupported = le gestionnaire de services de cette plateforme n'est pas encore pris en charge ; exécutez : lptr service run
error-service-bootout-past-bound = launchd conserve toujours l'agent { $secs } secondes après launchctl bootout ; launchd indique { $state }
error-service-start-silent = le service n'a pas répondu dans les { $secs } secondes suivant son démarrage ; le gestionnaire de services indique { $state } ; consultez : lptr service status
error-service-sessions-open =
    { $count ->
        [one] une session est ouverte sur ce point et cette commande la termine ; exécutez-la de nouveau avec --force
       *[other] { $count } sessions sont ouvertes sur ce point et cette commande les termine ; exécutez-la de nouveau avec --force
    }
service-force-help = Terminez les sessions ouvertes de ce point (Linux).
service-force-help-reinstall = Terminez les sessions ouvertes de ce point lorsque l'installation termine le processus qui maintient les sessions (Linux).
service-help-example = Exemple : { $command }.
service-run-about = Démarrez le service au premier plan.
service-run-log-level-help = Le niveau de journalisation de cette exécution : info, debug ou trace. RUST_LOG le remplace ; la clé log_level de service.toml est la valeur par défaut.
service-run-log-level-unknown = niveau de journalisation inconnu « { $value } » ; utilisez info, debug ou trace
service-logs-about = Lisez le journal du service dans le journal système.
service-logs-lines-help = Affichez les N dernières lignes (100 par défaut).
service-logs-follow-help = Continuez à lire les nouvelles lignes.
service-logs-since-help = Affichez les lignes postérieures à une durée (10m, 2h, 1d) ou à un horodatage (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS).
service-logs-since-invalid = « { $value } » n'est ni une durée (<N>m, <N>h, <N>d) ni un horodatage (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS)
service-logs-json-help = Affichez un objet JSON par ligne.
error-service-sessions-unknown = le nombre de sessions est inconnu : le service n'a fourni aucun nombre dans un délai de { $secs } secondes, ou un processus qui maintient les sessions s'exécute sans le service ; cette commande peut terminer des sessions ouvertes ; exécutez-la de nouveau avec --force
error-service-no-home = HOME n'est pas définie ; le dossier de l'unité est inconnu
error-service-io-run-tool = impossible d'exécuter { $tool } : { $error }
error-service-io-binary-path = impossible de lire le chemin du binaire en cours d'exécution : { $error }
error-service-io-create-folder = impossible de créer { $path } : { $error }
error-service-io-write-file = impossible d'écrire { $path } : { $error }
error-service-io-remove-file = impossible de supprimer { $path } : { $error }
error-service-tool-missing = { $tool } n'est pas dans PATH ; le journal du service est lu avec cet outil
error-service-busy = le service n'a pas accepté la connexion. Redémarrez-le avec : lptr service run

# The management of an EasyTier network
usage-network-duplicate-peer = l'URL du pair { $url } apparaît deux fois
error-network-type-exists = ce point possède déjà un réseau de type { $type }. Un point ne peut avoir qu'un réseau de ce type.
error-network-type-unsupported = le réseau { $name } est un réseau Tailcat et ne permet pas d'établir un lien. Établissez le lien entre les points via Local, Tailscale ou EasyTier.
usage-network-relay = la valeur de relais "{ $value }" n'est ni "public" ni un nom DNS
msg-network-add-tailcat-help = Ajoutez un réseau Tailcat. Il ne nécessite ni compte ni serveur de contrôle.
msg-network-add-relay-help = La source de relais : "public" pour les serveurs de relais gratuits de Tailscale, ou le nom DNS de votre serveur de relais. La valeur par défaut est "public".
msg-network-tailcat-notice =
    notice: ce réseau utilise les serveurs de relais gratuits de Tailscale (tailcat.dev).
      Ils limitent le débit et ne garantissent pas la disponibilité. Tailscale peut mettre fin à l'accès à tout moment.
      Un serveur de relais voit les clés de tunnel, les adresses réseau et les moments de transmission de vos points.
      Il ne peut pas lire vos données : LoopTier chiffre toutes les données de bout en bout.
      Votre propre serveur de relais : lptr network set <name> --relay <host>
label-cause = Cause
label-tunnel-address = Adresse du tunnel
label-relay = Relais
label-relay-region = Région du relais
msg-network-state = "{ $name }" : { $state }
msg-network-restarted = réseau "{ $name }" redémarré ({ $state })
msg-network-sessions-closed = sessions fermées : { $count }
error-network-stopped = le réseau "{ $name }" est à l'état stopped. Exécutez `lptr network up { $name }` pour le démarrer.
msg-network-up-help = Démarrez l'instance d'un profil réseau à l'état stopped.
msg-network-down-help = Arrêtez l'instance d'un profil réseau et maintenez le profil à l'état stopped. Les sessions sur le réseau se terminent.
msg-network-reconnect-help = Redémarrez l'instance d'un profil réseau. Les sessions sur le réseau se terminent.
msg-network-add-peer-help = Une URL de pair à contacter. Répétez l'option pour ajouter des pairs. Sans pair, le profil est le premier nœud du réseau.
msg-network-set-help = Modifiez les champs d'un profil réseau. Une instance en cours d'exécution redémarre et ses sessions se terminent.
msg-network-set-name-help = Le nouveau nom d'affichage du profil.
msg-network-set-secret-help = Lisez le nouveau secret du réseau depuis l'entrée standard.
msg-network-set-peer-help = Une URL de pair de la nouvelle liste. Répétez l'option pour ajouter des pairs. La liste remplace la liste enregistrée.
msg-network-set-address-help = La nouvelle adresse virtuelle : "auto" ou un CIDR.
msg-network-remove-help = Supprimez un profil réseau avec son instance, son dossier d'état et ses enregistrements de route. Les sessions sur le réseau se terminent.
usage-network-set-no-field = network set exige au moins un champ : --name, --secret-stdin, --peer, --address ou --hostname
msg-network-changed = champs modifiés : { $fields }
msg-network-peer-url = Pair : { $url }
msg-network-peer-status = Pair : { $url } ({ $status })
msg-network-peer-cause = Pair : { $url } ({ $status } : { $cause })
label-enabled = Activé
header-path = CHEMIN

# The login and the management of a Tailscale network
label-login-url = URL de connexion
label-control = Contrôle
label-health = État de santé
label-control-server = Serveur de contrôle
msg-network-login-help = Connectez le nœud d'un réseau Tailscale. La commande affiche l'URL de connexion et attend que le nœud rejoigne le réseau.
msg-network-logout-help = Déconnectez le nœud d'un réseau Tailscale. Le serveur de contrôle fait expirer la clé du nœud. Les sessions sur le réseau se terminent.
msg-network-login-key-help = Lisez une clé d'authentification depuis l'entrée standard. Le nœud rejoint le réseau sans navigateur.
msg-network-login-timeout-help = La durée maximale d'attente en secondes. La valeur par défaut est 0 : aucune limite. La connexion continue après la limite.
msg-network-login-url = Connectez-vous à l'adresse : { $url }
msg-network-login-state = "{ $name }" : { $state }
msg-network-login-done = joined "{ $name }" ({ $state }) : { $ips }
msg-network-login-joined = le réseau "{ $name }" est à l'état joined ; aucune modification. Pour vous reconnecter, exécutez `lptr network logout { $name }`, puis `lptr network login { $name }`.
msg-network-login-hint = Exécutez `lptr network login { $name }` pour vous connecter.
msg-network-logout-done = déconnecté de "{ $name }" ({ $state })
msg-network-logout-key-stays = la machine { $hostname } reste sur le serveur de contrôle avec une clé valide. Un administrateur peut la supprimer depuis ce serveur.
msg-network-identity-changed = l'identité du nœud a changé : le serveur de contrôle contient une nouvelle machine ; l'ancienne machine reste expirée jusqu'à sa suppression par un administrateur
error-login-failed = échec de la connexion : { $detail }
error-login-timeout = la connexion ne s'est pas terminée dans les { $secs } secondes. La connexion continue. Exécutez `lptr network show { $name }` pour consulter l'URL de connexion.
error-logout-failed = échec de la déconnexion : { $detail }. La clé du nœud reste valide sur le serveur de contrôle.
error-needs-auth = le réseau "{ $name }" est à l'état { $state }. Exécutez `lptr network login { $name }` pour vous connecter.
error-control-server-change = le serveur de contrôle d'un réseau ne peut pas être modifié. Exécutez `lptr network logout`, puis `lptr network login`, ou exécutez `lptr network remove`, puis `lptr network add`.
msg-network-set-hostname-help = Le nouveau nom d'hôte d'un nœud Tailscale. Le nœud l'applique sans s'arrêter et ses sessions restent actives.
msg-network-set-relay-help = La nouvelle source de relais d'un réseau Tailcat : "public" pour les serveurs de relais gratuits de Tailscale, ou le nom DNS de votre serveur de relais. Le serveur de tunnel redémarre.
msg-network-relay-changed =
    warning: le jeton de ce réseau a changé. Un point qui possède uniquement l'ancien jeton n'a aucun chemin Tailcat.
      Chaque point lié doit utiliser la même source de relais. Jusque-là, chaque point refuse l'offre de l'autre avec la cause "relay_differs".
error-join-failed-relay-saved =
    échec de la connexion au réseau : { $detail }. La nouvelle source de relais est enregistrée et sera utilisée au prochain démarrage.
    { msg-network-relay-changed }
