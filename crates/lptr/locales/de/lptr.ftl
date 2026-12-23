# German catalog for LoopTier CLI. Mirrors en/lptr.ftl key for key.

# -- Field labels --
label-point-id = Punkt-ID
label-name = Name
label-public-key = Öffentlicher Schlüssel
label-key-residency = Schlüsselresidenz
label-can-control = Kann steuern
label-can-be-controlled = Kann gesteuert werden
label-capabilities = Fähigkeiten
bool-yes = ja
bool-no = nein
capabilities-none = keine
residency-software = Software
residency-secure-enclave = Secure Enclave

# -- Error prefix --
error-prefix = Fehler

# -- Daemon and identity errors --
error-trust-store = Fehler im Vertrauensspeicher: { $detail }
error-lock-held = in diesem Datenverzeichnis läuft bereits eine andere Dienstinstanz
error-io = { $context }: { $detail }
error-corrupt-identity = die Identitätsdatei ist beschädigt: { $path }: { $detail }
error-missing-key-with-trust = die Schlüsseldatei fehlt: { $path }. Eine Vertrauensdatei existiert, daher erstellt der Dienst keine neue Identität. Stelle die Schlüsseldatei wieder her oder entferne die Vertrauensdatei, um neu zu beginnen.
error-loose-permissions = die Schlüsseldatei { $path } hat den Modus { $mode }; der Zugriff für Gruppe und Andere muss entfernt werden. Führe aus: chmod go= { $path }
error-loose-dir-permissions = das Identitätsverzeichnis { $path } hat den Modus { $mode }; der Zugriff für Gruppe und Andere muss entfernt werden. Führe aus: chmod go= { $path }
error-identity-exists = die Identitätsdatei existiert bereits: { $path }
error-identity-v1 = die Identität hat die nicht mehr unterstützte Form der Version 1. Verschiebe diese drei Elemente und starte dann den Dienst neu: { $identity }, { $trust }, { $paths }. Die Netzwerkprofile bleiben erhalten. Verbinde die Geräte nach dem Verschieben erneut.
error-identity-signer-unavailable = die Identitätsdatei { $path } nennt den Signierer "{ $signer }". Diese Identität benötigt das Programm, das sie erstellt hat. Der Dienst erstellt keine neue Identität.

# -- Informational messages --
error-no-data-dir = das Datenverzeichnis kann nicht bestimmt werden
error-unexpected-reply = unerwartete Antwort

# -- Discovery output --
header-point = PUNKT
header-address = ADRESSE
header-port = PORT
msg-no-points-found = keine Punkte gefunden

# -- Ping output --
msg-ping-reply = Antwort
msg-ping-timeout = Zeitüberschreitung
msg-ping-summary = { $sent } Sonden gesendet, { $received } empfangen
msg-ping-rtt-label = rtt
msg-ping-no-answer = der Peer hat nicht geantwortet

# -- Paths output --
header-network = NETZWERK
header-latency = LATENZ
msg-no-paths = keine Pfade

# -- IPC errors --
error-no-link = es besteht keine Verbindung zum Zielpunkt. Führe zuerst `lptr control request <point>` aus.
error-prefix-empty = das Punkt-Argument ist leer
error-prefix-too-long = das Punkt-Argument ist zu lang ({ $len } Zeichen, maximal { $max })
error-prefix-too-short = das Punkt-Präfix ist zu kurz ({ $len } Zeichen, mindestens { $min })
error-prefix-not-base32 = das Punkt-Argument enthält Zeichen außerhalb des base32-Alphabets
error-already-pending = eine Verbindungsanfrage ist bereits ausstehend
error-link-exists = eine Verbindung mit dem Ziel ist bereits vorhanden
error-peer-link-exists = { $peer } meldet eine vorhandene Verbindung. Führe auf diesem Punkt `lptr grant revoke` aus und sende die Anfrage erneut.
error-cooldown-active = Sperrzeit aktiv: bis zum nächsten Versuch verbleiben { $remaining } Sekunden
error-request-not-found = Anfrage nicht gefunden: { $id }
error-wrong-state = Anfrage { $id } befindet sich im Zustand { $state }, erwartet wurde { $expected }
error-wrong-pick = falsche Auswahl bei der Verifizierung. Die Verbindung wurde nicht hergestellt.
error-verification-timeout = das Verifizierungsfenster ist abgelaufen
error-peer-binding-mismatch = die Identität des Peers stimmt nicht mit dem Ziel überein
error-target-not-found = für "{ $prefix }" wurde im Erkennungsergebnis kein Ziel gefunden
error-version-mismatch = Versionskonflikt: Client v{ $client_v }, Server v{ $server_v }. Starte den Dienst nach einem Upgrade neu.
error-unknown-command = unbekannter Befehl "{ $cmd }". Der Dienst hat möglicherweise eine ältere Version. Starte ihn nach einem Upgrade neu.

# -- Transport errors --
error-transport = Transportfehler: { $detail }
error-transport-daemon-unavailable = der DNS-SD-Dienst ist nicht verfügbar: { $detail }
error-transport-registration-failed = die DNS-SD-Registrierung ist fehlgeschlagen: { $detail }
error-transport-browse-failed = das DNS-SD-Durchsuchen ist fehlgeschlagen: { $detail }
error-transport-all-unreachable = alle Adressen des Peers sind nicht erreichbar
error-transport-bind-failed = die Bindung an Port { $port } ist fehlgeschlagen: { $detail }
error-transport-bind-failed-no-port = die Bindung ist fehlgeschlagen: { $detail }
error-transport-unknown-network = unbekanntes Netzwerk "{ $detail }"; nur "local" ist verfügbar

# -- Link messages --
msg-overlay-peer-id = Peer: { $peer }
msg-verification-emoji = { $emoji } - { $secs } s
header-status = STATUS
header-last-seen = ZULETZT GESEHEN
msg-no-control-links = keine Steuerverbindungen
msg-no-grants = keine Freigaben
msg-no-grant-requests = keine ausstehenden Anfragen
status-online = online
status-offline = offline
msg-link-complete = mit { $peer } verbunden
msg-link-failed = die Verbindung ist fehlgeschlagen: { $detail }
msg-point-removed = Punkt entfernt
msg-point-removed-hint = um den Punkt erneut zu verbinden, führe `lptr control request <point>` oder `lptr grant add <point>` aus
msg-pick-prompt = Wähle 1, 2 oder 3:
msg-link-denied-or-failed = das Ziel hat abgelehnt, oder die Verifizierung ist fehlgeschlagen
error-ping-connection-failed = die Verbindung zum Peer ist fehlgeschlagen

# -- Internal error codes --
error-internal = interner Fehler: { $detail }
error-handshake = Handshake-Fehler: { $detail }
error-invalid-params = ungültige Befehlsparameter
error-invalid-params-detail = ungültige Befehlsparameter: { $detail }

# -- Network output --
header-type = TYP
header-state = ZUSTAND
header-peer-name = NAME
header-presence = ANWESENHEIT
label-state = Zustand
label-type = Typ
label-interface-type = Schnittstellentyp
label-interface-name = Schnittstellenname
label-local-ip = Lokale IP
label-discovery = Erkennung
label-permission = Berechtigung
label-settings-path = Einstellungen
label-ips = IP-Adressen
label-tailnet = Tailnet
label-auth-state = Authentifizierungsstatus
label-virtual-ip = Virtuelle IP
label-hostname = Hostname
label-network-name = Netzwerkname
label-version = Version
msg-network-peers-title = Netzwerk-Peers
msg-no-network-peers = keine Netzwerk-Peers
msg-network-added = Netzwerk "{ $name }" hinzugefügt ({ $state })
error-unknown-network-name = unbekanntes Netzwerk "{ $name }"; bekannte Profile: { $known }
error-peers-local = `network peers` gilt nicht für local. Verwende stattdessen `point discover`.
error-secret-empty = das Secret ist leer; leite es an stdin weiter
error-duplicate-name = ein Profil namens "{ $name }" ist bereits vorhanden
error-join-failed = Beitritt fehlgeschlagen: { $detail }

# -- SAS emoji names (64 entries, protocol v1) --
emoji-00 = Hund
emoji-01 = Katze
emoji-02 = Löwe
emoji-03 = Pferd
emoji-04 = Einhorn
emoji-05 = Schwein
emoji-06 = Elefant
emoji-07 = Hase
emoji-08 = Panda
emoji-09 = Hahn
emoji-10 = Pinguin
emoji-11 = Schildkröte
emoji-12 = Fisch
emoji-13 = Oktopus
emoji-14 = Schmetterling
emoji-15 = Blume
emoji-16 = Baum
emoji-17 = Kaktus
emoji-18 = Pilz
emoji-19 = Globus
emoji-20 = Mond
emoji-21 = Wolke
emoji-22 = Feuer
emoji-23 = Banane
emoji-24 = Apfel
emoji-25 = Erdbeere
emoji-26 = Mais
emoji-27 = Pizza
emoji-28 = Kuchen
emoji-29 = Herz
emoji-30 = Lächeln
emoji-31 = Roboter
emoji-32 = Hut
emoji-33 = Brille
emoji-34 = Schraubenschlüssel
emoji-35 = Weihnachtsmann
emoji-36 = Daumen Hoch
emoji-37 = Regenschirm
emoji-38 = Sanduhr
emoji-39 = Uhr
emoji-40 = Geschenk
emoji-41 = Glühbirne
emoji-42 = Buch
emoji-43 = Bleistift
emoji-44 = Büroklammer
emoji-45 = Schere
emoji-46 = Schloss
emoji-47 = Schlüssel
emoji-48 = Hammer
emoji-49 = Telefon
emoji-50 = Flagge
emoji-51 = Zug
emoji-52 = Fahrrad
emoji-53 = Flugzeug
emoji-54 = Rakete
emoji-55 = Pokal
emoji-56 = Ball
emoji-57 = Gitarre
emoji-58 = Trompete
emoji-59 = Glocke
emoji-60 = Anker
emoji-61 = Kopfhörer
emoji-62 = Ordner
emoji-63 = Stecknadel

# -- Status screen --
status-service-line = Dienst: { $state } (v{ $version }, Laufzeit { $uptime } s)
status-links-line = Verbindungen: { $control } Steuerverbindungen, { $grant } Freigaben, { $online } online
status-discovery-line = Erkennung: Ankündigung { $adv }
service-status-stopped = Dienst: gestoppt. Starte mit: lptr service run
service-status-not-responding = Dienst: antwortet nicht
msg-wrong-pick = falsche Auswahl: die Verbindung wurde nicht hergestellt
msg-request-ended = Anfrage { $id } { $state }

# -- Client connector errors --
error-no-service = kein Dienst läuft. Starte einen mit: lptr service run
error-service-no-reply =
    { $secs ->
        [one] der Dienst hat nicht innerhalb von { $secs } Sekunde geantwortet. Starte ihn neu mit: lptr service run
       *[other] der Dienst hat nicht innerhalb von { $secs } Sekunden geantwortet. Starte ihn neu mit: lptr service run
    }
error-lost-connection = die Verbindung zum Dienst wurde verloren
error-protocol = Protokollfehler: { $detail }
error-invalid-pick-number = ungültige Auswahlnummer

error-wire-responder-exited = die Gegenstelle der Verbindungsanfrage wurde beendet, bevor der Austausch abgeschlossen war
error-expected-input = eine Auswahl-Eingabenachricht wurde erwartet
msg-link-cancelled = die Verbindungsanfrage wurde abgebrochen
msg-link-cancelled-by-requester = der Anfragende hat die Verbindungsanfrage abgebrochen

error-peer-rejected = der Peer hat die Verbindung abgelehnt. Der Peer hat dieses Gerät möglicherweise entfernt. Führe `lptr point remove <point>` aus und sende eine neue `lptr control request`.
error-dial-failed = die Verbindung ist fehlgeschlagen: { $detail }
error-dial-walk-timeout =
    { $secs ->
        [one] kein Kandidat hat innerhalb von { $secs } Sekunde geantwortet
       *[other] kein Kandidat hat innerhalb von { $secs } Sekunden geantwortet
    }
error-peer-version =
    { $upgrade ->
        [self] der Peer verwendet die Protokollversion { $theirs }, und dieser Punkt verwendet die Protokollversion { $ours }. Aktualisiere lptr auf diesem Punkt.
       *[peer] der Peer verwendet die Protokollversion { $theirs }, und dieser Punkt verwendet die Protokollversion { $ours }. Aktualisiere lptr auf dem Peer.
    }
# -- Link and grant output --
header-link = VERBINDUNG
header-kind = ART
header-request-id = ID
header-remaining = VERBLEIBEND
header-since = SEIT
header-granted = FREIGEGEBEN
header-processes = PROZESSE
link-none = -
link-control = Steuerverbindung
link-grant = Freigabe
link-both = beides
kind-control = Steuerung
kind-grant = Freigabe
error-no-grant = für diesen Punkt ist keine Freigabe vorhanden
error-no-provider = der Zielpunkt stellt { $capability } nicht bereit
msg-grant-exists = { $peer } steuert diesen Punkt bereits
msg-grant-complete = { $peer } kann diesen Punkt jetzt steuern
msg-grant-revoked = die Freigabe für { $peer } ({ $name }) wurde entfernt
msg-grant-revoke-counts = geschlossene Sitzungen: { $sessions }, beendete Prozesse: { $processes }
label-granted = Freigegeben
label-status = Status
label-address = Adresse
label-network = Netzwerk
label-processes = Prozesse
status-requests-line = Anfragen: { $pending } ausstehend
status-sessions-line = Sitzungen: { $sessions }
status-processes-line = Prozesse: { $processes }

# -- Removed commands --
usage-removed-use-control = dieser Befehl wurde entfernt. Verwende stattdessen `control`.
usage-removed-use-grant = dieser Befehl wurde entfernt. Verwende stattdessen `grant`.
usage-point-list-removed = `point list` wurde entfernt. Verwende `control list`, `grant list` oder `point discover`.

msg-discovery-no-point = kein Punkt in der Nähe
msg-discovery-points-nearby = { $count } Punkte in der Nähe

# -- The terminal command --
error-cwd-missing = das Arbeitsverzeichnis existiert nicht auf dem Zielpunkt
error-cwd-unreadable = der Zielpunkt kann dieses Arbeitsverzeichnis nicht lesen
error-spawn-failed = der Zielpunkt konnte den Befehl nicht starten
error-session-lost = die Verbindung zum Zielpunkt wurde beendet
error-exec-no-words = nach `--` folgt kein Befehl
error-service-stopped-mid-stream = der Dienst wurde beendet, während der Befehl lief
msg-exec-ended-by-signal = der Befehl wurde durch Signal { $number } ({ $name }) beendet
msg-exec-stopped = der Befehl wurde gestoppt

# -- Terminal sessions --
header-shell = SHELL
header-directory = VERZEICHNIS
header-created = ERSTELLT
header-attached = VERBUNDEN
msg-terminal-list-empty = auf dem Zielpunkt läuft keine Terminalsitzung
msg-terminal-holder-needs-restart = der Prozess für Terminalsitzungen auf dem Zielpunkt läuft in einer anderen Version. Starte den Prozess neu, um seine Terminalsitzungen zu verwenden.
error-session-not-found = auf dem Zielpunkt läuft keine Terminalsitzung mit diesem Namen oder dieser ID. Schreibe für eine ID '$' und die ID zusammen in einfache Anführungszeichen, zum Beispiel '$3fa9c01b'.
error-result-not-found = auf dem Zielpunkt wartet kein Ergebnis für diesen Handle. Ein Ergebnis kann nur einmal gelesen werden und endet zusammen mit seiner Terminalsitzung.
error-result-restarted = dieser Lesevorgang für das Ergebnis endete, weil der Prozess für Sitzungen des Zielpunkts neu gestartet wurde. Lies das Ergebnis, indem du den Befehl erneut ausführst.
error-name-in-use = auf dem Zielpunkt läuft bereits eine Terminalsitzung mit diesem Namen
error-shell-invalid = die Shell ist auf dem Zielpunkt nicht vorhanden oder kann nicht ausgeführt werden
error-pty-unavailable = der Zielpunkt konnte kein Terminalgerät öffnen
error-resource-exhausted = dem Zielpunkt steht kein freier Prozess oder Dateideskriptor für die Sitzung zur Verfügung
error-size-too-large = die Terminalgröße liegt außerhalb der Grenzwerte: 1 bis 10000 Spalten und 1 bis 10000 Zeilen sowie höchstens 16 MiB für die Zellen
error-holder-version = der Prozess für Terminalsitzungen auf dem Zielpunkt läuft in einer anderen Version. Starte den Prozess neu, um seine Terminalsitzungen zu verwenden.
error-holder-lost = der Prozess für Terminalsitzungen auf dem Zielpunkt wurde beendet und seine Terminalsitzungen sind nicht mehr vorhanden
error-holder-lock = der Prozess für Sitzungen des Punkts hält seine Sperre noch 5 Sekunden nach dem Stopp. Seine Prozesse können noch laufen; führe den Stopp später erneut aus.
error-holder-unavailable = der Prozess für Sitzungen auf dem Zielpunkt wurde nicht gestartet. Das Protokoll des Dienstes auf dem Zielpunkt nennt die Ursache.
error-control-client = ein Client im Steuerungsmodus sendet keine Tastenanschläge
error-not-a-terminal = dieser Befehl benötigt ein Terminal für seine Eingabe und Ausgabe. Verwende `terminal new -d`, um eine Sitzung ohne Terminal zu starten.
error-detach-keys-invalid = die Tastenfolge zum Trennen "{ $keys }" ist ungültig. Verwende eine durch Kommas getrennte Tastenliste wie ctrl-\,d oder den Wert none.
error-config-invalid = die Konfigurationsdatei { $path } enthält einen ungültigen Wert für { $key }
msg-attach-hint = mit der Terminalsitzung { $name } verbunden. Drücke { $keys }, um die Verbindung zu trennen.
msg-attach-hint-off = mit der Terminalsitzung { $name } verbunden. Die Tastenfolge zum Trennen ist deaktiviert.
msg-detach-pending = Tastenfolge zum Trennen: vervollständige { $keys } oder drücke eine andere Taste, um beide zu senden
msg-detached = von der Terminalsitzung { $name } getrennt
msg-session-ended-code = die Terminalsitzung wurde beendet: ihre Shell endete mit Code { $code }
msg-session-ended-signal = die Terminalsitzung wurde beendet: ihre Shell wurde durch Signal { $signal } beendet
msg-session-stopped = die Terminalsitzung { $name } wurde gestoppt
msg-session-ended-still-running = die Terminalsitzung wurde beendet: ihre Shell läuft noch als Prozess { $pid }
label-session-id = Sitzungs-ID
label-shell = Shell
label-created = Erstellt
label-attached = Verbunden
label-creator = Ersteller
label-client = Client
kind-interactive = interaktiv

# -- The process table --
header-id = ID
header-controller = STEUERNDER PUNKT
header-started = GESTARTET
header-command = BEFEHL
msg-no-processes = keine Prozesse
error-process-not-found = kein Prozess dieses Dienstes hat diese ID
state-starting = startet
state-running = läuft
state-ending = endet
kind-terminal = Terminal
kind-agent = Agent
label-process-id = Prozess-ID
label-controller = Steuernder Punkt
label-started = Gestartet
label-command = Befehl
label-directory = Arbeitsverzeichnis
label-pid = PID
msg-process-stopped = der Prozess { $id } wurde durch Signal { $number } ({ $name }) beendet
msg-process-exited = der Prozess { $id } endete von selbst mit Code { $code }
msg-process-still-running = die Terminalsitzung { $id } wurde beendet, aber ihre Shell läuft noch als Prozess { $pid }
label-session = Sitzung

## The default Point and the network flag (English until the translation lands)
error-config-read = die Konfigurationsdatei { $path } kann nicht gelesen werden: { $detail }
error-config-syntax = die Konfigurationsdatei { $path } ist kein gültiges TOML-Dokument. Korrigiere oder entferne die Datei.
error-config-write = die Konfigurationsdatei { $path } kann nicht geschrieben werden: { $detail }
error-no-config-dir = das Konfigurationsverzeichnis kann nicht bestimmt werden. Lege mit LPTR_CONFIG_DIR ein Verzeichnis fest.
error-no-default-point = es wurde kein Punkt angegeben, LPTR_POINT ist nicht gesetzt und es ist kein Standardpunkt festgelegt. Gib einen Punkt an oder lege mit `lptr point use <point>` einen Standardpunkt fest.
error-no-path-on-network = es gibt keinen Pfad zum Punkt im Netzwerk { $network }. Netzwerke mit einem Pfad: { $available }
error-point-ambiguous = "{ $prefix }" stimmt mit mehr als einem Punkt überein: { $matches }. Gib mehr Zeichen der Punkt-ID an.
error-point-source-config = der Punkt stammt aus dem Standardpunkt in { $path }. Führe `lptr point use <point>` aus, um einen anderen Standardpunkt festzulegen, oder `lptr point use --clear`.
error-point-source-env = der Punkt "{ $value }" stammt aus der Variablen LPTR_POINT. Ändere die Variable oder entferne sie aus der Umgebung.
error-point-unknown = kein von diesem Punkt gesteuerter Punkt stimmt mit "{ $prefix }" überein. Führe `lptr control list` aus, um diese Punkte anzuzeigen.
error-session-on-other-network = die Sitzung mit dem Punkt läuft über das Netzwerk { $network } und hat einen offenen Datenstrom. Beende zuerst diesen Datenstrom oder lasse --network weg.
header-active = AKTIV
state-draining = läuft aus
msg-default-point-cleared = der Standardpunkt { $name } ({ $short }) wurde entfernt. Jetzt ist kein Standardpunkt festgelegt.
msg-default-point-none = kein Standardpunkt ist festgelegt
msg-default-point-none-set = es war kein Standardpunkt festgelegt
msg-default-point-removed = der entfernte Punkt war der Standardpunkt. Jetzt ist kein Standardpunkt festgelegt.
msg-default-point-set = der Standardpunkt ist jetzt { $name } ({ $short })
msg-default-point-show = Standardpunkt: { $name } ({ $short }), Quelle: { $source }
msg-default-point-show-env = Standardpunkt: { $value }, Quelle: { $source }
msg-point-from-config = Punkt: { $name } ({ $short })
msg-point-from-env = Punkt: { $value } (LPTR_POINT)

# Remote files
error-file-exists = { $path } existiert bereits
error-file-hash-mismatch = der SHA-256 von { $path } unterscheidet sich zwischen den beiden Enden
error-file-io = die Dateioperation ist bei { $path } fehlgeschlagen (Fehler { $errno })
error-file-name-invalid = der Name ist auf dem Zielpunkt nicht gültig: { $path }
error-file-no-space = der Datenträger ist voll (ENOSPC) bei { $path }
error-file-not-a-file = { $path } ist keine Datei
error-file-not-a-folder = { $path } ist kein Ordner
error-file-not-empty = der Ordner { $path } ist nicht leer
error-file-not-found = { $path } existiert auf dem Zielpunkt nicht
error-file-permission-denied = Zugriff verweigert: { $path }
error-file-protected-folder = macOS schützt { $path }. Erlaube LoopTier auf dem Zielpunkt unter Systemeinstellungen > Datenschutz & Sicherheit > Dateien und Ordner
error-file-special = { $path } ist eine FIFO, ein Gerät oder ein Socket
error-file-target-silent = der Zielpunkt hat 10 Sekunden lang nichts gesendet, daher wurde der Befehl beendet
header-modified = GEÄNDERT
header-size = GRÖSSE
kind-file = Datei
kind-folder = Ordner
kind-link = Link
kind-other = andere
label-children = Objekte
label-kind = Art
label-mode = Modus
label-modified = Geändert
label-path = Pfad
label-size = Größe
label-target = Linkziel
msg-file-moved = { $from } nach { $to } verschoben
msg-file-plan-more = und { $count } weitere(r) Pfad(e)
msg-file-plan-move = würde { $path } verschieben
msg-file-plan-remove = würde { $path } entfernen
msg-file-progress = { $bytes } Bytes, { $rate } Bytes/s, { $secs } s
msg-file-removed = { $path } entfernt: insgesamt { $count } Pfad(e)
msg-file-rm-stopped = Entfernen von { $path } angehalten: { $count } Pfad(e) entfernt, der Rest bleibt
msg-file-rm-stopped-no-count = Entfernen angehalten. Der Zielpunkt hat innerhalb von 5 Sekunden keine Anzahl gesendet.
msg-file-tree-skipped = { $status } { $rel }: { $reason }
usage-file-json-stdout = --json funktioniert nicht mit - als lokaler Datei. Lass --json weg oder gib eine lokale Datei an.
usage-file-mv-cross-point = file mv arbeitet auf einem Punkt. Quelle und Ziel nennen zwei Punkte.
usage-file-mv-empty-path = file mv braucht auf beiden Seiten einen Pfad. Ein leerer Pfad nennt keine Datei. Für den Home-Ordner schreibe ~.
usage-file-recursive-stdin = - (stdin) funktioniert nicht mit --recursive. Gib einen lokalen Ordner an.
usage-file-recursive-stdout = - (stdout) funktioniert nicht mit --recursive. Gib einen lokalen Ordner an.
usage-file-rm-empty-path = file rm braucht einen Pfad. Ein leerer Pfad nennt keine Datei. Für den Home-Ordner schreibe ~.

# Clipboard
error-clipboard-busy = der Punkt hat die Zwischenablage gerade in Benutzung; führe den Befehl erneut aus
error-clipboard-empty = die Zwischenablage des Punkts ist leer
error-clipboard-empty-text = der Text ist leer; das Leeren der Zwischenablage ist kein Befehl
error-clipboard-hash-mismatch = das Element der Zwischenablage hat sich unterwegs geändert und sein Hash stimmt nicht überein; führe den Befehl erneut aus
error-clipboard-image-only = die Zwischenablage des Punkts enthält ein Bild und keinen Text; speichere das Bild mit --image <path>
error-clipboard-image-stdout-json = --json und --image - schreiben beide in die Standardausgabe; gib bei --image einen Dateipfad an
error-clipboard-no-data-control = die grafische Sitzung des Punkts gibt dem Dienst keinen Zugriff auf die Zwischenablage; eine GNOME-Sitzung bietet kein Data-Control-Protokoll
error-clipboard-no-display = der Punkt hat keine grafische Sitzung und daher keine Zwischenablage; melde dich auf dem Punkt an einer Desktop-Sitzung an
error-clipboard-no-text = gib den Text, --stdin oder --file <path> an
error-clipboard-not-png = das Bild ist keine PNG-Datei; die Zwischenablage nimmt nur PNG-Bilder an
error-clipboard-not-text = der Text ist kein gültiges UTF-8; die Zwischenablage nimmt nur UTF-8-Text an
error-clipboard-pasteboard-denied = macOS hat das Lesen des Pasteboards verweigert; erlaube den Dienst in der Einstellung „Einfügen aus anderen Apps“
error-clipboard-text-and-input = gib bei --stdin oder --file nur den Punkt an
error-clipboard-watch-image-folder = bei --watch erwartet --image einen Ordner, nicht -
msg-clipboard-progress = { $bytes } Bytes, { $rate } Bytes/s, { $secs } s
msg-clipboard-watch-busy = eine Änderung übersprungen: die Zwischenablage des Punkts blieb in Benutzung
msg-clipboard-watch-item = seq { $seq } von { $origin }: { $type }, { $size } Bytes
msg-clipboard-watch-mixed = seq { $seq } von { $origin }: Text, { $text } Bytes, und Bild, { $image } Bytes
msg-clipboard-watch-skipped = seq { $seq } von { $origin }: ein verborgenes oder flüchtiges Element übersprungen; --include-concealed zeigt es an

# The service commands and the watch form
error-service-older = der Dienst läuft in einer älteren Version als diese Befehlszeile. Starte ihn nach einem Upgrade neu.
header-change = ÄNDERUNG
kind-change-added = hinzugefügt
kind-change-updated = aktualisiert
kind-change-removed = entfernt
error-watch-lagged = die Überwachung ist hinter den Änderungen des Dienstes zurückgeblieben. Starte sie erneut, um einen aktuellen Zustand zu erhalten.
error-terminal-list-watch-point = terminal list --watch folgt nur den Sitzungen dieses Punkts. Führe den Befehl ohne einen Punkt und ohne --network aus.
msg-terminal-holder-running = der Prozess für Terminalsitzungen auf diesem Punkt läuft
msg-terminal-holder-absent = auf diesem Punkt läuft kein Prozess für Terminalsitzungen
msg-terminal-list-empty-here = auf diesem Punkt läuft keine Terminalsitzung
msg-terminal-holder-needs-restart-here = der Prozess für Terminalsitzungen auf diesem Punkt läuft in einer anderen Version. Starte den Prozess neu, um seine Terminalsitzungen zu verwenden.
msg-terminal-list-watch-help = Gib den Zustand und dann jede Änderung aus, bis du den Befehl beendest. Die Überwachung folgt nur diesem Punkt: LPTR_POINT und der Standardpunkt gelten nicht.

# -- The session holder --
msg-holder-help = Starte oder stoppe den Prozess für Sitzungen eines Punkts neu.
msg-holder-restart-help = Wechsle den Prozess für Sitzungen eines Punkts im laufenden Betrieb zur installierten Binärdatei. Jede Sitzung behält ihre Shell, ihren Bildschirm und ihren Scrollback-Puffer.
msg-holder-restart-force-help = Wenn eine Prüfung fehlschlägt, stoppe den alten Prozess für Sitzungen und beende seine Sitzungen. Die nächste Anfrage startet dann einen neuen Prozess.
msg-holder-restart-dry-run-help = Führe nur die Prüfungen des Neustarts aus und ändere nichts.
msg-holder-stop-help = Stoppe den Prozess für Sitzungen eines Punkts und beende alle seine Terminalsitzungen und Agentensitzungen.
msg-holder-stop-force-help = Beende die offenen Sitzungen zusammen mit dem Prozess für Sitzungen.
msg-holder-stop-dry-run-help = Liste die Sitzungen auf, die der Stopp beendet, und stoppe nichts.
msg-holder-restarted =
    { $count ->
        [one] der Prozess für Sitzungen wechselte im laufenden Betrieb von { $before } zu { $after } und behielt { $count } Sitzung in { $millis } ms
       *[other] der Prozess für Sitzungen wechselte im laufenden Betrieb von { $before } zu { $after } und behielt { $count } Sitzungen in { $millis } ms
    }
msg-holder-restart-forced =
    { $count ->
        [one] die Prüfung schlug fehl, daher wurde der alte Prozess für Sitzungen gestoppt und { $count } Sitzung beendet; ein neuer Prozess versorgt den Punkt
       *[other] die Prüfung schlug fehl, daher wurde der alte Prozess für Sitzungen gestoppt und { $count } Sitzungen beendet; ein neuer Prozess versorgt den Punkt
    }
msg-holder-none = auf dem Punkt läuft kein Prozess für Sitzungen
msg-holder-stopped =
    { $count ->
        [one] der Prozess für Sitzungen wurde gestoppt und { $count } Sitzung beendet
       *[other] der Prozess für Sitzungen wurde gestoppt und { $count } Sitzungen beendet
    }
msg-holder-stop-dry-run =
    { $count ->
        [0] der Stopp beendet keine Sitzung
        [one] der Stopp beendet { $count } Sitzung:
       *[other] der Stopp beendet { $count } Sitzungen:
    }
msg-holder-session = { $name } (${ $id }), { $kind }
msg-holder-session-terminal = eine Terminalsitzung
msg-holder-session-agent = eine Agentensitzung
msg-holder-restart-dry-run =
    { $count ->
        [one] die Prüfung war erfolgreich: { $count } Sitzung würde bestehen bleiben, wenn der Prozess für Sitzungen von { $before } zu { $after } wechselt
       *[other] die Prüfung war erfolgreich: { $count } Sitzungen würden bestehen bleiben, wenn der Prozess für Sitzungen von { $before } zu { $after } wechselt
    }
msg-holder-restart-dry-run-failed =
    { $count ->
        [0] die Prüfung schlug fehl; holder restart --force würde keine Sitzung beenden
        [one] die Prüfung schlug fehl; holder restart --force würde { $count } Sitzung beenden:
       *[other] die Prüfung schlug fehl; holder restart --force würde { $count } Sitzungen beenden:
    }
msg-holder-old-runs = der alte Prozess für Sitzungen läuft noch mit allen Sitzungen. Beende die Sitzungen und starte einen neuen Prozess mit: lptr holder restart --force
warn-install-holder-socket-kept = Warnung: Die Socket-Unit des Prozesses für Sitzungen behält ihren alten Text, weil der Prozess läuft; die Sitzungen bleiben bestehen. Der neue Text gilt bei einer Installation, nachdem der Prozess endet. Beende den Prozess und seine Sitzungen jetzt mit: lptr service install --force
warn-install-holder-check = Warnung: Der Prozess für Sitzungen behält den früheren Build, weil seine Prüfung fehlschlug; die Sitzungen bleiben bestehen. Beende sie und starte den neuen Build mit: lptr holder restart --force
error-restart-unsupported = der Prozess für Sitzungen des Punkts läuft in einer Version, die keinen Neustart im laufenden Betrieb unterstützt
error-state-version = die neue Binärdatei kann den gespeicherten Zustand des laufenden Prozesses für Sitzungen nicht lesen
error-restart-failed = der Neustart des Prozesses für Sitzungen schlug fehl, bevor die neue Binärdatei startete. Das Protokoll des Prozesses für Sitzungen auf dem Punkt nennt den Schritt.
error-restart-running = ein weiterer Neustart des Prozesses für Sitzungen läuft. Versuche es erneut, wenn er beendet ist.
error-restart-input-stalled = ein Programm in einer Sitzung las 5 Sekunden lang keine Eingabe, daher wurde der Prozess für Sitzungen nicht neu gestartet
error-sessions-open = im Prozess für Sitzungen sind Sitzungen geöffnet, die der Stopp beendet. Liste sie mit --dry-run auf oder beende sie mit --force.
error-service-holder-lock = der Prozess für Sitzungen dieses Punkts läuft noch 5 Sekunden nach dem Stopp des Dienstes. Beende den Prozess und führe den Befehl dann erneut aus.
error-service-socket-path = der Socket-Pfad des Prozesses für Sitzungen { $path } ist länger als 107 Byte. Verwende ein kürzeres Datenverzeichnis.

# -- The agent commands --
msg-agent-help = Registriere die Programmieragenten eines Punkts und lies ihren Zustand.
msg-agent-list-help = Liste die Agenten eines Punkts mit ihrer Verfügbarkeit auf.
msg-agent-show-help = Zeige einen Agenten eines Punkts mit seinen Feldern und seiner Verfügbarkeit an.
msg-agent-add-help = Füge dem Register eines Punkts einen Agenten hinzu.
msg-agent-set-help = Ändere die Felder eines Agenten eines Punkts. Die ID und der Typ ändern sich nie.
msg-agent-remove-help = Entferne einen Agenten aus dem Register eines Punkts.
msg-agent-point-help = Der Punkt (Präfix oder vollständige Geräte-ID). Ohne diese Angabe verwendet der Befehl LPTR_POINT, den Standardpunkt oder diesen Punkt.
msg-agent-id-help = Die Agenten-ID: 1 bis 64 Kleinbuchstaben, Ziffern und Bindestriche, ohne Bindestrich am Anfang oder Ende.
msg-agent-type-help = Der Agententyp: codex, claude, pi, opencode oder custom.
msg-agent-name-help = Der Anzeigename: 1 bis 64 Zeichen. Zwei Agenten eines Punkts haben nie denselben Namen. Groß- und Kleinschreibung wird nicht unterschieden.
msg-agent-exec-help = Der absolute Pfad der ausführbaren Datei. Ein Agent des Typs custom benötigt ihn.
msg-agent-arg-help = Ein Startargument. Wiederhole die Option für jedes Argument in der richtigen Reihenfolge.
msg-agent-env-help = Eine Umgebungsvariable für den Start als KEY=VALUE. Wiederhole die Option für jede Variable.
msg-agent-no-args-help = Entferne alle Startargumente.
msg-agent-no-env-help = Entferne alle Umgebungsvariablen.
msg-agent-json-help = Gib die Ausgabe als JSON aus.
msg-agent-network-help = Öffne die Sitzung nur über dieses Netzwerk: local oder den Namen eines Netzwerkprofils.
msg-agent-codex-home-help = Der Codex-Basisordner (Typ codex).
msg-agent-profile-help = Das Codex-Profil (Typ codex).
msg-agent-config-dir-help = Der Konfigurationsordner von Claude Code (Typ claude).
msg-agent-permission-mode-help = Der Berechtigungsmodus von Claude Code: default, acceptEdits, plan, auto oder dontAsk (Typ claude).
msg-agent-agent-dir-help = Der Agentenordner von Pi (Typ pi).
msg-agent-session-dir-help = Der Sitzungsordner von Pi (Typ pi).
msg-agent-provider-help = Der Anbieter von Pi (Typ pi).
msg-agent-pi-model-help = Das Pi-Modellmuster, höchstens 256 Byte. Ein Anbieter benötigt es (Typ pi).
msg-agent-thinking-help = Die Denkstufe von Pi: default, off, minimal, low, medium, high, xhigh oder max (Typ pi).
msg-agent-config-file-help = Die Konfigurationsdatei von OpenCode (Typ opencode).
msg-agent-added = „{ $id }“ hinzugefügt ({ $type }, { $state })
msg-agent-changed = geändert: { $fields }
msg-agent-removed = „{ $id }“ entfernt
msg-agent-none = auf diesem Punkt ist kein Agent registriert; füge einen hinzu mit: lptr agent add
header-agent = AGENT
header-agent-name = NAME
header-availability = VERFÜGBARKEIT
header-version = VERSION
label-agent-id = Agenten-ID
label-executable = Ausführbare Datei
label-agent-codex-home = Codex-Basisordner
label-agent-profile = Profil
label-agent-config-dir = Konfigurationsordner
label-agent-permission-mode = Berechtigungsmodus
label-agent-agent-dir = Agentenordner
label-agent-session-dir = Sitzungsordner
label-agent-provider = Anbieter
label-agent-pi-model = Modell
label-agent-thinking = Denken
label-agent-config-file = Konfigurationsdatei
label-arguments = Argumente
label-environment = Umgebung
label-availability = Verfügbarkeit
error-agent-duplicate = ein Agent mit der ID „{ $id }“ ist auf diesem Punkt bereits vorhanden
error-agent-duplicate-name = ein Agent mit dem Namen „{ $name }“ ist auf diesem Punkt bereits vorhanden; zwei Agenten haben nie denselben Namen. Groß- und Kleinschreibung wird nicht unterschieden
error-agent-unknown = kein Agent hat die ID „{ $id }“; die bekannten IDs sind: { $known }
error-agent-busy = der Agent „{ $id }“ hat laufende Sitzungen: { $sessions }; beende sie zuerst
error-agent-unknown-type = der Agententyp „{ $type }“ ist dem Punkt unbekannt; aktualisiere lptr auf diesem Punkt
error-agent-invalid-params = ein Agentenparameter entspricht nicht seinen Vorgaben: { $detail }
error-agent-registry-invalid = das Agentenregister kann nicht gelesen werden: { $detail }; repariere die Datei oder verschiebe sie
usage-agent-id = die Agenten-ID „{ $id }“ ist ungültig; verwende 1 bis 64 Kleinbuchstaben, Ziffern und Bindestriche, ohne Bindestrich am Anfang oder Ende
usage-agent-custom-exec = ein Agent des Typs custom benötigt --exec <path>
usage-agent-exec-absolute = der Pfad „{ $path }“ für --exec ist nicht absolut; gib den vollständigen Pfad an
usage-agent-foreign-field = der Typ { $type } unterstützt --{ $flag } nicht; seine Felder sind: { $flags }
usage-agent-select = „{ $value }“ ist kein Wert von --{ $flag }; verwende einen dieser Werte: { $values }
usage-agent-env-form = „{ $value }“ hat nicht die Form KEY=VALUE; KEY beginnt mit einem Buchstaben oder „_“ und enthält nur Buchstaben, Ziffern und „_“
usage-agent-env-repeat = der Umgebungsschlüssel { $key } wird zweimal angegeben
usage-agent-set-no-field = agent set benötigt mindestens ein zu änderndes Feld
usage-agent-pi-model-needed = ein Anbieter von Pi benötigt ein Modell; gib --pi-model <pattern> an
usage-agent-size = der Agenteneintrag passt nicht in den Inhalt eines Übertragungs-Frames; verwende weniger oder kürzere Argumente und Umgebungswerte

# -- Agent sessions --
msg-agent-session-help = Starte, verbinde, liste und beende die Agentensitzungen eines Punkts.
msg-agent-session-new-help = Starte eine Agentensitzung in einem Verzeichnis eines Punkts und verbinde dich mit ihr.
msg-agent-session-attach-help = Verbinde dich mit einer Agentensitzung eines Punkts. Eine beendete Sitzung startet mit ihrer Fortsetzungsform erneut.
msg-agent-session-list-help = Liste die Agentensitzungen eines Punkts auf.
msg-agent-session-show-help = Zeige eine Agentensitzung eines Punkts mit ihrem Prozess und ihren Clients an.
msg-agent-session-send-help = Schreibe eine Eingabeaufforderung in die Eingabe einer Agentensitzung und sende dann Enter.
msg-agent-session-interrupt-help = Sende die Unterbrechungstaste des Agententyps an eine Agentensitzung.
msg-agent-session-stop-help = Beende eine Agentensitzung eines Punkts und entferne ihren Eintrag.
msg-agent-session-agent-help = Die Agenten-ID.
msg-agent-session-cwd-help = Das absolute Sitzungsverzeichnis auf dem Punkt.
msg-agent-session-branch-help = Der vorhandene Branch, der vor dem Start ausgecheckt wird.
msg-agent-session-name-help = Der Sitzungsname: 1 bis 64 Zeichen, kein ':', kein '.', kein Steuerzeichen und kein '-' oder '$' am Anfang.
msg-agent-session-detached-help = Starte die Sitzung und kehre sofort zurück, ohne eine Verbindung herzustellen.
msg-agent-session-selector-help = Die Sitzung: ihr Name oder '$' und ihre ID in Shell-Anführungszeichen.
msg-agent-session-attach-selector-help = Die Sitzung: ihr Name, '$' und ihre ID oder '@' und eine native Sitzungs-ID mit --agent.
msg-agent-session-all-help = Füge die gespeicherten Sitzungen aus den Agentenspeichern auf dem Punkt hinzu.
msg-agent-session-detach-keys-help = Die Tastensequenz zum Trennen im docker-Format oder none.
msg-agent-session-prompt-help = Eine Eingabeaufforderung mit einem Zeilenvorschub wird in der Einfügeform eingegeben. Schreibe eine Eingabeaufforderung, die mit '-' beginnt, nach '--', zum Beispiel: lptr agent session send task-1 -- "-v is a flag".
msg-agent-session-stdin-help = Lies die gesamte Eingabeaufforderung aus der Standardeingabe und sende sie in der Einfügeform.
msg-agent-session-list-agent-help = Behalte nur die Sitzungen dieses Agenten.
msg-file-agent-help = Starte eine Agentensitzung in einem Ordner eines Punkts. Ein fehlender Pfad oder eine Datei führt zu einem Fehler, bevor eine Sitzung vorhanden ist.
msg-file-agent-directory-help = Der Ordner auf dem Punkt: [<point>:]<directory>. Ein Link zu einem Ordner wird verfolgt.
header-branch = BRANCH
header-native = NATIV
state-ended = ended
state-saved = saved
label-agent = Agent
label-branch = Branch
label-duration = Dauer
label-holder-session = Sitzung des Prozesses
label-native-id = Native ID
msg-agent-session-started = { $name }
msg-agent-session-sent =
    { $bytes ->
        [one] { $bytes } Byte gesendet
       *[other] { $bytes } Byte gesendet
    }
msg-agent-session-interrupted = Unterbrechungstaste gesendet
msg-agent-session-stopped-signal = der Agent wurde durch Signal { $signal } beendet
msg-agent-session-stopped-code = der Agent beendete sich selbst mit Code { $code }
msg-agent-session-stopped-running = die Sitzung wurde geschlossen und der Agent läuft weiterhin als Prozess { $pid }
msg-agent-session-stopped-ended = der Eintrag der beendeten Sitzung wurde entfernt
msg-agent-session-resumed = die Sitzung { $name } wurde mit der Fortsetzungsform ihres Typs erneut gestartet
msg-agent-attach-hint = mit der Agentensitzung { $name } verbunden. Drücke { $keys }, um die Verbindung zu trennen.
msg-agent-attach-hint-off = mit der Agentensitzung { $name } verbunden. Die Trenntaste ist ausgeschaltet.
msg-agent-session-detached = Verbindung zur Agentensitzung { $name } getrennt
msg-agent-session-ended-code = die Agentensitzung wurde beendet: Ihr Agent wurde mit Code { $code } beendet
msg-agent-session-ended-signal = die Agentensitzung wurde beendet: Ihr Agent wurde mit Signal { $signal } beendet
msg-agent-session-ended-early = der Agent der Sitzung { $name } wurde beendet, bevor du dich verbunden hast; lies seinen Beendigungsstatus mit: lptr agent session show { $args }
msg-agent-session-ended-early-resume = der Agent der Sitzung { $name } wurde beendet, bevor du dich verbunden hast; lies seinen Beendigungsstatus mit: lptr agent session show { $args }; starte ihn erneut mit: lptr agent session attach { $args }
msg-agent-session-closed = die Agentensitzung { $name } wurde beendet
msg-agent-session-list-empty = auf dem Zielpunkt ist keine Agentensitzung vorhanden; starte eine mit: lptr agent session new
msg-agent-session-list-empty-here = auf diesem Punkt ist keine Agentensitzung vorhanden; starte eine mit: lptr agent session new
msg-agent-holder-needs-restart = der Prozess für Sitzungen auf dem Zielpunkt läuft in einer anderen Version. Starte den Prozess neu, um Agentensitzungen zu verwenden.
msg-agent-holder-needs-restart-here = der Prozess für Sitzungen auf diesem Punkt läuft in einer anderen Version. Starte den Prozess neu, um Agentensitzungen zu verwenden.
msg-agent-store-warning = die gespeicherten Sitzungen des Agenten { $agent } konnten nicht gelesen werden: { $detail }
msg-agent-saved-left-out =
    { $count ->
        [one] die Liste lässt { $count } ältere gespeicherte Sitzung des Agenten { $agent } aus; verbinde dich damit mit: lptr agent session attach '@<native-id>' --agent { $agent }
       *[other] die Liste lässt { $count } ältere gespeicherte Sitzungen des Agenten { $agent } aus; verbinde dich mit einer davon mit: lptr agent session attach '@<native-id>' --agent { $agent }
    }
error-agent-unavailable = die ausführbare Datei des Agenten läuft nicht: { $detail }; prüfe sie mit: lptr agent show
error-agent-not-a-terminal = dieser Befehl benötigt ein Terminal für seine Eingabe und Ausgabe. Verwende `agent session new -d`, um eine Sitzung ohne Terminal zu starten.
error-agent-holder-version = der Prozess für Sitzungen auf dem Zielpunkt läuft in einer Version ohne Agentensitzungen. Starte den Prozess neu, um eine Agentensitzung zu starten.
error-agent-holder-lost = der Prozess für Sitzungen auf dem Zielpunkt wurde beendet und seine Agentensitzungen wurden mit ihm beendet; starte eine beendete Sitzung erneut mit: lptr agent session attach
error-agent-input-stalled = der Agent hat 5 Sekunden lang keine Eingabe angenommen; die frühere Eingabe bleibt im Agenten
error-agent-session-ended = der Agent dieser Sitzung wurde beendet; starte ihn erneut mit: lptr agent session attach
error-agent-no-resume-form = ein Agent des Typs custom hat keine Fortsetzungsform, deshalb kann seine Sitzung nicht erneut starten; starte eine neue mit: lptr agent session new
error-agent-native-id-unknown = die native Sitzungs-ID dieser Sitzung ist unbekannt, deshalb kann sie nicht erneut starten; starte eine neue mit: lptr agent session new
error-agent-not-a-git-tree = das Sitzungsverzeichnis ist kein git-Arbeitsbaum, deshalb gilt --branch nicht
error-agent-tree-dirty = das Sitzungsverzeichnis enthält Änderungen an verfolgten Dateien; verwende vor --branch commit oder stash
error-agent-branch-not-found = der Branch ist nicht vorhanden; die Branches sind: { $detail }
error-agent-checkout-failed = git checkout ist fehlgeschlagen: { $detail }
error-agent-checkout-timeout = git checkout hat sein Limit von 60 Sekunden überschritten und der Dienst hat es beendet. Das Sitzungsverzeichnis kann zwischen zwei Branches liegen; prüfe es mit: git status
error-agent-branch-name = ein Branchname, der mit '-' beginnt, wird nicht akzeptiert
error-agent-git-unavailable = git ist nicht im Suchpfad des Dienstes auf dem Zielpunkt vorhanden
error-agent-session-not-found = auf dem Zielpunkt ist keine Agentensitzung mit diesem Namen oder dieser ID vorhanden. Schreibe für eine ID '$' und die ID in Shell-Anführungszeichen, zum Beispiel '$3fa9c01b'.
error-agent-name-in-use = auf dem Zielpunkt ist bereits eine Sitzung mit diesem Namen vorhanden; Agentensitzungen und Terminalsitzungen verwenden einen gemeinsamen Namensraum
usage-agent-session-cwd-absolute = der Pfad „{ $path }“ für --cwd ist nicht absolut; gib den vollständigen Pfad auf dem Punkt an
usage-agent-session-native-agent = eine Sitzung in der Form @<native-id> benötigt --agent <agent>
usage-agent-session-watch-point = agent session list --watch verfolgt nur die Sitzungen dieses Punkts. Führe den Befehl ohne Punkt und ohne --network aus.
usage-agent-session-watch-all = agent session list --watch verfolgt die gespeicherten Sitzungen der Agentenspeicher nicht. Führe den Befehl ohne --all aus.
usage-agent-session-prompt-both = gib die Eingabeaufforderung als Argument oder mit --stdin an, nicht mit beidem
usage-agent-session-prompt-none = gib die Eingabeaufforderung als Argument oder mit --stdin an
usage-agent-session-prompt-too-large = die Eingabeaufforderung enthält { $bytes } Byte; das Limit ist 1000000 Byte
service-unit-written = Unit-Datei geschrieben: { $path }
service-unit-rewritten = Unit-Datei neu geschrieben: { $path }; der Dienst startet mit dem neuen Pfad neu
service-plist-rewritten = plist neu geschrieben: { $path }; der Dienst startet mit dem neuen Pfad neu
service-linger-refused = Warnung: Der Host hat die Linger-Einstellung abgelehnt; der Dienst wird bei der letzten Abmeldung beendet, bis dieser Befehl ausgeführt wird: loginctl enable-linger { $user }
service-uninstalled = Unit-Datei entfernt: { $path }; das Datenverzeichnis bleibt erhalten
service-manager-started = { $name } aktiviert und gestartet
service-manager-stopped = { $name } gestoppt und deaktiviert; der Dienst bleibt nach einem Neustart beendet
service-manager-restarted = { $name } neu gestartet
service-manager-line = Dienstverwaltung: { $kind }, { $fields }
service-manager-unknown = Dienstverwaltung: unbekannt ({ $reason })
service-manager-not-installed = nicht installiert
service-manager-installed = installiert
service-manager-enabled = aktiviert
service-manager-disabled = deaktiviert
service-manager-pid = PID { $pid }
service-manager-restarts = Neustarts { $count }
service-manager-last-exit = letzter Beendigungscode { $code }
service-manager-last-signal = letztes Beendigungssignal { $signal }
service-binary-line = Binärdatei: { $path }, Version auf dem Datenträger { $disk }, laufende Version { $running }
service-binary-missing-line = binary: { $path } fehlt, laufender Build { $running }
service-value-unknown = unbekannt
service-holder-line = holder: { $build }
msg-service-upgrade-help = Stelle den installierten Dienst und seinen Prozess für Sitzungen auf den Build unter dem Pfad aus der Unit um. Alle Sitzungen bleiben erhalten.
msg-service-upgrade-json-help = Gib das Ergebnis als JSON aus.
msg-service-upgrade-not-installed = kein Dienst ist installiert; nichts geändert. Führe diesen Befehl aus, um den Dienst zu installieren: lptr service install
msg-service-upgrade-outside-manager = ein Dienst läuft außerhalb der Dienstverwaltung; kein zweiter Dienst wird gestartet und nichts geändert
msg-service-upgrade-other-binary = die Unit verweist auf { $path }, also nicht auf dieses Programm; nichts geändert
msg-service-upgrade-current = der Build { $build } ist aktuell; nichts geändert
msg-service-upgraded =
    { $count ->
        [one] der Dienst wechselte von { $before } zu { $after }; { $count } Sitzung bleibt erhalten
       *[other] der Dienst wechselte von { $before } zu { $after }; { $count } Sitzungen bleiben erhalten
    }
error-service-socket-not-started = { $error }; auch der Start von lptr-holder.socket nach dessen Stopp ist fehlgeschlagen: { $start }
error-service-upgrade-count-unknown = die Anzahl der Sitzungen ist unbekannt: { $cause }
error-service-upgrade-sessions-open =
    { $count ->
        [one] auf diesem Punkt ist eine Sitzung geöffnet und diese Aktualisierung beendet sie; nichts geändert
       *[other] auf diesem Punkt sind { $count } Sitzungen geöffnet und diese Aktualisierung beendet sie; nichts geändert
    }
service-count-doubt-other-process = ein Prozess hat geantwortet, der nicht der Hauptprozess der Unit ist
service-count-doubt-no-credential = das System hat keinen Prozess für die Verbindung zum Dienst angegeben
service-count-doubt-no-answer = der Dienst hat keine verwertbare Antwort gegeben
service-count-doubt-holder-lock = ein Prozess für Sitzungen läuft und kein Dienst antwortet
service-count-doubt-holder-state = der Dienst kann die Sitzungen seines Prozesses für Sitzungen nicht auflisten
msg-completions-help = Gib das Vervollständigungsskript für eine Shell aus. Die Tabulatortaste vervollständigt dann die Befehle, Unterbefehle und Optionen von lptr.
msg-completions-shell-help = Die Shell für das Skript.
msg-service-other-build-notice = notice: der Dienst verwendet den Build { $service } und dieses lptr den Build { $client }. Führe diesen Befehl aus, um den Dienst auf diesen Build umzustellen: lptr service upgrade
service-manual-setup = { $reason }; danach folgt der Text der Unit-Datei für eine manuelle Einrichtung
error-service-no-runtime-dir = XDG_RUNTIME_DIR ist nicht gesetzt; in dieser Sitzung ist keine Benutzerdienstverwaltung erreichbar
error-service-no-user-manager = auf diesem Host läuft keine systemd-Benutzerdienstverwaltung ({ $condition })
service-condition-no-systemctl = systemctl ist nicht im PATH
service-condition-manager-state = systemctl --user is-system-running antwortete mit "{ $state }"
error-service-foreground = ein Dienst läuft außerhalb der Dienstverwaltung; beende diesen Dienst zuerst und führe den Befehl dann erneut aus
error-service-not-installed = der Dienst ist nicht installiert; führe diesen Befehl aus: lptr service install
error-service-manager-failed = { $tool } wurde mit Code { $code } beendet
error-service-manager-failed-detail = { $tool } wurde mit Code { $code } beendet: { $detail }
error-service-manager-unsupported = die Dienstverwaltung dieser Plattform wird noch nicht unterstützt; führe diesen Befehl aus: lptr service run
error-service-bootout-past-bound = launchd hält den Agenten { $secs } Sekunden nach launchctl bootout noch immer; launchd meldet { $state }
error-service-start-silent = der Dienst hat innerhalb von { $secs } Sekunden nach dem Start nicht geantwortet; die Dienstverwaltung meldet { $state }; lies die Ausgabe dieses Befehls: lptr service status
error-service-sessions-open =
    { $count ->
        [one] auf diesem Punkt ist eine Sitzung geöffnet und dieser Befehl beendet sie; führe ihn erneut mit --force aus
       *[other] auf diesem Punkt sind { $count } Sitzungen geöffnet und dieser Befehl beendet sie; führe ihn erneut mit --force aus
    }
service-force-help = Beende die offenen Sitzungen dieses Punkts (Linux).
service-force-help-reinstall = Beende die offenen Sitzungen dieses Punkts, wenn die Installation den Prozess für Sitzungen beendet (Linux).
service-help-example = Beispiel: { $command }.
service-run-about = Starte den Dienst im Vordergrund.
service-run-log-level-help = Die Protokollierungsstufe dieses Laufs: info, debug oder trace. RUST_LOG überschreibt sie; der Schlüssel log_level in service.toml ist der Standardwert.
service-run-log-level-unknown = unbekannte Protokollierungsstufe "{ $value }"; verwende info, debug oder trace
service-logs-about = Lies das Dienstprotokoll im Systemprotokoll.
service-logs-lines-help = Zeige die letzten N Zeilen an (Standardwert: 100).
service-logs-follow-help = Lies neue Zeilen weiter.
service-logs-since-help = Zeige Zeilen nach einer Dauer (10m, 2h, 1d) oder einem Zeitstempel (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS) an.
service-logs-since-invalid = "{ $value }" ist keine Dauer (<N>m, <N>h, <N>d) und kein Zeitstempel (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS)
service-logs-json-help = Gib pro Zeile ein JSON-Objekt aus.
error-service-sessions-unknown = die Anzahl der Sitzungen ist unbekannt: Der Dienst meldete innerhalb von { $secs } Sekunden keine Anzahl, oder ein Prozess für Sitzungen läuft ohne den Dienst; dieser Befehl kann offene Sitzungen beenden; führe ihn erneut mit --force aus
error-service-no-home = HOME ist nicht gesetzt; der Ordner für die Unit-Datei ist unbekannt
error-service-io-run-tool = { $tool } kann nicht ausgeführt werden: { $error }
error-service-io-binary-path = der Pfad der laufenden Binärdatei kann nicht gelesen werden: { $error }
error-service-io-create-folder = { $path } kann nicht erstellt werden: { $error }
error-service-io-write-file = { $path } kann nicht geschrieben werden: { $error }
error-service-io-remove-file = { $path } kann nicht entfernt werden: { $error }
error-service-tool-missing = { $tool } ist nicht im PATH; das Dienstprotokoll wird mit diesem Werkzeug gelesen
error-service-busy = der Dienst hat die Verbindung nicht angenommen. Starte ihn neu mit: lptr service run

# The management of an EasyTier network
usage-network-duplicate-peer = die Peer-URL { $url } wird zweimal angegeben
error-network-type-exists = dieser Punkt hat bereits ein Netzwerk vom Typ { $type }. Ein Punkt kann nur ein Netzwerk dieses Typs haben.
error-network-type-unsupported = das Netzwerk { $name } ist ein Tailcat-Netzwerk. Darüber lässt sich keine Verbindung herstellen. Verbinde die Punkte über Local, Tailscale oder EasyTier.
usage-network-relay = der Relay-Wert "{ $value }" ist weder "public" noch ein DNS-Name
msg-network-add-tailcat-help = Füge ein Tailcat-Netzwerk hinzu. Es benötigt weder ein Konto noch einen Steuerungsserver.
msg-network-add-relay-help = Die Relay-Quelle: "public" für die kostenlosen Relay-Server von Tailscale oder der DNS-Name deines Relay-Servers. Der Standardwert ist "public".
msg-network-tailcat-notice =
    notice: dieses Netzwerk verwendet die kostenlosen Relay-Server von Tailscale (tailcat.dev).
      Sie begrenzen die Datenrate und garantieren keine Verfügbarkeit. Tailscale kann den Zugriff jederzeit beenden.
      Ein Relay-Server sieht die Tunnelschlüssel, die Netzwerkadressen und die Übertragungszeitpunkte deiner Punkte.
      Er kann deine Daten nicht lesen: LoopTier verschlüsselt alle Daten Ende zu Ende.
      Ein eigener Relay-Server: lptr network set <name> --relay <host>
label-cause = Ursache
label-tunnel-address = Tunneladresse
label-relay = Relay
label-relay-region = Relay-Region
msg-network-state = "{ $name }": { $state }
msg-network-restarted = Netzwerk "{ $name }" neu gestartet ({ $state })
msg-network-sessions-closed = geschlossene Sitzungen: { $count }
error-network-stopped = das Netzwerk "{ $name }" ist im Zustand stopped. Führe `lptr network up { $name }` aus, um es zu starten.
msg-network-up-help = Starte die Instanz eines Netzwerkprofils im Zustand stopped.
msg-network-down-help = Stoppe die Instanz eines Netzwerkprofils und lasse das Profil im Zustand stopped. Sitzungen über das Netzwerk werden beendet.
msg-network-reconnect-help = Starte die Instanz eines Netzwerkprofils neu. Sitzungen über das Netzwerk werden beendet.
msg-network-add-peer-help = Eine Peer-URL, zu der eine Verbindung hergestellt werden soll. Wiederhole die Option für weitere Peers. Ohne einen Peer ist das Profil der erste Knoten im Netzwerk.
msg-network-set-help = Ändere die Felder eines Netzwerkprofils. Eine laufende Instanz wird neu gestartet und ihre Sitzungen werden beendet.
msg-network-set-name-help = Der neue Anzeigename des Profils.
msg-network-set-secret-help = Lies das neue Netzwerk-Secret von stdin.
msg-network-set-peer-help = Eine Peer-URL der neuen Liste. Wiederhole die Option für weitere Peers. Die Liste ersetzt die gespeicherte Liste.
msg-network-set-address-help = Die neue virtuelle Adresse: "auto" oder ein CIDR.
msg-network-remove-help = Entferne ein Netzwerkprofil, seine Instanz, seinen Zustandsordner und seine Routeneinträge. Sitzungen über das Netzwerk werden beendet.
usage-network-set-no-field = network set benötigt mindestens ein Feld: --name, --secret-stdin, --peer, --address oder --hostname
msg-network-changed = geändert: { $fields }
msg-network-peer-url = Peer: { $url }
msg-network-peer-status = Peer: { $url } ({ $status })
msg-network-peer-cause = Peer: { $url } ({ $status }: { $cause })
label-enabled = Aktiviert
header-path = PFAD

# The login and the management of a Tailscale network
label-login-url = Anmelde-URL
label-control = Steuerung
label-health = Systemzustand
label-control-server = Steuerungsserver
msg-network-login-help = Melde den Knoten eines Tailscale-Netzwerks an. Der Befehl gibt die Anmelde-URL aus und wartet, bis der Knoten dem Netzwerk beitritt.
msg-network-logout-help = Melde den Knoten eines Tailscale-Netzwerks ab. Der Steuerungsserver lässt den Knotenschlüssel ablaufen. Sitzungen über das Netzwerk werden beendet.
msg-network-login-key-help = Lies einen Authentifizierungsschlüssel von stdin. Der Knoten tritt dem Netzwerk ohne Browser bei.
msg-network-login-timeout-help = Die längste Wartezeit in Sekunden. Der Standardwert ist 0: keine Begrenzung. Die Anmeldung läuft nach Ablauf der Begrenzung weiter.
msg-network-login-url = Melde dich hier an: { $url }
msg-network-login-state = "{ $name }": { $state }
msg-network-login-done = joined "{ $name }" ({ $state }): { $ips }
msg-network-login-joined = das Netzwerk "{ $name }" ist im Zustand joined; nichts wurde geändert. Führe für eine erneute Anmeldung zuerst `lptr network logout { $name }` und dann `lptr network login { $name }` aus.
msg-network-login-hint = Führe `lptr network login { $name }` aus, um dich anzumelden.
msg-network-logout-done = von "{ $name }" abgemeldet ({ $state })
msg-network-logout-key-stays = der Rechner { $hostname } bleibt mit einem gültigen Schlüssel auf dem Steuerungsserver. Ein Administrator kann ihn dort entfernen.
msg-network-identity-changed = die Knotenidentität hat sich geändert: der Steuerungsserver enthält einen neuen Rechner; der alte Rechner bleibt abgelaufen, bis ein Administrator ihn entfernt
error-login-failed = Anmeldung fehlgeschlagen: { $detail }
error-login-timeout = die Anmeldung wurde nicht innerhalb von { $secs } Sekunden beendet. Die Anmeldung läuft weiter. Führe `lptr network show { $name }` aus, um die Anmelde-URL zu lesen.
error-logout-failed = Abmeldung fehlgeschlagen: { $detail }. Der Knotenschlüssel bleibt auf dem Steuerungsserver gültig.
error-needs-auth = das Netzwerk "{ $name }" ist im Zustand { $state }. Führe `lptr network login { $name }` aus, um dich anzumelden.
error-control-server-change = der Steuerungsserver eines Netzwerks kann nicht geändert werden. Führe zuerst `lptr network logout` und dann `lptr network login` aus, oder führe zuerst `lptr network remove` und dann `lptr network add` aus.
msg-network-set-hostname-help = Der neue Hostname eines Tailscale-Knotens. Der Knoten übernimmt ihn im laufenden Betrieb und seine Sitzungen bleiben bestehen.
msg-network-set-relay-help = Die neue Relay-Quelle eines Tailcat-Netzwerks: "public" für die kostenlosen Relay-Server von Tailscale oder der DNS-Name deines Relay-Servers. Der Tunnelserver startet neu.
msg-network-relay-changed =
    warning: das Token dieses Netzwerks hat sich geändert. Ein Punkt, der nur das alte Token hat, hat keinen Tailcat-Pfad.
      Jeder verbundene Punkt benötigt dieselbe Relay-Quelle. Bis dahin lehnt jeder Punkt das Angebot des anderen mit der Ursache "relay_differs" ab.
error-join-failed-relay-saved =
    Beitritt fehlgeschlagen: { $detail }. Die neue Relay-Quelle ist gespeichert und wird beim nächsten Start verwendet.
    { msg-network-relay-changed }
