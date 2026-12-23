# English reference catalog for LoopTier CLI.
# Every key must exist here. Other languages fall back to this file.

# -- Field labels --
label-point-id = Point ID
label-name = Name
label-public-key = Public key
label-key-residency = Key residency
label-can-control = Can control
label-can-be-controlled = Can be controlled
label-capabilities = Capabilities
bool-yes = yes
bool-no = no
capabilities-none = none
residency-software = software
residency-secure-enclave = Secure Enclave

# -- Error prefix --
error-prefix = error

# -- Daemon and identity errors --
error-trust-store = trust store error: { $detail }
error-lock-held = another service instance is running in this data directory
error-io = { $context }: { $detail }
error-corrupt-identity = the identity file is corrupt: { $path }: { $detail }
error-missing-key-with-trust = the key file is missing: { $path }. A trust file exists, so the service will not create a new identity. Restore the key file or remove the trust file to start fresh.
error-loose-permissions = the key file { $path } has mode { $mode }; group and other access must be removed. Run: chmod go= { $path }
error-loose-dir-permissions = the identity directory { $path } has mode { $mode }; group and other access must be removed. Run: chmod go= { $path }
error-identity-exists = the identity file already exists: { $path }
error-identity-v1 = the identity is in the retired version 1 form. Move these three items away, then start the service again: { $identity }, { $trust }, { $paths }. The network profiles stay. Link the devices again after the move.
error-identity-signer-unavailable = the identity file { $path } names the signer "{ $signer }". This identity needs the program that created it. The service will not create a new identity.

# -- Informational messages --
error-no-data-dir = cannot determine the data directory
error-unexpected-reply = unexpected reply

# -- Discovery output --
header-point = POINT
header-address = ADDRESS
header-port = PORT
msg-no-points-found = no points found

# -- Ping output --
msg-ping-reply = reply
msg-ping-timeout = timeout
msg-ping-summary = { $sent } probes sent, { $received } received
msg-ping-rtt-label = rtt
msg-ping-no-answer = the peer did not answer

# -- Paths output --
header-network = NETWORK
header-latency = LATENCY
header-active = ACTIVE
state-draining = draining
msg-no-paths = no paths

# -- IPC errors --
error-no-link = no link with the target point exists. Run `lptr control request <point>` first.
error-prefix-empty = the point argument is empty
error-prefix-too-long = the point argument is too long ({ $len } characters, maximum { $max })
error-prefix-too-short = the point prefix is too short ({ $len } characters, minimum { $min })
error-prefix-not-base32 = the point argument contains characters outside the base32 alphabet
error-already-pending = a link request is already pending
error-link-exists = a link with the target exists
error-peer-link-exists = { $peer } reports an existing link. Run `lptr grant revoke` on that point, then send the request again.
error-cooldown-active = cooldown active: { $remaining } seconds remain before the next attempt
error-request-not-found = request not found: { $id }
error-wrong-state = request { $id } is in state { $state }, expected { $expected }
error-wrong-pick = wrong verification pick. The link did not complete.
error-verification-timeout = the verification window expired
error-peer-binding-mismatch = the peer's identity does not match the target
error-target-not-found = no target found for "{ $prefix }" in the discovery result
error-version-mismatch = version mismatch: client v{ $client_v }, server v{ $server_v }. Restart the service after an upgrade.
error-unknown-command = unknown command "{ $cmd }". The service may be an older version. Restart it after an upgrade.

# -- Transport errors --
error-transport = transport error: { $detail }
error-transport-daemon-unavailable = the DNS-SD daemon is not available: { $detail }
error-transport-registration-failed = DNS-SD registration failed: { $detail }
error-transport-browse-failed = DNS-SD browse failed: { $detail }
error-transport-all-unreachable = all addresses for the peer are unreachable
error-transport-bind-failed = bind failed on port { $port }: { $detail }
error-transport-bind-failed-no-port = bind failed: { $detail }
error-transport-unknown-network = unknown network "{ $detail }"; only "local" is available

# -- Status screen --
status-service-line = service: { $state } (v{ $version }, uptime { $uptime }s)
status-links-line = links: { $control } control, { $grant } grant, { $online } online
status-discovery-line = discovery: advertising { $adv }
service-status-stopped = service: stopped. Start with: lptr service run
service-status-not-responding = service: not responding
msg-wrong-pick = wrong pick: the link did not complete
msg-request-ended = request { $id } { $state }

# -- Link messages --
msg-overlay-peer-id = peer: { $peer }
msg-verification-emoji = { $emoji } - { $secs }s
header-status = STATUS
header-last-seen = LAST SEEN
msg-no-control-links = no control links
msg-no-grants = no grants
msg-no-grant-requests = no pending requests
status-online = online
status-offline = offline
msg-link-complete = linked with { $peer }
msg-link-failed = the link failed: { $detail }
msg-point-removed = point removed
msg-point-removed-hint = to link the point again, run `lptr control request <point>` or `lptr grant add <point>`
msg-pick-prompt = Pick 1, 2, or 3:
msg-link-denied-or-failed = the target denied or the verification failed
msg-link-cancelled = the link request was cancelled
msg-link-cancelled-by-requester = the requester cancelled the link request
error-ping-connection-failed = connection to the peer failed

# -- Client connector errors --
error-no-service = no service is running. Start one with: lptr service run
error-service-no-reply =
    { $secs ->
        [one] the service did not answer within { $secs } second. Restart it with: lptr service run
       *[other] the service did not answer within { $secs } seconds. Restart it with: lptr service run
    }
error-service-busy = the service did not accept the connection. Restart it with: lptr service run
error-lost-connection = lost connection to the service
error-protocol = protocol error: { $detail }
error-invalid-pick-number = invalid pick number

# -- Internal error codes --
error-internal = internal error: { $detail }
error-handshake = handshake error: { $detail }
error-invalid-params = invalid command parameters
error-invalid-params-detail = invalid command parameters: { $detail }
error-expected-input = expected a pick input message
error-wire-responder-exited = the link responder exited before the exchange completed
error-peer-rejected = the peer rejected the connection. The peer may have removed this device. Run `lptr point remove <point>` and send a new `lptr control request`.
error-dial-failed = dial failed: { $detail }
error-dial-walk-timeout =
    { $secs ->
        [one] no candidate answered within { $secs } second
       *[other] no candidate answered within { $secs } seconds
    }
error-peer-version =
    { $upgrade ->
        [self] the peer runs wire version { $theirs }, and this point runs wire version { $ours }. Upgrade lptr on this point.
       *[peer] the peer runs wire version { $theirs }, and this point runs wire version { $ours }. Upgrade lptr on the peer.
    }

# -- Network output --
header-type = TYPE
header-state = STATE
header-peer-name = NAME
header-presence = PRESENCE
header-path = PATH
label-state = State
label-type = Type
label-interface-type = Interface type
label-interface-name = Interface name
label-local-ip = Local IP
label-discovery = Discovery
label-permission = Permission
label-settings-path = Settings
label-ips = IPs
label-tailnet = Tailnet
label-auth-state = Auth state
label-virtual-ip = Virtual IP
label-hostname = Hostname
label-network-name = Network name
label-version = Version
msg-network-peers-title = Network Peers
msg-no-network-peers = no network peers
msg-network-added = added "{ $name }" ({ $state })
error-unknown-network-name = unknown network "{ $name }"; known profiles: { $known }
error-peers-local = `network peers` does not apply to local. Use `point discover` instead.
error-secret-empty = the secret is empty; pipe it to stdin
error-duplicate-name = a profile named "{ $name }" already exists
error-join-failed = join failed: { $detail }
usage-network-duplicate-peer = the peer URL { $url } appears twice
error-network-type-exists = this Point has a { $type } network already. A Point holds one network of this type.
error-network-type-unsupported = the network { $name } is a Tailcat network, and a link does not run over it. Link the Points over Local, Tailscale, or EasyTier.
usage-network-relay = the relay value "{ $value }" is not "public" and not a DNS name
msg-network-add-tailcat-help = Add a Tailcat network. It needs no account and no control server.
msg-network-add-relay-help = The relay source: "public" for the free relay servers of Tailscale, or the DNS name of your relay server. The default is "public".
msg-network-tailcat-notice =
    notice: this network uses the free relay servers of Tailscale (tailcat.dev).
      They limit the data rate and promise no uptime. Tailscale can end the access at any time.
      A relay server sees the tunnel keys, the network addresses, and the timing of your Points.
      It cannot read your data: LoopTier encrypts all data end to end.
      A relay server of your own: lptr network set <name> --relay <host>
label-cause = Cause
label-tunnel-address = Tunnel address
label-relay = Relay
label-relay-region = Relay region
msg-network-state = "{ $name }": { $state }
msg-network-restarted = restarted "{ $name }" ({ $state })
msg-network-sessions-closed = sessions closed: { $count }
error-network-stopped = the network "{ $name }" is stopped. Run `lptr network up { $name }` to start it.
msg-network-up-help = Start the instance of a stopped network profile.
msg-network-down-help = Stop the instance of a network profile and keep it stopped. Sessions over the network end.
msg-network-reconnect-help = Restart the instance of a network profile. Sessions over the network end.
msg-network-add-peer-help = A peer URL to dial. Repeat the flag for more peers. Without a peer the profile is the first node of the network.
msg-network-set-help = Change the fields of a network profile. A running instance restarts, and its Sessions end.
msg-network-set-name-help = The new display name of the profile.
msg-network-set-secret-help = Read the new network secret from stdin.
msg-network-set-peer-help = A peer URL of the new list. Repeat the flag for more peers. The list replaces the stored list.
msg-network-set-address-help = The new virtual address: "auto" or a CIDR.
msg-network-remove-help = Remove a network profile with its instance, its state folder, and its route records. Sessions over the network end.
usage-network-set-no-field = network set needs at least one field: --name, --secret-stdin, --peer, --address, or --hostname
msg-network-changed = changed: { $fields }
msg-network-peer-url = Peer: { $url }
msg-network-peer-status = Peer: { $url } ({ $status })
msg-network-peer-cause = Peer: { $url } ({ $status }: { $cause })
label-enabled = Enabled
label-login-url = Login URL
label-control = Control
label-health = Health
label-control-server = Control server
msg-network-login-help = Log the node of a Tailscale network in. The command prints the login URL and waits until the node joins.
msg-network-logout-help = Log the node of a Tailscale network out. The control server expires the node key. Sessions over the network end.
msg-network-login-key-help = Read an auth key from stdin. The node joins without a browser.
msg-network-login-timeout-help = The longest wait in seconds. The default is 0: no bound. The login stays in flight after the bound.
msg-network-login-url = Log in at: { $url }
msg-network-login-state = "{ $name }": { $state }
msg-network-login-done = joined "{ $name }" ({ $state }): { $ips }
msg-network-login-joined = the network "{ $name }" is joined; nothing changed. To log in again, run `lptr network logout { $name }` and then `lptr network login { $name }`.
msg-network-login-hint = Run `lptr network login { $name }` to log in.
msg-network-logout-done = logged out "{ $name }" ({ $state })
msg-network-logout-key-stays = the machine { $hostname } stays on the control server with a valid key. An admin can remove it there.
msg-network-identity-changed = the node identity changed: the control server holds a new machine; the old machine stays expired until an admin removes it
error-login-failed = login failed: { $detail }
error-login-timeout = the login did not end within { $secs } seconds. The login stays in flight. Run `lptr network show { $name }` to read the login URL.
error-logout-failed = logout failed: { $detail }. The node key stays valid on the control server.
error-needs-auth = the network "{ $name }" is { $state }. Run `lptr network login { $name }` to log in.
msg-network-set-hostname-help = The new hostname of a Tailscale node. The node takes it live, and its Sessions stay.
msg-network-set-relay-help = The new relay source of a Tailcat network: "public" for the free relay servers of Tailscale, or the DNS name of your relay server. The tunnel server restarts.
msg-network-relay-changed =
    warning: the token of this network changed. A Point with the old token only has no Tailcat Path.
      Each linked Point needs the same relay source. Until then, each Point refuses the offer of the other with the cause "relay_differs".
error-join-failed-relay-saved =
    join failed: { $detail }. The new relay source is saved, and the next start uses it.
    { msg-network-relay-changed }
error-control-server-change = the control server of a network cannot change. Run `lptr network logout` and then `lptr network login`, or run `lptr network remove` and then `lptr network add`.

# -- SAS emoji names (64 entries, protocol v1) --
emoji-00 = dog
emoji-01 = cat
emoji-02 = lion
emoji-03 = horse
emoji-04 = unicorn
emoji-05 = pig
emoji-06 = elephant
emoji-07 = rabbit
emoji-08 = panda
emoji-09 = rooster
emoji-10 = penguin
emoji-11 = turtle
emoji-12 = fish
emoji-13 = octopus
emoji-14 = butterfly
emoji-15 = flower
emoji-16 = tree
emoji-17 = cactus
emoji-18 = mushroom
emoji-19 = globe
emoji-20 = moon
emoji-21 = cloud
emoji-22 = fire
emoji-23 = banana
emoji-24 = apple
emoji-25 = strawberry
emoji-26 = corn
emoji-27 = pizza
emoji-28 = cake
emoji-29 = heart
emoji-30 = smiley
emoji-31 = robot
emoji-32 = hat
emoji-33 = glasses
emoji-34 = spanner
emoji-35 = santa
emoji-36 = thumbs up
emoji-37 = umbrella
emoji-38 = hourglass
emoji-39 = clock
emoji-40 = gift
emoji-41 = light bulb
emoji-42 = book
emoji-43 = pencil
emoji-44 = paperclip
emoji-45 = scissors
emoji-46 = lock
emoji-47 = key
emoji-48 = hammer
emoji-49 = telephone
emoji-50 = flag
emoji-51 = train
emoji-52 = bicycle
emoji-53 = aeroplane
emoji-54 = rocket
emoji-55 = trophy
emoji-56 = ball
emoji-57 = guitar
emoji-58 = trumpet
emoji-59 = bell
emoji-60 = anchor
emoji-61 = headphones
emoji-62 = folder
emoji-63 = pin
# -- Link and grant output --
header-link = LINK
header-kind = KIND
header-request-id = ID
header-remaining = REMAINING
header-since = SINCE
header-granted = GRANTED
header-processes = PROCESSES
link-none = -
link-control = control
link-grant = grant
link-both = both
kind-control = control
kind-grant = grant
error-no-grant = no grant exists for that point
error-no-provider = the target point serves no { $capability }
msg-grant-exists = { $peer } already controls this point
msg-grant-complete = { $peer } can now control this point
msg-grant-revoked = the grant of { $peer } ({ $name }) is removed
msg-grant-revoke-counts = sessions closed: { $sessions }, processes ended: { $processes }
label-granted = Granted
label-status = Status
label-address = Address
label-network = Network
label-processes = Processes
status-requests-line = requests: { $pending } pending
status-sessions-line = sessions: { $sessions }
status-processes-line = processes: { $processes }

# -- Removed commands --
usage-removed-use-control = this command is removed. Use `control` instead.
usage-removed-use-grant = this command is removed. Use `grant` instead.
usage-point-list-removed = `point list` is removed. Use `control list`, `grant list`, or `point discover`.

msg-discovery-no-point = no Point nearby
msg-discovery-points-nearby = { $count } Point(s) nearby

# -- The terminal command --
error-cwd-missing = the working directory does not exist on the target point
error-cwd-unreadable = the target point cannot read that working directory
error-spawn-failed = the target point could not start the command
error-session-lost = the connection to the target point ended
error-exec-no-words = no command follows `--`
error-service-stopped-mid-stream = the service stopped while the command ran
msg-exec-ended-by-signal = the command ended with signal { $number } ({ $name })
msg-exec-stopped = the command stopped

# -- Terminal sessions --
header-shell = SHELL
header-directory = DIRECTORY
header-created = CREATED
header-attached = ATTACHED
msg-terminal-list-empty = no terminal session runs on the target point
msg-terminal-holder-needs-restart = the session holder of the target point runs another version. To use its terminal sessions, run: lptr holder restart <point>
error-session-not-found = no terminal session of that name or ID runs on the target point. For an ID, write '$' and the ID in shell quotes, such as '$3fa9c01b'.
error-result-not-found = no result of that handle waits on the target point. A result is read once, and it ends with its terminal session.
error-result-restarted = this read of the result ended, because a restart of the session holder of the target point ran. To read the result, run the command again.
error-name-in-use = a terminal session of that name already runs on the target point
error-shell-invalid = the shell does not exist on the target point, or it cannot run
error-pty-unavailable = the target point could not open a terminal device
error-resource-exhausted = the target point has no free process or file descriptor for the session
error-size-too-large = the terminal size is outside the limits: 1 to 10000 columns and rows, and at most 16 MiB of cells
error-holder-version = the session holder of the target point runs another version. To use its terminal sessions, run: lptr holder restart <point>
error-holder-lost = the session holder of the target point ended, and its terminal sessions are gone
error-holder-lock = the session holder of the point still holds its lock 5 seconds after the stop. Its processes can still run; run the stop again later.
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

# -- The process table --
header-id = ID
header-controller = CONTROLLER
header-started = STARTED
header-command = COMMAND
msg-no-processes = no processes
error-process-not-found = no process of this service holds that ID
state-starting = starting
state-running = running
state-ending = ending
kind-terminal = terminal
kind-agent = agent
label-process-id = Process ID
label-controller = Controller
label-started = Started
label-command = Command
label-directory = Directory
label-pid = PID
msg-process-stopped = the process { $id } ended with signal { $number } ({ $name })
msg-process-exited = the process { $id } ended by itself with code { $code }
msg-process-still-running = the terminal session { $id } ended, and its shell still runs as process { $pid }
label-session = Session

# -- The default Point --
error-no-config-dir = cannot determine the config directory. Set LPTR_CONFIG_DIR to a directory.
error-config-read = the config file { $path } cannot be read: { $detail }
error-config-syntax = the config file { $path } is not a valid TOML document. Correct the file or remove it.
error-config-write = the config file { $path } cannot be written: { $detail }
error-no-default-point = no Point is given, LPTR_POINT is not set, and no default Point is set. Give a Point, or set a default with `lptr point use <point>`.
msg-point-from-config = Point: { $name } ({ $short })
msg-point-from-env = Point: { $value } (LPTR_POINT)
error-point-source-env = the Point "{ $value }" came from the variable LPTR_POINT. Change the variable or unset it.
error-point-source-config = the Point came from the default Point in { $path }. Run `lptr point use <point>` to set another default, or `lptr point use --clear`.
msg-default-point-set = the default Point is now { $name } ({ $short })
msg-default-point-show = default Point: { $name } ({ $short }), source: { $source }
msg-default-point-show-env = default Point: { $value }, source: { $source }
msg-default-point-none = no default Point is set
msg-default-point-cleared = the default Point { $name } ({ $short }) is removed. No default Point is set now.
msg-default-point-none-set = no default Point was set
msg-default-point-removed = the removed Point was the default Point. No default Point is set now.
error-point-unknown = no Point that this Point controls matches "{ $prefix }". Run `lptr control list` to see them.
error-service-older = the service runs an older version than this command line. Restart it after an upgrade.
error-point-ambiguous = "{ $prefix }" matches more than one Point: { $matches }. Give more characters of the Device ID.
error-no-path-on-network = no path to the Point on the network { $network }. Networks with a path: { $available }
error-session-on-other-network = the Session to the Point runs over the network { $network } and has an open stream. End that stream first, or leave out --network.
# -- The file commands --
header-size = SIZE
header-modified = MODIFIED
kind-folder = folder
kind-file = file
kind-link = link
kind-other = other
label-path = Path
label-kind = Kind
label-size = Size
label-mode = Mode
label-modified = Modified
label-target = Link target
label-children = Items
error-file-not-found = { $path } does not exist on the target point
error-file-exists = { $path } already exists
error-file-not-a-file = { $path } is not a file
error-file-not-a-folder = { $path } is not a folder
error-file-not-empty = the folder { $path } is not empty
error-file-special = { $path } is a FIFO, a device, or a socket
error-file-permission-denied = permission denied: { $path }
error-file-protected-folder = macOS protects { $path }. On the target point, allow LoopTier in System Settings > Privacy & Security > Files and Folders
error-file-no-space = the disk is full (ENOSPC) at { $path }
error-file-name-invalid = the name is not valid on the target point: { $path }
error-file-hash-mismatch = the SHA-256 of { $path } differs between the two ends
error-file-io = the file operation failed at { $path } (error { $errno })
error-file-target-silent = the target point sent nothing for 10 seconds, so the command stopped
msg-file-progress = { $bytes } bytes, { $rate } bytes/s, { $secs } s
usage-file-recursive-stdin = - (stdin) does not work with --recursive. Name a local folder.
usage-file-recursive-stdout = - (stdout) does not work with --recursive. Name a local folder.
msg-file-tree-skipped = { $status } { $rel }: { $reason }
usage-file-json-stdout = --json does not work with - as the local file. Leave out --json, or name a local file.
msg-file-moved = moved { $from } to { $to }
msg-file-removed = removed { $path }: { $count } path(s) in total
msg-file-plan-move = would move { $path }
msg-file-plan-remove = would remove { $path }
msg-file-plan-more = and { $count } more path(s)
usage-file-rm-empty-path = file rm needs a path. An empty path names no file. To name the home folder, write ~.
usage-file-mv-cross-point = file mv works on one point. The source and the target name two points.
usage-file-mv-empty-path = file mv needs a path on both sides. An empty path names no file. To name the home folder, write ~.
msg-file-rm-stopped = stopped the removal of { $path }: { $count } path(s) removed, the rest stays
msg-file-rm-stopped-no-count = stopped the removal. The target point sent no count within 5 seconds.

# -- The clipboard command --
error-clipboard-empty = the clipboard of the point is empty
error-clipboard-image-only = the clipboard of the point holds an image and no text; use --image <path> to save the image
error-clipboard-not-text = the text is not valid UTF-8; the clipboard takes UTF-8 text only
error-clipboard-not-png = the image is not a PNG file; the clipboard takes PNG images only
error-clipboard-hash-mismatch = the clipboard item changed on the way and its hash does not match; run the command again
error-clipboard-no-display = the point has no display session, so it has no clipboard; log in to a desktop session on the point
error-clipboard-no-data-control = the display session of the point gives the service no clipboard access; a GNOME session offers no data-control protocol
error-clipboard-pasteboard-denied = macOS refused the pasteboard read; allow the service in the "Paste from Other Apps" setting
error-clipboard-busy = the clipboard of the point is busy; run the command again
error-clipboard-empty-text = the text is empty; clearing the clipboard is not a command
error-clipboard-no-text = give the text, --stdin, or --file <path>
error-clipboard-text-and-input = with --stdin or --file, give the point alone
error-clipboard-image-stdout-json = --json and --image - both write to the standard output; give --image a file path
msg-clipboard-progress = { $bytes } bytes, { $rate } bytes/s, { $secs } s
msg-clipboard-watch-item = seq { $seq } from { $origin }: { $type }, { $size } bytes
msg-clipboard-watch-skipped = seq { $seq } from { $origin }: skipped a concealed or transient item; --include-concealed shows it
msg-clipboard-watch-mixed = seq { $seq } from { $origin }: text, { $text } bytes, and image, { $image } bytes
msg-clipboard-watch-busy = skipped a change: the clipboard of the point stayed busy
error-clipboard-watch-image-folder = with --watch, --image takes a folder, not -

# The watch form of the state commands.
header-change = CHANGE
kind-change-added = added
kind-change-updated = updated
kind-change-removed = removed
error-watch-lagged = the watch fell behind the changes of the service. Start it again for a fresh state.
error-terminal-list-watch-point = terminal list --watch follows the sessions of this point only. Run it without a point and without --network.
msg-terminal-holder-running = the session holder of this point runs
msg-terminal-holder-absent = no session holder runs on this point
msg-terminal-list-empty-here = no terminal session runs on this point
msg-terminal-holder-needs-restart-here = the session holder of this point runs another version. To use its terminal sessions, run: lptr holder restart
msg-terminal-list-watch-help = Print the state, then each change, until you stop the command. The watch follows this point only: LPTR_POINT and the default point do not apply.

# -- The session holder --
msg-holder-help = Restart or stop the session holder of a Point.
msg-holder-restart-help = Move the session holder of a Point to the installed binary in place. Each session keeps its shell, its screen, and its scrollback.
msg-holder-restart-force-help = When a check fails, stop the old holder and end its sessions. The next request then starts a new holder.
msg-holder-restart-dry-run-help = Run the checks of the restart only, and change nothing.
msg-holder-stop-help = Stop the session holder of a Point, and end each terminal session and Agent session of it.
msg-holder-stop-force-help = End the open sessions with the holder.
msg-holder-stop-dry-run-help = List the sessions that the stop ends, and stop nothing.
msg-holder-restarted =
    { $count ->
        [one] the session holder moved from { $before } to { $after } in place with { $count } session in { $millis } ms
       *[other] the session holder moved from { $before } to { $after } in place with { $count } sessions in { $millis } ms
    }
msg-holder-restart-forced =
    { $count ->
        [one] the check failed, so the old session holder stopped and { $count } session ended; a new holder serves the point
       *[other] the check failed, so the old session holder stopped and { $count } sessions ended; a new holder serves the point
    }
msg-holder-none = no session holder runs on the point
msg-holder-stopped =
    { $count ->
        [one] the session holder stopped, and { $count } session ended
       *[other] the session holder stopped, and { $count } sessions ended
    }
msg-holder-stop-dry-run =
    { $count ->
        [0] the stop ends no session
        [one] the stop ends { $count } session:
       *[other] the stop ends { $count } sessions:
    }
msg-holder-session = { $name } (${ $id }), { $kind }
msg-holder-session-terminal = a terminal session
msg-holder-session-agent = an Agent session
msg-holder-restart-dry-run =
    { $count ->
        [one] the check passed: { $count } session would stay when the session holder moves from { $before } to { $after }
       *[other] the check passed: { $count } sessions would stay when the session holder moves from { $before } to { $after }
    }
msg-holder-restart-dry-run-failed =
    { $count ->
        [0] the check failed; holder restart --force would end no session
        [one] the check failed; holder restart --force would end { $count } session:
       *[other] the check failed; holder restart --force would end { $count } sessions:
    }
msg-holder-old-runs = the old session holder still runs with each session. To end the sessions and start a new holder, run: lptr holder restart --force
warn-install-holder-socket-kept = warning: the socket unit of the session holder keeps its old text, because the holder runs; the sessions stay. The new text applies at an install after the holder ends. To end the holder and its sessions now, run: lptr service install --force
warn-install-holder-check = warning: the session holder keeps the earlier build, because its check failed; the sessions stay. To end them and start the new build, run: lptr holder restart --force
error-restart-unsupported = the session holder of the point runs a version that cannot restart in place
error-state-version = the new binary cannot read the saved state of the running session holder
error-restart-failed = the restart of the session holder failed before the new binary started. The log of the session holder on the point names the step.
error-restart-running = another restart of the session holder runs. Try again when it ends.
error-restart-input-stalled = a program in a session read no input for 5 seconds, so the session holder did not restart
error-sessions-open = sessions are open in the session holder, and the stop ends them. List them with --dry-run, or end them with --force.
error-service-holder-lock = the session holder of this point still runs 5 seconds after the stop of the service. End the holder, then run the command again.
error-service-socket-path = the holder socket path { $path } is longer than 107 bytes. Use a shorter data directory.

# -- The agent commands --
msg-agent-help = Register the coding agents of a Point and read their state.
msg-agent-list-help = List the Agents of a Point with their availability.
msg-agent-show-help = Show one Agent of a Point with its fields and its availability.
msg-agent-add-help = Add an Agent to the registry of a Point.
msg-agent-set-help = Change the fields of one Agent of a Point. The ID and the type never change.
msg-agent-remove-help = Remove one Agent from the registry of a Point.
msg-agent-point-help = The Point (prefix or full Device ID). Without it, the command uses LPTR_POINT, the default Point, or this Point.
msg-agent-id-help = The Agent ID: 1 to 64 lowercase letters, digits, and hyphens, with no hyphen at either end.
msg-agent-type-help = The Agent type: codex, claude, pi, opencode, or custom.
msg-agent-name-help = The display name: 1 to 64 characters. Two Agents of one Point never share a name, without case.
msg-agent-exec-help = The absolute path of the executable. A custom Agent needs it.
msg-agent-arg-help = One launch argument. Repeat the flag for each argument, in order.
msg-agent-env-help = One environment variable of the launch, as KEY=VALUE. Repeat the flag for each variable.
msg-agent-no-args-help = Remove every launch argument.
msg-agent-no-env-help = Remove every environment variable.
msg-agent-json-help = Print the output as JSON.
msg-agent-network-help = Open the Session over this network only: local or the name of a network profile.
msg-agent-codex-home-help = The Codex home folder (type codex).
msg-agent-profile-help = The Codex profile (type codex).
msg-agent-config-dir-help = The Claude Code configuration folder (type claude).
msg-agent-permission-mode-help = The Claude Code permission mode: default, acceptEdits, plan, auto, or dontAsk (type claude).
msg-agent-agent-dir-help = The Pi agent folder (type pi).
msg-agent-session-dir-help = The Pi session folder (type pi).
msg-agent-provider-help = The Pi provider (type pi).
msg-agent-pi-model-help = The Pi model pattern, at most 256 bytes. A provider needs it (type pi).
msg-agent-thinking-help = The Pi thinking level: default, off, minimal, low, medium, high, xhigh, or max (type pi).
msg-agent-config-file-help = The OpenCode configuration file (type opencode).
msg-agent-added = added "{ $id }" ({ $type }, { $state })
msg-agent-changed = changed: { $fields }
msg-agent-removed = removed "{ $id }"
msg-agent-none = no Agent is registered on this Point; add one with: lptr agent add
header-agent = AGENT
header-agent-name = NAME
header-availability = AVAILABILITY
header-version = VERSION
label-agent-id = Agent ID
label-executable = Executable
label-agent-codex-home = Codex home
label-agent-profile = Profile
label-agent-config-dir = Configuration folder
label-agent-permission-mode = Permission mode
label-agent-agent-dir = Agent folder
label-agent-session-dir = Session folder
label-agent-provider = Provider
label-agent-pi-model = Model
label-agent-thinking = Thinking
label-agent-config-file = Configuration file
label-arguments = Arguments
label-environment = Environment
label-availability = Availability
error-agent-duplicate = an Agent with the ID "{ $id }" exists on this Point already
error-agent-duplicate-name = an Agent named "{ $name }" exists on this Point already; two Agents never share a name, without case
error-agent-unknown = no Agent has the ID "{ $id }"; the known IDs are: { $known }
error-agent-busy = the Agent "{ $id }" has running sessions: { $sessions }; stop them first
error-agent-unknown-type = the Agent type "{ $type }" is unknown to the Point; update lptr on that Point
error-agent-invalid-params = an Agent parameter breaks its rule: { $detail }
error-agent-registry-invalid = the Agent registry does not parse: { $detail }; repair the file or move it away
usage-agent-id = the Agent ID "{ $id }" is invalid; use 1 to 64 lowercase letters, digits, and hyphens, with no hyphen at either end
usage-agent-custom-exec = a custom Agent needs --exec <path>
usage-agent-exec-absolute = the --exec path "{ $path }" is not absolute; give the full path
usage-agent-foreign-field = the type { $type } takes no --{ $flag }; its fields are: { $flags }
usage-agent-select = "{ $value }" is no value of --{ $flag }; use one of: { $values }
usage-agent-env-form = "{ $value }" is not in the form KEY=VALUE; KEY starts with a letter or "_" and holds only letters, digits, and "_"
usage-agent-env-repeat = the environment key { $key } is given twice
usage-agent-set-no-field = agent set needs at least one field to change
usage-agent-pi-model-needed = a Pi provider needs a model; give --pi-model <pattern>
usage-agent-size = the Agent entry does not fit one frame body of the wire; use fewer or shorter arguments and environment values

# -- Agent sessions --
msg-agent-session-help = Start, attach, list, and stop the Agent sessions of a Point.
msg-agent-session-new-help = Start an Agent session in a directory of a Point, and attach to it.
msg-agent-session-attach-help = Attach to an Agent session of a Point. An ended session starts again with its resume form.
msg-agent-session-list-help = List the Agent sessions of a Point.
msg-agent-session-show-help = Show one Agent session of a Point with its process and its clients.
msg-agent-session-send-help = Write a prompt into the input of an Agent session, then send Enter.
msg-agent-session-interrupt-help = Send the interrupt key of the Agent type to an Agent session.
msg-agent-session-stop-help = Stop an Agent session of a Point and remove its record.
msg-agent-session-agent-help = The Agent ID.
msg-agent-session-cwd-help = The absolute session directory on the Point.
msg-agent-session-branch-help = The existing branch to check out before the start.
msg-agent-session-name-help = The session name: 1 to 64 characters, no ':', no '.', no control character, and no leading '-' or '$'.
msg-agent-session-detached-help = Start the session and return at once, without an attach.
msg-agent-session-selector-help = The session: its name, or '$' and its ID in shell quotes.
msg-agent-session-attach-selector-help = The session: its name, '$' and its ID, or '@' and a native session ID with --agent.
msg-agent-session-all-help = Add the saved sessions of the agent stores on the Point.
msg-agent-session-detach-keys-help = The detach key sequence in the docker format, or none.
msg-agent-session-prompt-help = A prompt with a line feed goes in the paste form. Write a prompt that starts with '-' after '--', such as: lptr agent session send task-1 -- "-v is a flag".
msg-agent-session-stdin-help = Read the whole prompt from the standard input, and send it in the paste form.
msg-agent-session-list-agent-help = Keep the sessions of this Agent alone.
msg-file-agent-help = Start an Agent session in one folder of a Point. A missing path or a file fails before any session exists.
msg-file-agent-directory-help = The folder on the Point: [<point>:]<directory>. A link to a folder is followed.
header-branch = BRANCH
header-native = NATIVE
state-ended = ended
state-saved = saved
label-agent = Agent
label-branch = Branch
label-duration = Duration
label-holder-session = Holder session
label-native-id = Native ID
msg-agent-session-started = { $name }
msg-agent-session-sent =
    { $bytes ->
        [one] sent { $bytes } byte
       *[other] sent { $bytes } bytes
    }
msg-agent-session-interrupted = sent the interrupt key
msg-agent-session-stopped-signal = the agent ended by signal { $signal }
msg-agent-session-stopped-code = the agent ended by itself with code { $code }
msg-agent-session-stopped-running = the session closed, and the agent still runs as process { $pid }
msg-agent-session-stopped-ended = the record of the ended session is gone
msg-agent-session-resumed = the session { $name } started again with the resume form of its type
msg-agent-attach-hint = attached to the Agent session { $name }. Press { $keys } to detach.
msg-agent-attach-hint-off = attached to the Agent session { $name }. The detach key is off.
msg-agent-session-detached = detached from the Agent session { $name }
msg-agent-session-ended-code = the Agent session ended: its agent exited with code { $code }
msg-agent-session-ended-signal = the Agent session ended: its agent ended with signal { $signal }
msg-agent-session-ended-early = the agent of the session { $name } ended before the attach; read its exit status with: lptr agent session show { $args }
msg-agent-session-ended-early-resume = the agent of the session { $name } ended before the attach; read its exit status with: lptr agent session show { $args }; start it again with: lptr agent session attach { $args }
msg-agent-session-closed = the Agent session { $name } was stopped
msg-agent-session-list-empty = no Agent session exists on the target point; start one with: lptr agent session new
msg-agent-session-list-empty-here = no Agent session exists on this point; start one with: lptr agent session new
msg-agent-holder-needs-restart = the session holder of the target point runs another version. To use Agent sessions, run: lptr holder restart <point>
msg-agent-holder-needs-restart-here = the session holder of this point runs another version. To use Agent sessions, run: lptr holder restart
msg-agent-store-warning = the saved sessions of the Agent { $agent } did not read: { $detail }
msg-agent-saved-left-out =
    { $count ->
        [one] the list leaves out { $count } older saved session of the Agent { $agent }; attach to it with: lptr agent session attach '@<native-id>' --agent { $agent }
       *[other] the list leaves out { $count } older saved sessions of the Agent { $agent }; attach to one with: lptr agent session attach '@<native-id>' --agent { $agent }
    }
error-agent-unavailable = the executable of the Agent does not run: { $detail }; check it with: lptr agent show
error-agent-not-a-terminal = this command needs a terminal on its input and its output. Use `agent session new -d` to start a session without one.
error-agent-holder-version = the session holder of the target point runs a version without Agent sessions. To start an Agent session, run: lptr holder restart <point>
error-agent-holder-lost = the session holder of the target point ended, and its Agent sessions ended with it; start an ended session again with: lptr agent session attach
error-agent-input-stalled = the agent took no input for 5 seconds; the earlier input stays in the agent
error-agent-session-ended = the agent of this session ended; start it again with: lptr agent session attach
error-agent-no-resume-form = a custom Agent has no resume form, so its session cannot start again; start a new one with: lptr agent session new
error-agent-native-id-unknown = the native session ID of this session is unknown, so it cannot start again; start a new one with: lptr agent session new
error-agent-not-a-git-tree = the session directory is no git work tree, so --branch does not apply
error-agent-tree-dirty = the session directory has changes to tracked files; commit or stash them before --branch
error-agent-branch-not-found = the branch does not exist; the branches are: { $detail }
error-agent-checkout-failed = git checkout failed: { $detail }
error-agent-checkout-timeout = git checkout passed its limit of 60 seconds, and the Service stopped it. The session directory can be between two branches; check it with: git status
error-agent-branch-name = a branch name that starts with '-' is not accepted
error-agent-git-unavailable = no git is on the search path of the Service on the target point
error-agent-session-not-found = no Agent session of that name or ID exists on the target point. For an ID, write '$' and the ID in shell quotes, such as '$3fa9c01b'.
error-agent-name-in-use = a session of that name already exists on the target point; Agent sessions and terminal sessions share one name space
usage-agent-session-cwd-absolute = the --cwd path "{ $path }" is not absolute; give the full path on the Point
usage-agent-session-native-agent = a session of the form @<native-id> needs --agent <agent>
usage-agent-session-watch-point = agent session list --watch follows the sessions of this point only. Run it without a point and without --network.
usage-agent-session-watch-all = agent session list --watch does not follow the saved sessions of the agent stores. Run it without --all.
usage-agent-session-prompt-both = give the prompt as an argument or with --stdin, not both
usage-agent-session-prompt-none = give the prompt as an argument or with --stdin
usage-agent-session-prompt-too-large = the prompt holds { $bytes } bytes; the limit is 1000000 bytes

# -- Service manager (install, start, stop, status) --
service-unit-written = unit file written: { $path }
service-unit-rewritten = unit file rewritten: { $path }; the service restarts on the new path
service-plist-rewritten = plist rewritten: { $path }; the service restarts on the new path
service-linger-refused = warning: the host refused linger; the service stops at the last logout until this command runs: loginctl enable-linger { $user }
service-uninstalled = unit file removed: { $path }; the data directory stays
service-manager-started = enabled and started { $name }
service-manager-stopped = stopped and disabled { $name }; it stays down through a reboot
service-manager-restarted = restarted { $name }
service-manager-line = manager: { $kind }, { $fields }
service-manager-unknown = manager: unknown ({ $reason })
service-manager-not-installed = not installed
service-manager-installed = installed
service-manager-enabled = enabled
service-manager-disabled = disabled
service-manager-pid = pid { $pid }
service-manager-restarts = restarts { $count }
service-manager-last-exit = last exit { $code }
service-manager-last-signal = last exit signal { $signal }
service-binary-line = binary: { $path }, version on disk { $disk }, running { $running }
service-binary-missing-line = binary: { $path } is missing, running { $running }
service-value-unknown = unknown
service-holder-line = holder: { $build }
msg-service-upgrade-help = Move the installed service and its session holder to the build at the unit path. Each session lives.
msg-service-upgrade-json-help = Print the result as JSON.
msg-service-upgrade-not-installed = no service is installed; nothing changed. To install the service, run: lptr service install
msg-service-upgrade-outside-manager = a service runs outside the service manager; no second service starts, and nothing changed
msg-service-upgrade-other-binary = the unit names { $path }, which is not this program; nothing changed
msg-service-upgrade-current = the build { $build } is current; nothing changed
msg-service-upgraded =
    { $count ->
        [one] the service moved from { $before } to { $after }; { $count } session lives
       *[other] the service moved from { $before } to { $after }; { $count } sessions live
    }
error-service-socket-not-started = { $error }; the start of lptr-holder.socket after its stop failed too: { $start }
error-service-upgrade-count-unknown = the session count is not known: { $cause }
error-service-upgrade-sessions-open =
    { $count ->
        [one] one session is open on this point, and this upgrade ends it; nothing changed
       *[other] { $count } sessions are open on this point, and this upgrade ends them; nothing changed
    }
service-count-doubt-other-process = a process that is not the main process of the unit answered
service-count-doubt-no-credential = the system named no process for the connection to the service
service-count-doubt-no-answer = the service gave no usable answer
service-count-doubt-holder-lock = a session holder runs, and no service answers
service-count-doubt-holder-state = the service cannot list the sessions of its session holder
msg-completions-help = Print the completion script of a shell. Tab then completes the commands, the subcommands, and the options of lptr.
msg-completions-shell-help = The shell of the script.
msg-service-other-build-notice = notice: the service runs build { $service }, and this lptr is build { $client }. To move the service to this build, run: lptr service upgrade
service-manual-setup = { $reason }; the unit file text follows for a manual setup
error-service-no-runtime-dir = XDG_RUNTIME_DIR is not set; no user service manager is reachable from this session
error-service-no-user-manager = no systemd user manager on this host ({ $condition })
service-condition-no-systemctl = systemctl is not on PATH
service-condition-manager-state = systemctl --user is-system-running answered "{ $state }"
error-service-foreground = a service runs outside the service manager; stop that service first, then run the command again
error-service-not-installed = the service is not installed; run: lptr service install
error-service-manager-failed = { $tool } exited with code { $code }
error-service-manager-failed-detail = { $tool } exited with code { $code }: { $detail }
error-service-manager-unsupported = the service manager of this platform is not supported yet; run: lptr service run
error-service-bootout-past-bound = launchd still holds the agent { $secs } seconds after launchctl bootout; launchd reports { $state }
error-service-start-silent = the service did not answer within { $secs } seconds of the start; the manager reports { $state }; read: lptr service status
error-service-sessions-open =
    { $count ->
        [one] one session is open on this point and this command ends it; run it again with --force
       *[other] { $count } sessions are open on this point and this command ends them; run it again with --force
    }
service-force-help = End the open sessions of this Point (Linux).
service-force-help-reinstall = End the open sessions of this Point when the install ends the session holder (Linux).
service-help-example = Example: { $command }.
service-run-about = Start the service in the foreground.
service-run-log-level-help = The log level of this run: info, debug, or trace. RUST_LOG overrides it; the log_level key of service.toml is the default.
service-run-log-level-unknown = unknown log level "{ $value }"; use info, debug, or trace
service-logs-about = Read the service log of the system log.
service-logs-lines-help = Show the last N lines (default 100).
service-logs-follow-help = Keep reading new lines.
service-logs-since-help = Show lines after a duration (10m, 2h, 1d) or a timestamp (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS).
service-logs-since-invalid = "{ $value }" is not a duration (<N>m, <N>h, <N>d) or a timestamp (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS)
service-logs-json-help = Print one JSON object per line.
error-service-sessions-unknown = the session count is not known: the service gave no count within { $secs } seconds, or a session holder runs without the service; this command can end open sessions; run it again with --force

error-service-no-home = HOME is not set; the unit folder is unknown
error-service-io-run-tool = cannot run { $tool }: { $error }
error-service-io-binary-path = cannot read the path of the running binary: { $error }
error-service-io-create-folder = cannot create { $path }: { $error }
error-service-io-write-file = cannot write { $path }: { $error }
error-service-io-remove-file = cannot remove { $path }: { $error }
error-service-tool-missing = { $tool } is not on PATH; the service log is read through that tool
