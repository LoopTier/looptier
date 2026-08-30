# English reference catalog for LoopTier CLI.
# Every key must exist here. Other languages fall back to this file.

# -- Field labels --
label-point-id = Point ID
label-name = Name
label-public-key = Public key
label-can-control = Can control
label-can-be-controlled = Can be controlled
label-capabilities = Capabilities
bool-yes = yes
bool-no = no
capabilities-none = none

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
error-no-identity = no identity exists. Run `lptr service run` to create one.

# -- Informational messages --
msg-service-started = service started: { $id } ({ $name })
service-ready = service ready: { $id } port { $port }
error-no-data-dir = cannot determine the data directory
error-service = service error: { $detail }
error-unexpected-reply = unexpected reply
error-create-runtime = create async runtime: { $detail }
error-signal-handler = signal handler: { $detail }
error-accept = accept error: { $detail }
warn-registration-unavailable = { $detail }; the service will retry in the background
warn-discovery-unavailable = { $detail }; discovery is unavailable for this run, the service continues without it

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

# -- Paths output --
header-network = NETWORK
header-latency = LATENCY
msg-no-paths = no paths

# -- IPC errors --
error-not-paired = the target point is not paired. Run `lptr pair request <point>` first.
error-prefix-empty = the point argument is empty
error-prefix-too-long = the point argument is too long ({ $len } characters, maximum { $max })
error-prefix-too-short = the point prefix is too short ({ $len } characters, minimum { $min })
error-prefix-not-base32 = the point argument contains characters outside the base32 alphabet
error-already-pending = a pairing request is already pending
error-already-paired = the target is already paired
error-cooldown-active = cooldown active: { $remaining } seconds remain before the next attempt
error-request-not-found = request not found: { $id }
error-wrong-state = request { $id } is in state { $state }, expected { $expected }
error-wrong-pick = wrong verification pick. The pairing did not complete.
error-verification-timeout = the verification window expired
error-peer-binding-mismatch = the peer's identity does not match the target
error-peer-rejected-ik = the peer rejected the connection. The peer may have removed this device. Run `lptr point remove <point>` and send a new `lptr pair request`.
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
error-transport-generic = transport error: { $detail }

# -- Status screen --
status-service-line = service: { $state } (v{ $version }, uptime { $uptime }s)
status-peers-line = peers: { $paired } paired, { $online } online
status-discovery-line = discovery: advertising { $adv }
service-status-stopped = service: stopped. Start with: lptr service run
service-status-not-responding = service: not responding
msg-wrong-pick = wrong pick: the pairing did not complete
msg-request-ended = request { $id } { $state }

# -- Pairing messages --
msg-pair-request-created = pairing request { $id } sent to { $target } ({ $secs }s)
msg-verification-emoji = { $emoji } - { $secs }s
header-status = STATUS
header-last-seen = LAST SEEN
msg-no-paired-points = no paired points
msg-no-access-requests = no pending requests
status-online = online
status-offline = offline
msg-pair-complete = paired with { $peer }
msg-pair-failed = pairing failed: { $detail }
msg-pair-pending = request { $id }: waiting for the target ({ $secs }s)
msg-point-removed = point removed
msg-pick-prompt = Pick 1, 2, or 3:
msg-pair-denied-or-failed = the target denied or the verification failed
error-needs-service-ipc = this command needs the daemon IPC socket, which is not available yet
msg-inbound-request-created = inbound pairing request { $id } from { $peer }
msg-inbound-expired = inbound request { $id } expired (no decision received)
msg-handshake-rejections-one = 1 handshake rejected in the last second
msg-handshake-rejections = { $count } handshakes rejected in the last second
error-ping-connection-failed = connection to the peer failed

# -- Client connector errors --
error-no-service = no service is running. Start one with: lptr service run
error-lost-connection = lost connection to the service
error-protocol = protocol error: { $detail }
error-invalid-pick-number = invalid pick number

# -- Internal error codes --
error-internal = internal error: { $detail }
error-no-session = the peer is paired but no session is active
error-handshake = handshake error: { $detail }
error-invalid-params = invalid command parameters
error-pair-request-not-implemented = pair request is not available through IPC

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
