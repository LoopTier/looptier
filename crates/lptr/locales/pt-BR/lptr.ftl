# Brazilian Portuguese catalog for LoopTier CLI. Mirrors en/lptr.ftl key for key.

# -- Field labels --
label-point-id = ID do ponto
label-name = Nome
label-public-key = Chave pública
label-key-residency = Residência da chave
label-can-control = Pode controlar
label-can-be-controlled = Pode ser controlado
label-capabilities = Funcionalidades
bool-yes = sim
bool-no = não
capabilities-none = nenhuma
residency-software = software
residency-secure-enclave = Secure Enclave

# -- Error prefix --
error-prefix = erro

# -- Daemon and identity errors --
error-trust-store = erro no armazenamento de confiança: { $detail }
error-lock-held = já existe outra instância do serviço em execução neste diretório de dados
error-io = { $context }: { $detail }
error-corrupt-identity = o arquivo de identidade está corrompido: { $path }: { $detail }
error-missing-key-with-trust = o arquivo de chave está ausente: { $path }. Existe um arquivo de confiança, então o serviço não vai criar uma nova identidade. Restaure o arquivo de chave ou remova o arquivo de confiança para recomeçar.
error-loose-permissions = o arquivo de chave { $path } tem o modo { $mode }; remova o acesso de grupo e de outros. Execute: chmod go= { $path }
error-loose-dir-permissions = o diretório de identidade { $path } tem o modo { $mode }; remova o acesso de grupo e de outros. Execute: chmod go= { $path }
error-identity-exists = o arquivo de identidade já existe: { $path }
error-identity-v1 = a identidade está no formato descontinuado da versão 1. Mova estes três itens para outro local e inicie o serviço novamente: { $identity }, { $trust }, { $paths }. Os perfis de rede permanecem. Vincule os dispositivos novamente após a mudança.
error-identity-signer-unavailable = o arquivo de identidade { $path } indica o signatário "{ $signer }". Esta identidade precisa do programa que a criou. O serviço não vai criar uma nova identidade.

# -- Informational messages --
error-no-data-dir = não é possível determinar o diretório de dados
error-unexpected-reply = resposta inesperada
error-accept = erro ao aceitar a conexão: { $detail }
warn-discovery-unavailable = { $detail }; a descoberta não está disponível nesta execução, o serviço continua sem ela

# -- Discovery output --
header-point = PONTO
header-address = ENDEREÇO
header-port = PORTA
msg-no-points-found = nenhum ponto encontrado

# -- Ping output --
msg-ping-reply = resposta
msg-ping-timeout = tempo esgotado
msg-ping-summary = { $sent } sondas enviadas, { $received } recebidas
msg-ping-rtt-label = rtt
msg-ping-no-answer = o peer não respondeu

# -- Paths output --
header-network = REDE
header-latency = LATÊNCIA
msg-no-paths = nenhum caminho

# -- IPC errors --
error-no-link = não existe um vínculo com o ponto de destino. Execute primeiro `lptr control request <point>`.
error-prefix-empty = o argumento do ponto está vazio
error-prefix-too-long = o argumento do ponto é longo demais ({ $len } caracteres, máximo { $max })
error-prefix-too-short = o prefixo do ponto é curto demais ({ $len } caracteres, mínimo { $min })
error-prefix-not-base32 = o argumento do ponto contém caracteres fora do alfabeto base32
error-already-pending = já existe uma solicitação de vínculo pendente
error-link-exists = já existe um vínculo com o destino
error-peer-link-exists = { $peer } informa que já existe um vínculo. Execute `lptr grant revoke` nesse ponto e envie a solicitação novamente.
error-cooldown-active = tempo de espera ativo: faltam { $remaining } segundos para a próxima tentativa
error-request-not-found = solicitação não encontrada: { $id }
error-wrong-state = a solicitação { $id } está no estado { $state }, esperava-se { $expected }
error-wrong-pick = seleção de verificação incorreta. O vínculo não foi concluído.
error-verification-timeout = a janela de verificação expirou
error-peer-binding-mismatch = a identidade do peer não corresponde ao destino
error-target-not-found = nenhum destino encontrado para "{ $prefix }" no resultado da descoberta
error-version-mismatch = incompatibilidade de versão: cliente v{ $client_v }, servidor v{ $server_v }. Reinicie o serviço após uma atualização.
error-unknown-command = comando desconhecido "{ $cmd }". O serviço pode estar em uma versão mais antiga. Reinicie-o após uma atualização.

# -- Transport errors --
error-transport = erro de transporte: { $detail }
error-transport-daemon-unavailable = o daemon DNS-SD não está disponível: { $detail }
error-transport-registration-failed = o registro DNS-SD falhou: { $detail }
error-transport-browse-failed = a busca DNS-SD falhou: { $detail }
error-transport-all-unreachable = todos os endereços do peer estão inacessíveis
error-transport-bind-failed = falha ao vincular à porta { $port }: { $detail }
error-transport-bind-failed-no-port = falha na vinculação: { $detail }
error-transport-unknown-network = rede desconhecida "{ $detail }"; apenas "local" está disponível

# -- Link messages --
msg-overlay-peer-id = peer: { $peer }
msg-verification-emoji = { $emoji } - { $secs } s
header-status = STATUS
header-last-seen = VISTO PELA ÚLTIMA VEZ
msg-no-control-links = nenhum vínculo de controle
msg-no-grants = nenhuma concessão
msg-no-grant-requests = nenhuma solicitação pendente
status-online = on-line
status-offline = off-line
msg-link-complete = vínculo criado com { $peer }
msg-link-failed = falha no vínculo: { $detail }
msg-point-removed = ponto removido
msg-point-removed-hint = para vincular o ponto novamente, execute `lptr control request <point>` ou `lptr grant add <point>`
msg-pick-prompt = Escolha 1, 2 ou 3:
msg-link-denied-or-failed = o destino recusou, ou a verificação falhou
msg-link-cancelled = a solicitação de vínculo foi cancelada
msg-link-cancelled-by-requester = o solicitante cancelou a solicitação de vínculo
msg-handshake-rejections-one = 1 handshake rejeitado no último segundo
msg-handshake-rejections = { $count } handshakes rejeitados no último segundo
error-ping-connection-failed = a conexão com o peer falhou

# -- Internal error codes --
error-internal = erro interno: { $detail }
error-handshake = erro de handshake: { $detail }
error-invalid-params = parâmetros de comando inválidos

# -- Network output --
header-type = TIPO
header-state = ESTADO
header-peer-name = NOME
header-presence = PRESENÇA
label-state = Estado
label-type = Tipo
label-interface-type = Tipo de interface
label-interface-name = Nome da interface
label-local-ip = IP local
label-discovery = Descoberta
label-permission = Permissão
label-settings-path = Configurações
label-ips = IPs
label-tailnet = Tailnet
label-auth-state = Estado da autenticação
label-virtual-ip = IP virtual
label-hostname = Nome do host
label-network-name = Nome da rede
label-version = Versão
msg-network-peers-title = Peers de rede
msg-no-network-peers = nenhum peer de rede
msg-network-added = rede "{ $name }" adicionada ({ $state })
error-unknown-network-name = rede desconhecida "{ $name }"; perfis conhecidos: { $known }
error-peers-local = `network peers` não se aplica a local. Em vez disso, use `point discover`.
error-secret-empty = o segredo está vazio; envie-o para a entrada padrão
error-duplicate-name = já existe um perfil chamado "{ $name }"
error-join-failed = falha ao ingressar: { $detail }

# -- SAS emoji names (64 entries, protocol v1) --
emoji-00 = cachorro
emoji-01 = gato
emoji-02 = leão
emoji-03 = cavalo
emoji-04 = unicórnio
emoji-05 = porco
emoji-06 = elefante
emoji-07 = coelho
emoji-08 = panda
emoji-09 = galo
emoji-10 = pinguim
emoji-11 = tartaruga
emoji-12 = peixe
emoji-13 = polvo
emoji-14 = borboleta
emoji-15 = flor
emoji-16 = árvore
emoji-17 = cacto
emoji-18 = cogumelo
emoji-19 = globo
emoji-20 = lua
emoji-21 = nuvem
emoji-22 = fogo
emoji-23 = banana
emoji-24 = maçã
emoji-25 = morango
emoji-26 = milho
emoji-27 = pizza
emoji-28 = bolo
emoji-29 = coração
emoji-30 = sorriso
emoji-31 = robô
emoji-32 = chapéu
emoji-33 = óculos
emoji-34 = chave inglesa
emoji-35 = papai-noel
emoji-36 = joinha
emoji-37 = guarda-chuva
emoji-38 = ampulheta
emoji-39 = relógio
emoji-40 = presente
emoji-41 = lâmpada
emoji-42 = livro
emoji-43 = lápis
emoji-44 = clipe de papel
emoji-45 = tesoura
emoji-46 = cadeado
emoji-47 = chave
emoji-48 = martelo
emoji-49 = telefone
emoji-50 = bandeira
emoji-51 = trem
emoji-52 = bicicleta
emoji-53 = avião
emoji-54 = foguete
emoji-55 = troféu
emoji-56 = bola
emoji-57 = guitarra
emoji-58 = trombeta
emoji-59 = sino
emoji-60 = âncora
emoji-61 = fones de ouvido
emoji-62 = pasta
emoji-63 = alfinete

# -- Status screen --
status-service-line = serviço: { $state } (v{ $version }, tempo de atividade { $uptime } s)
status-links-line = vínculos: { $control } de controle, { $grant } de concessão, { $online } on-line
status-discovery-line = descoberta: anúncio { $adv }
service-status-stopped = serviço: parado. Inicie com: lptr service run
service-status-not-responding = serviço: sem resposta
msg-wrong-pick = seleção incorreta: o vínculo não foi concluído
msg-request-ended = solicitação { $id } { $state }

# -- Client connector errors --
error-no-service = nenhum serviço está em execução. Inicie um com: lptr service run
error-service-no-reply =
    { $secs ->
        [one] o serviço não respondeu em { $secs } segundo. Reinicie-o com: lptr service run
       *[other] o serviço não respondeu em { $secs } segundos. Reinicie-o com: lptr service run
    }
error-lost-connection = a conexão com o serviço foi perdida
error-protocol = erro de protocolo: { $detail }
error-invalid-pick-number = número de seleção inválido

error-wire-responder-exited = o respondedor do vínculo encerrou antes que a troca fosse concluída
error-expected-input = esperava-se uma mensagem de entrada de seleção

error-peer-rejected = o peer recusou a conexão. O peer pode ter removido este dispositivo. Execute `lptr point remove <point>` e envie uma nova `lptr control request`.
error-dial-failed = a conexão falhou: { $detail }
error-dial-walk-timeout =
    { $secs ->
        [one] nenhum candidato respondeu em { $secs } segundo
       *[other] nenhum candidato respondeu em { $secs } segundos
    }
# -- Link and grant output --
header-link = VÍNCULO
header-kind = TIPO
header-request-id = ID
header-remaining = RESTANTE
header-since = DESDE
header-granted = CONCEDIDO
header-processes = PROCESSOS
link-none = -
link-control = controle
link-grant = concessão
link-both = ambos
kind-control = controle
kind-grant = concessão
error-no-grant = não existe uma concessão para esse ponto
error-no-provider = o ponto de destino não oferece { $capability }
msg-grant-exists = { $peer } já controla este ponto
msg-grant-complete = { $peer } agora pode controlar este ponto
msg-grant-revoked = a concessão para { $peer } ({ $name }) foi removida
msg-grant-revoke-counts = sessões encerradas: { $sessions }, processos finalizados: { $processes }
label-granted = Concedido
label-status = Status
label-address = Endereço
label-network = Rede
label-processes = Processos
status-requests-line = solicitações: { $pending } pendentes
status-sessions-line = sessões: { $sessions }
status-processes-line = processos: { $processes }

# -- Removed commands --
usage-removed-use-control = este comando foi removido. Use `control` em seu lugar.
usage-removed-use-grant = este comando foi removido. Use `grant` em seu lugar.
usage-point-list-removed = `point list` foi removido. Use `control list`, `grant list` ou `point discover`.

msg-discovery-no-point = nenhum ponto por perto
msg-discovery-points-nearby = { $count } pontos por perto

# -- The terminal command --
error-cwd-missing = o diretório de trabalho não existe no ponto de destino
error-cwd-unreadable = o ponto de destino não pode ler esse diretório de trabalho
error-spawn-failed = o ponto de destino não conseguiu iniciar o comando
error-session-lost = a conexão com o ponto de destino terminou
error-exec-no-words = nenhum comando segue `--`
error-service-stopped-mid-stream = o serviço parou enquanto o comando era executado
msg-exec-ended-by-signal = o comando terminou com o sinal { $number } ({ $name })
msg-exec-stopped = o comando parou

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
msg-no-processes = nenhum processo
error-process-not-found = nenhum processo deste serviço tem esse ID
state-starting = iniciando
state-running = executando
state-ending = encerrando
kind-terminal = terminal
kind-agent = agente
label-process-id = ID do processo
label-controller = Controlador
label-started = Iniciado
label-command = Comando
label-directory = Diretório
label-pid = PID
msg-process-stopped = o processo { $id } terminou com o sinal { $number } ({ $name })
msg-process-exited = the process { $id } ended by itself with code { $code }
msg-process-still-running = the terminal session { $id } ended, and its shell still runs as process { $pid }
label-session = Session
