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
error-ping-connection-failed = a conexão com o peer falhou

# -- Internal error codes --
error-internal = erro interno: { $detail }
error-handshake = erro de handshake: { $detail }
error-invalid-params = parâmetros de comando inválidos
error-invalid-params-detail = parâmetros de comando inválidos: { $detail }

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
error-peer-version =
    { $upgrade ->
        [self] o peer usa a versão de protocolo { $theirs }, e este ponto usa a versão de protocolo { $ours }. Atualize o lptr neste ponto.
       *[peer] o peer usa a versão de protocolo { $theirs }, e este ponto usa a versão de protocolo { $ours }. Atualize o lptr no peer.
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
header-shell = INTERPRETADOR
header-directory = DIRETÓRIO
header-created = CRIADA
header-attached = CONECTADOS
msg-terminal-list-empty = nenhuma sessão de terminal está em execução no ponto de destino
msg-terminal-holder-needs-restart = o processo que mantém as sessões no ponto de destino está em execução com outra versão. Reinicie esse processo para usar as sessões de terminal.
error-session-not-found = nenhuma sessão de terminal com esse nome ou ID está em execução no ponto de destino. Para usar um ID, coloque '$' e o ID entre aspas do interpretador de comandos, como em '$3fa9c01b'.
error-result-not-found = nenhum resultado desse identificador aguarda no ponto de destino. Um resultado só pode ser lido uma vez e deixa de existir com sua sessão de terminal.
error-result-restarted = esta leitura do resultado terminou porque o processo que mantém as sessões do ponto de destino foi reiniciado. Para ler o resultado, execute o comando novamente.
error-name-in-use = uma sessão de terminal com esse nome já está em execução no ponto de destino
error-shell-invalid = o interpretador de comandos não existe no ponto de destino ou não pode ser executado
error-pty-unavailable = o ponto de destino não conseguiu abrir um dispositivo de terminal
error-resource-exhausted = o ponto de destino não pode reservar um processo ou descritor de arquivo para a sessão
error-size-too-large = o tamanho do terminal está fora dos limites: de 1 a 10000 colunas e linhas, e as células podem ocupar no máximo 16 MiB
error-holder-version = o processo que mantém as sessões no ponto de destino está em execução com outra versão. Reinicie esse processo para usar as sessões de terminal.
error-holder-lost = o processo que mantém as sessões no ponto de destino terminou, e suas sessões de terminal deixaram de existir
error-holder-lock = o processo que mantém as sessões do ponto ainda mantém seu bloqueio 5 segundos após a parada. Seus processos podem continuar em execução; execute a parada novamente mais tarde.
error-holder-unavailable = o processo que mantém as sessões no ponto de destino não iniciou. O log do serviço no ponto de destino informa a causa.
error-control-client = um cliente de controle não envia teclas
error-not-a-terminal = este comando requer um terminal na entrada e na saída. Use `terminal new -d` para iniciar uma sessão sem terminal.
error-detach-keys-invalid = a sequência de teclas de desconexão "{ $keys }" não é válida. Use uma lista de teclas separadas por vírgulas, como ctrl-\,d, ou o valor none.
error-config-invalid = o arquivo de configuração { $path } contém um valor inválido para { $key }
msg-attach-hint = conectado à sessão de terminal { $name }. Pressione { $keys } para desconectar.
msg-attach-hint-off = conectado à sessão de terminal { $name }. A tecla de desconexão está desativada.
msg-detach-pending = tecla de desconexão: conclua { $keys } ou pressione outra tecla para enviar ambas
msg-detached = desconectado da sessão de terminal { $name }
msg-session-ended-code = a sessão de terminal terminou: seu interpretador de comandos saiu com o código { $code }
msg-session-ended-signal = a sessão de terminal terminou: seu interpretador de comandos terminou com o sinal { $signal }
msg-session-stopped = a sessão de terminal { $name } foi parada
msg-session-ended-still-running = a sessão de terminal terminou, mas seu interpretador de comandos ainda está em execução como o processo { $pid }
label-session-id = ID da sessão de terminal
label-shell = Interpretador
label-created = Criada
label-attached = Conectados
label-creator = Criador
label-client = Cliente
kind-interactive = interativo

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
msg-process-exited = o processo { $id } terminou por conta própria com o código { $code }
msg-process-still-running = a sessão de terminal { $id } terminou, mas seu interpretador de comandos ainda está em execução como o processo { $pid }
label-session = Sessão de terminal

## The default Point and the network flag (English until the translation lands)
error-config-read = não é possível ler o arquivo de configuração { $path }: { $detail }
error-config-syntax = o arquivo de configuração { $path } não é um documento TOML válido. Corrija ou remova o arquivo.
error-config-write = não é possível gravar o arquivo de configuração { $path }: { $detail }
error-no-config-dir = não é possível determinar o diretório de configuração. Defina LPTR_CONFIG_DIR como um diretório.
error-no-default-point = nenhum ponto foi informado, LPTR_POINT não está definida e nenhum ponto padrão está definido. Informe um ponto ou defina um ponto padrão com `lptr point use <point>`.
error-no-path-on-network = não há caminho até o ponto pela rede { $network }. Redes com um caminho: { $available }
error-point-ambiguous = "{ $prefix }" corresponde a mais de um ponto: { $matches }. Informe mais caracteres do ID do dispositivo.
error-point-source-config = o ponto foi obtido da configuração de ponto padrão em { $path }. Execute `lptr point use <point>` para definir outro ponto padrão ou `lptr point use --clear`.
error-point-source-env = o ponto "{ $value }" veio da variável LPTR_POINT. Altere a variável ou remova sua definição.
error-point-unknown = nenhum ponto controlado por este ponto corresponde a "{ $prefix }". Execute `lptr control list` para vê-los.
error-session-on-other-network = a sessão com o ponto usa a rede { $network } e tem um fluxo aberto. Encerre esse fluxo primeiro ou omita --network.
header-active = ATIVO
state-draining = drenando
msg-default-point-cleared = a configuração do ponto padrão { $name } ({ $short }) foi removida. Agora não há ponto padrão definido.
msg-default-point-none = nenhum ponto padrão está definido
msg-default-point-none-set = nenhum ponto padrão estava definido
msg-default-point-removed = o ponto removido era o ponto padrão. Agora não há ponto padrão definido.
msg-default-point-set = o ponto padrão agora é { $name } ({ $short })
msg-default-point-show = ponto padrão: { $name } ({ $short }), origem: { $source }
msg-default-point-show-env = ponto padrão: { $value }, origem: { $source }
msg-point-from-config = ponto: { $name } ({ $short })
msg-point-from-env = ponto: { $value } (LPTR_POINT)

# Remote files
error-file-exists = { $path } já existe
error-file-hash-mismatch = o SHA-256 de { $path } difere entre as duas pontas
error-file-io = a operação de arquivo falhou em { $path } (erro { $errno })
error-file-name-invalid = o nome não é válido no ponto de destino: { $path }
error-file-no-space = o disco está cheio (ENOSPC) em { $path }
error-file-not-a-file = { $path } não é um arquivo
error-file-not-a-folder = { $path } não é uma pasta
error-file-not-empty = a pasta { $path } não está vazia
error-file-not-found = { $path } não existe no ponto de destino
error-file-permission-denied = permissão negada: { $path }
error-file-protected-folder = o macOS protege { $path }. No ponto de destino, permita o LoopTier em Ajustes do Sistema > Privacidade e Segurança > Arquivos e Pastas
error-file-special = { $path } é uma FIFO, um dispositivo ou um soquete
error-file-target-silent = o ponto de destino não enviou nada por 10 segundos, então o comando parou
header-modified = MODIFICADO
header-size = TAMANHO
kind-file = arquivo
kind-folder = pasta
kind-link = link
kind-other = outro
label-children = Itens
label-kind = Tipo
label-mode = Modo
label-modified = Modificado
label-path = Caminho
label-size = Tamanho
label-target = Destino do link
msg-file-moved = { $from } movido para { $to }
msg-file-plan-more = e mais { $count } caminho(s)
msg-file-plan-move = moveria { $path }
msg-file-plan-remove = removeria { $path }
msg-file-progress = { $bytes } bytes, { $rate } bytes/s, { $secs } s
msg-file-removed = { $path } removido: { $count } caminho(s) no total
msg-file-rm-stopped = remoção de { $path } interrompida: { $count } caminho(s) removido(s), o resto permanece
msg-file-rm-stopped-no-count = remoção interrompida. O ponto de destino não enviou uma contagem em 5 segundos.
msg-file-tree-skipped = { $status } { $rel }: { $reason }
usage-file-json-stdout = --json não funciona com - como arquivo local. Omita --json ou informe um arquivo local.
usage-file-mv-cross-point = file mv trabalha em um só ponto. A origem e o destino indicam dois pontos.
usage-file-mv-empty-path = file mv precisa de um caminho nos dois lados. Um caminho vazio não indica nenhum arquivo. Para indicar a pasta pessoal, escreva ~.
usage-file-recursive-stdin = - (stdin) não funciona com --recursive. Informe uma pasta local.
usage-file-recursive-stdout = - (stdout) não funciona com --recursive. Informe uma pasta local.
usage-file-rm-empty-path = file rm precisa de um caminho. Um caminho vazio não indica nenhum arquivo. Para indicar a pasta pessoal, escreva ~.

# Clipboard
error-clipboard-busy = a área de transferência do ponto está ocupada; execute o comando de novo
error-clipboard-empty = a área de transferência do ponto está vazia
error-clipboard-empty-text = o texto está vazio; limpar a área de transferência não é um comando
error-clipboard-hash-mismatch = o item da área de transferência mudou no caminho e seu hash não confere; execute o comando de novo
error-clipboard-image-only = a área de transferência do ponto contém uma imagem e nenhum texto; use --image <path> para salvar a imagem
error-clipboard-image-stdout-json = --json e --image - gravam ambos na saída padrão; informe um caminho de arquivo para --image
error-clipboard-no-data-control = a sessão gráfica do ponto não dá ao serviço acesso à área de transferência; uma sessão GNOME não oferece o protocolo data-control
error-clipboard-no-display = o ponto não tem sessão gráfica, então não tem área de transferência; entre em uma sessão de desktop no ponto
error-clipboard-no-text = informe o texto, --stdin ou --file <path>
error-clipboard-not-png = a imagem não é um arquivo PNG; a área de transferência aceita apenas imagens PNG
error-clipboard-not-text = o texto não é UTF-8 válido; a área de transferência aceita apenas texto UTF-8
error-clipboard-pasteboard-denied = o macOS recusou a leitura do pasteboard; permita o serviço no ajuste "Colar de Outros Apps"
error-clipboard-text-and-input = com --stdin ou --file, informe apenas o ponto
error-clipboard-watch-image-folder = com --watch, --image aceita uma pasta, não -
msg-clipboard-progress = { $bytes } bytes, { $rate } bytes/s, { $secs } s
msg-clipboard-watch-busy = uma alteração foi ignorada: a área de transferência do ponto continuou ocupada
msg-clipboard-watch-item = seq { $seq } de { $origin }: { $type }, { $size } bytes
msg-clipboard-watch-mixed = seq { $seq } de { $origin }: texto, { $text } bytes, e imagem, { $image } bytes
msg-clipboard-watch-skipped = seq { $seq } de { $origin }: um item oculto ou transitório foi ignorado; --include-concealed o mostra

# The service commands and the watch form
error-service-older = o serviço está em execução com uma versão mais antiga que esta linha de comando. Reinicie-o após uma atualização.
header-change = ALTERAÇÃO
kind-change-added = adicionado
kind-change-updated = atualizado
kind-change-removed = removido
error-watch-lagged = o monitoramento ficou atrás das alterações do serviço. Inicie-o novamente para obter um estado atualizado.
error-terminal-list-watch-point = terminal list --watch acompanha apenas as sessões deste ponto. Execute-o sem um ponto e sem --network.
msg-terminal-holder-running = o processo que mantém as sessões deste ponto está em execução
msg-terminal-holder-absent = nenhum processo que mantém as sessões está em execução neste ponto
msg-terminal-list-empty-here = nenhuma sessão de terminal está em execução neste ponto
msg-terminal-holder-needs-restart-here = o processo que mantém as sessões deste ponto está em execução com outra versão. Reinicie esse processo para usar as sessões de terminal.
msg-terminal-list-watch-help = exibe o estado e depois cada alteração até você parar o comando. O monitoramento acompanha apenas este ponto: LPTR_POINT e o ponto padrão não se aplicam.

# -- The session holder --
msg-holder-help = reinicie ou pare o processo que mantém as sessões de um ponto.
msg-holder-restart-help = migre sem interrupção o processo que mantém as sessões de um ponto para o binário instalado. Cada sessão mantém seu shell, sua tela e seu histórico de rolagem.
msg-holder-restart-force-help = quando uma verificação falhar, pare o processo antigo e encerre suas sessões. A próxima solicitação iniciará um novo processo.
msg-holder-restart-dry-run-help = execute apenas as verificações da reinicialização e não altere nada.
msg-holder-stop-help = pare o processo que mantém as sessões de um ponto e encerre cada sessão de terminal e sessão de agente dele.
msg-holder-stop-force-help = encerre as sessões abertas com o processo que as mantém.
msg-holder-stop-dry-run-help = liste as sessões que a parada encerrará e não pare nada.
msg-holder-restarted =
    { $count ->
        [one] o processo que mantém as sessões migrou sem interrupção de { $before } para { $after } com { $count } sessão em { $millis } ms
       *[other] o processo que mantém as sessões migrou sem interrupção de { $before } para { $after } com { $count } sessões em { $millis } ms
    }
msg-holder-restart-forced =
    { $count ->
        [one] a verificação falhou, então o processo antigo parou e { $count } sessão terminou; um novo processo atende o ponto
       *[other] a verificação falhou, então o processo antigo parou e { $count } sessões terminaram; um novo processo atende o ponto
    }
msg-holder-none = nenhum processo que mantém as sessões está em execução no ponto
msg-holder-stopped =
    { $count ->
        [one] o processo que mantém as sessões parou, e { $count } sessão terminou
       *[other] o processo que mantém as sessões parou, e { $count } sessões terminaram
    }
msg-holder-stop-dry-run =
    { $count ->
        [0] a parada não encerra nenhuma sessão
        [one] a parada encerra { $count } sessão:
       *[other] a parada encerra { $count } sessões:
    }
msg-holder-session = { $name } (${ $id }), { $kind }
msg-holder-session-terminal = uma sessão de terminal
msg-holder-session-agent = uma sessão de agente
msg-holder-restart-dry-run =
    { $count ->
        [one] a verificação passou: { $count } sessão permanecerá quando o processo que mantém as sessões migrar de { $before } para { $after }
       *[other] a verificação passou: { $count } sessões permanecerão quando o processo que mantém as sessões migrar de { $before } para { $after }
    }
msg-holder-restart-dry-run-failed =
    { $count ->
        [0] a verificação falhou; holder restart --force não encerraria nenhuma sessão
        [one] a verificação falhou; holder restart --force encerraria { $count } sessão:
       *[other] a verificação falhou; holder restart --force encerraria { $count } sessões:
    }
msg-holder-old-runs = o processo antigo que mantém as sessões ainda está em execução com cada sessão. Para encerrar as sessões e iniciar um novo processo, execute: lptr holder restart --force
warn-install-holder-socket-kept = aviso: a unidade de soquete do processo que mantém as sessões conserva seu texto antigo porque o processo está em execução; as sessões permanecem. O novo texto será aplicado em uma instalação após o processo terminar. Para encerrar o processo e suas sessões agora, execute: lptr service install --force
warn-install-holder-check = aviso: o processo que mantém as sessões conserva a compilação anterior porque sua verificação falhou; as sessões permanecem. Para encerrá-las e iniciar a nova compilação, execute: lptr holder restart --force
error-restart-unsupported = o processo que mantém as sessões do ponto executa uma versão que não pode reiniciar sem interrupção
error-state-version = o novo binário não pode ler o estado salvo do processo que mantém as sessões em execução
error-restart-failed = a reinicialização do processo que mantém as sessões falhou antes que o novo binário iniciasse. O log desse processo no ponto informa a etapa.
error-restart-running = outra reinicialização do processo que mantém as sessões está em execução. Tente novamente quando ela terminar.
error-restart-input-stalled = um programa em uma sessão não leu nenhuma entrada por 5 segundos, portanto o processo que mantém as sessões não reiniciou
error-sessions-open = há sessões abertas no processo que mantém as sessões, e a parada vai encerrá-las. Liste-as com --dry-run ou encerre-as com --force.
error-service-holder-lock = o processo que mantém as sessões deste ponto continua em execução 5 segundos após a parada do serviço. Encerre o processo e execute o comando novamente.
error-service-socket-path = o caminho do soquete do processo que mantém as sessões, { $path }, tem mais de 107 bytes. Use um diretório de dados mais curto.

# -- The agent commands --
msg-agent-help = registre os agentes de programação de um ponto e consulte o estado deles.
msg-agent-list-help = liste os agentes de um ponto e sua disponibilidade.
msg-agent-show-help = mostre um agente de um ponto com seus campos e sua disponibilidade.
msg-agent-add-help = adicione um agente ao registro de um ponto.
msg-agent-set-help = altere os campos de um agente de um ponto. O ID e o tipo nunca mudam.
msg-agent-remove-help = remova um agente do registro de um ponto.
msg-agent-point-help = o ponto (prefixo ou ID completo do dispositivo). Sem este valor, o comando usa LPTR_POINT, o ponto padrão ou este ponto.
msg-agent-id-help = o ID do agente: de 1 a 64 letras minúsculas, dígitos e hifens, sem hifens no início ou no fim.
msg-agent-type-help = o tipo de agente: codex, claude, pi, opencode ou custom.
msg-agent-name-help = o nome de exibição: de 1 a 64 caracteres. Dois agentes de um ponto nunca compartilham um nome, sem diferenciar maiúsculas de minúsculas.
msg-agent-exec-help = o caminho absoluto do executável. Um agente do tipo custom precisa dele.
msg-agent-arg-help = um argumento de inicialização. Repita a opção para cada argumento, na ordem.
msg-agent-env-help = uma variável de ambiente da inicialização, no formato KEY=VALUE. Repita a opção para cada variável.
msg-agent-no-args-help = remova todos os argumentos de inicialização.
msg-agent-no-env-help = remova todas as variáveis de ambiente.
msg-agent-json-help = exiba a saída como JSON.
msg-agent-network-help = abra a sessão apenas por esta rede: local ou o nome de um perfil de rede.
msg-agent-codex-home-help = a pasta inicial do Codex (tipo codex).
msg-agent-profile-help = o perfil do Codex (tipo codex).
msg-agent-config-dir-help = a pasta de configuração do Claude Code (tipo claude).
msg-agent-permission-mode-help = o modo de permissão do Claude Code: default, acceptEdits, plan, auto ou dontAsk (tipo claude).
msg-agent-agent-dir-help = a pasta do agente Pi (tipo pi).
msg-agent-session-dir-help = a pasta de sessões do Pi (tipo pi).
msg-agent-provider-help = o provedor do Pi (tipo pi).
msg-agent-pi-model-help = o padrão do modelo do Pi, com no máximo 256 bytes. Um provedor precisa dele (tipo pi).
msg-agent-thinking-help = o nível de raciocínio do Pi: default, off, minimal, low, medium, high, xhigh ou max (tipo pi).
msg-agent-config-file-help = o arquivo de configuração do OpenCode (tipo opencode).
msg-agent-added = adicionado "{ $id }" ({ $type }, { $state })
msg-agent-changed = campos alterados: { $fields }
msg-agent-removed = removido "{ $id }"
msg-agent-none = nenhum agente está registrado neste ponto; adicione um com: lptr agent add
header-agent = AGENTE
header-agent-name = NOME
header-availability = DISPONIBILIDADE
header-version = VERSÃO
label-agent-id = ID do agente
label-executable = Executável
label-agent-codex-home = Pasta inicial do Codex
label-agent-profile = Perfil
label-agent-config-dir = Pasta de configuração
label-agent-permission-mode = Modo de permissão
label-agent-agent-dir = Pasta do agente
label-agent-session-dir = Pasta de sessões
label-agent-provider = Provedor
label-agent-pi-model = Modelo
label-agent-thinking = Raciocínio
label-agent-config-file = Arquivo de configuração
label-arguments = Argumentos
label-environment = Ambiente
label-availability = Disponibilidade
error-agent-duplicate = um agente com o ID "{ $id }" já existe neste ponto
error-agent-duplicate-name = um agente chamado "{ $name }" já existe neste ponto; dois agentes nunca compartilham um nome, sem diferenciar maiúsculas de minúsculas
error-agent-unknown = nenhum agente tem o ID "{ $id }"; os IDs conhecidos são: { $known }
error-agent-busy = o agente "{ $id }" tem sessões em execução: { $sessions }; pare-as primeiro
error-agent-unknown-type = o tipo de agente "{ $type }" é desconhecido para o ponto; atualize o lptr nesse ponto
error-agent-invalid-params = um parâmetro do agente viola sua regra: { $detail }
error-agent-registry-invalid = o registro de agentes não pode ser interpretado: { $detail }; corrija o arquivo ou mova-o
usage-agent-id = o ID de agente "{ $id }" é inválido; use de 1 a 64 letras minúsculas, dígitos e hifens, sem hifens no início ou no fim
usage-agent-custom-exec = um agente do tipo custom precisa de --exec <path>
usage-agent-exec-absolute = o caminho "{ $path }" de --exec não é absoluto; informe o caminho completo
usage-agent-foreign-field = o tipo { $type } não aceita --{ $flag }; seus campos são: { $flags }
usage-agent-select = "{ $value }" não é um valor de --{ $flag }; use um destes valores: { $values }
usage-agent-env-form = "{ $value }" não está no formato KEY=VALUE; KEY começa com uma letra ou "_" e contém apenas letras, dígitos e "_"
usage-agent-env-repeat = a chave de ambiente { $key } foi informada duas vezes
usage-agent-set-no-field = agent set precisa de pelo menos um campo para alterar
usage-agent-pi-model-needed = um provedor do Pi precisa de um modelo; informe --pi-model <pattern>
usage-agent-size = a entrada do agente não cabe no corpo de um quadro transmitido; use menos argumentos e valores de ambiente ou use valores mais curtos

# -- Agent sessions --
msg-agent-session-help = inicie, conecte, liste e pare as sessões de agente de um ponto.
msg-agent-session-new-help = inicie uma sessão de agente em um diretório de um ponto e conecte-se a ela.
msg-agent-session-attach-help = conecte-se a uma sessão de agente de um ponto. Uma sessão no estado ended reinicia com a forma de retomada do seu tipo.
msg-agent-session-list-help = liste as sessões de agente de um ponto.
msg-agent-session-show-help = mostre uma sessão de agente de um ponto com seu processo e seus clientes.
msg-agent-session-send-help = grave um prompt na entrada de uma sessão de agente e envie Enter.
msg-agent-session-interrupt-help = envie a tecla de interrupção do tipo de agente para uma sessão de agente.
msg-agent-session-stop-help = pare uma sessão de agente de um ponto e remova seu registro.
msg-agent-session-agent-help = o ID do agente.
msg-agent-session-cwd-help = o diretório absoluto da sessão no ponto.
msg-agent-session-branch-help = a ramificação existente na qual executar checkout antes da inicialização.
msg-agent-session-name-help = o nome da sessão: de 1 a 64 caracteres, sem ':', '.', caractere de controle ou '-' ou '$' no início.
msg-agent-session-detached-help = inicie a sessão e retorne imediatamente, sem se conectar.
msg-agent-session-selector-help = a sessão: seu nome, ou '$' e seu ID entre aspas do interpretador de comandos.
msg-agent-session-attach-selector-help = a sessão: seu nome, '$' e seu ID, ou '@' e um ID de sessão nativo com --agent.
msg-agent-session-all-help = adicione as sessões no estado saved dos armazenamentos de agentes no ponto.
msg-agent-session-detach-keys-help = a sequência de teclas de desconexão no formato docker ou none.
msg-agent-session-prompt-help = um prompt com quebra de linha é enviado no modo de colagem. Escreva um prompt que começa com '-' depois de '--', como em: lptr agent session send task-1 -- "-v is a flag".
msg-agent-session-stdin-help = leia o prompt completo da entrada padrão e envie-o no modo de colagem.
msg-agent-session-list-agent-help = mantenha apenas as sessões deste agente.
msg-file-agent-help = inicie uma sessão de agente em uma pasta de um ponto. Um caminho ausente ou um arquivo causa uma falha antes que uma sessão exista.
msg-file-agent-directory-help = a pasta no ponto: [<point>:]<directory>. Um link para uma pasta é seguido.
header-branch = RAMIFICAÇÃO
header-native = NATIVO
state-ended = ended
state-saved = saved
label-agent = Agente
label-branch = Ramificação
label-duration = Duração
label-holder-session = Sessão do processo que mantém as sessões
label-native-id = ID nativo
msg-agent-session-started = { $name }
msg-agent-session-sent =
    { $bytes ->
        [one] enviado { $bytes } byte
        [many] enviados { $bytes } bytes
       *[other] enviados { $bytes } bytes
    }
msg-agent-session-interrupted = tecla de interrupção enviada
msg-agent-session-stopped-signal = o agente terminou com o sinal { $signal }
msg-agent-session-stopped-code = o agente terminou por conta própria com o código { $code }
msg-agent-session-stopped-running = a sessão foi fechada, e o agente ainda está em execução como o processo { $pid }
msg-agent-session-stopped-ended = o registro da sessão no estado ended foi removido
msg-agent-session-resumed = a sessão { $name } reiniciou com a forma de retomada do seu tipo
msg-agent-attach-hint = conectado à sessão de agente { $name }. Pressione { $keys } para desconectar.
msg-agent-attach-hint-off = conectado à sessão de agente { $name }. A tecla de desconexão está desativada.
msg-agent-session-detached = desconectado da sessão de agente { $name }
msg-agent-session-ended-code = a sessão de agente terminou: seu agente saiu com o código { $code }
msg-agent-session-ended-signal = a sessão de agente terminou: seu agente terminou com o sinal { $signal }
msg-agent-session-ended-early = o agente da sessão { $name } terminou antes da conexão; consulte o status de saída com: lptr agent session show { $args }
msg-agent-session-ended-early-resume = o agente da sessão { $name } terminou antes da conexão; consulte o status de saída com: lptr agent session show { $args }; inicie-o novamente com: lptr agent session attach { $args }
msg-agent-session-closed = a sessão de agente { $name } foi parada
msg-agent-session-list-empty = não existe uma sessão de agente no ponto de destino; inicie uma com: lptr agent session new
msg-agent-session-list-empty-here = não existe uma sessão de agente neste ponto; inicie uma com: lptr agent session new
msg-agent-holder-needs-restart = o processo que mantém as sessões no ponto de destino está em execução com outra versão. Reinicie esse processo para usar as sessões de agente.
msg-agent-holder-needs-restart-here = o processo que mantém as sessões deste ponto está em execução com outra versão. Reinicie esse processo para usar as sessões de agente.
msg-agent-store-warning = não foi possível ler as sessões do agente { $agent } no estado saved: { $detail }
msg-agent-saved-left-out =
    { $count ->
        [one] a lista deixa de fora { $count } sessão antiga no estado saved do agente { $agent }; conecte-se a ela com: lptr agent session attach '@<native-id>' --agent { $agent }
        [many] a lista deixa de fora { $count } sessões antigas no estado saved do agente { $agent }; conecte-se a uma delas com: lptr agent session attach '@<native-id>' --agent { $agent }
       *[other] a lista deixa de fora { $count } sessões antigas no estado saved do agente { $agent }; conecte-se a uma delas com: lptr agent session attach '@<native-id>' --agent { $agent }
    }
error-agent-unavailable = o executável do agente não funciona: { $detail }; verifique-o com: lptr agent show
error-agent-not-a-terminal = este comando requer um terminal na entrada e na saída. Use `agent session new -d` para iniciar uma sessão sem terminal.
error-agent-holder-version = o processo que mantém as sessões no ponto de destino está em execução com uma versão sem sessões de agente. Reinicie esse processo para iniciar uma sessão de agente.
error-agent-holder-lost = o processo que mantém as sessões no ponto de destino terminou, e suas sessões de agente terminaram com ele; reinicie uma sessão no estado ended com: lptr agent session attach
error-agent-input-stalled = o agente não recebeu entradas por 5 segundos; a entrada anterior permanece no agente
error-agent-session-ended = o agente desta sessão terminou; reinicie-o com: lptr agent session attach
error-agent-no-resume-form = um agente do tipo custom não tem uma forma de retomada, então sua sessão não pode reiniciar; inicie uma nova com: lptr agent session new
error-agent-native-id-unknown = o ID de sessão nativo desta sessão é desconhecido, então ela não pode reiniciar; inicie uma nova com: lptr agent session new
error-agent-not-a-git-tree = o diretório da sessão não é uma árvore de trabalho do git, então --branch não se aplica
error-agent-tree-dirty = o diretório da sessão tem alterações em arquivos rastreados; execute commit ou stash antes de --branch
error-agent-branch-not-found = a ramificação não existe; as ramificações são: { $detail }
error-agent-checkout-failed = git checkout falhou: { $detail }
error-agent-checkout-timeout = git checkout ultrapassou seu limite de 60 segundos, e o serviço o interrompeu. O diretório da sessão pode estar entre duas ramificações; verifique-o com: git status
error-agent-branch-name = um nome de ramificação que começa com '-' não é aceito
error-agent-git-unavailable = git não está no caminho de busca do serviço no ponto de destino
error-agent-session-not-found = não existe uma sessão de agente com esse nome ou ID no ponto de destino. Para um ID, coloque '$' e o ID entre aspas do interpretador de comandos, como em '$3fa9c01b'.
error-agent-name-in-use = uma sessão com esse nome já existe no ponto de destino; as sessões de agente e de terminal compartilham um espaço de nomes
usage-agent-session-cwd-absolute = o caminho "{ $path }" de --cwd não é absoluto; informe o caminho completo no ponto
usage-agent-session-native-agent = uma sessão no formato @<native-id> precisa de --agent <agent>
usage-agent-session-watch-point = agent session list --watch acompanha apenas as sessões deste ponto. Execute-o sem um ponto e sem --network.
usage-agent-session-watch-all = agent session list --watch não acompanha as sessões no estado saved dos armazenamentos de agentes. Execute-o sem --all.
usage-agent-session-prompt-both = informe o prompt como argumento ou com --stdin, não das duas formas
usage-agent-session-prompt-none = informe o prompt como argumento ou com --stdin
usage-agent-session-prompt-too-large = o prompt contém { $bytes } bytes; o limite é 1000000 bytes
service-unit-written = arquivo de unidade gravado: { $path }
service-unit-rewritten = arquivo de unidade regravado: { $path }; o serviço reinicia no novo caminho
service-plist-rewritten = plist regravado: { $path }; o serviço reinicia no novo caminho
service-linger-refused = aviso: o host recusou o modo linger; o serviço para no encerramento da última sessão até que este comando seja executado: loginctl enable-linger { $user }
service-uninstalled = arquivo de unidade removido: { $path }; o diretório de dados permanece
service-manager-started = { $name } habilitado e iniciado
service-manager-stopped = { $name } parado e desabilitado; permanece inativo após uma reinicialização
service-manager-restarted = { $name } reiniciado
service-manager-line = gerenciador de serviços: { $kind }, { $fields }
service-manager-unknown = gerenciador de serviços: desconhecido ({ $reason })
service-manager-not-installed = não instalado
service-manager-installed = instalado
service-manager-enabled = habilitado
service-manager-disabled = desabilitado
service-manager-pid = pid { $pid }
service-manager-restarts = reinicializações { $count }
service-manager-last-exit = último código de saída { $code }
service-manager-last-signal = último sinal de saída { $signal }
service-binary-line = binário: { $path }, versão no disco { $disk }, em execução { $running }
service-binary-missing-line = binary: { $path } não existe, em execução { $running }
service-value-unknown = desconhecido
service-holder-line = holder: { $build }
msg-service-upgrade-help = Mude o serviço instalado e o processo que mantém suas sessões para a compilação no caminho indicado pela unidade. Todas as sessões continuam ativas.
msg-service-upgrade-json-help = Imprima o resultado como JSON.
msg-service-upgrade-not-installed = nenhum serviço está instalado; nada mudou. Para instalar o serviço, execute: lptr service install
msg-service-upgrade-outside-manager = um serviço está em execução fora do gerenciador de serviços; nenhum segundo serviço é iniciado e nada mudou
msg-service-upgrade-other-binary = a unidade indica { $path }, que não é este programa; nada mudou
msg-service-upgrade-current = a compilação { $build } já é a atual; nada mudou
msg-service-upgraded =
    { $count ->
        [one] o serviço passou de { $before } para { $after }; { $count } sessão continua ativa
        [many] o serviço passou de { $before } para { $after }; { $count } sessões continuam ativas
       *[other] o serviço passou de { $before } para { $after }; { $count } sessões continuam ativas
    }
error-service-socket-not-started = { $error }; a inicialização de lptr-holder.socket após sua parada também falhou: { $start }
error-service-upgrade-count-unknown = o número de sessões é desconhecido: { $cause }
error-service-upgrade-sessions-open =
    { $count ->
        [one] { $count } sessão está aberta neste ponto e esta atualização vai encerrá-la; nada mudou
        [many] { $count } sessões estão abertas neste ponto e esta atualização vai encerrá-las; nada mudou
       *[other] { $count } sessões estão abertas neste ponto e esta atualização vai encerrá-las; nada mudou
    }
service-count-doubt-other-process = um processo diferente do processo principal da unidade respondeu
service-count-doubt-no-credential = o sistema não indicou nenhum processo para a conexão com o serviço
service-count-doubt-no-answer = o serviço não deu nenhuma resposta utilizável
service-count-doubt-holder-lock = um processo que mantém as sessões está em execução e nenhum serviço responde
service-count-doubt-holder-state = o serviço não consegue listar as sessões do processo que as mantém
msg-completions-help = Imprima o script de preenchimento automático de um shell. A tecla Tab passa a completar os comandos, subcomandos e opções do lptr.
msg-completions-shell-help = O shell do script.
msg-service-other-build-notice = notice: o serviço usa a compilação { $service }, e este lptr usa a compilação { $client }. Para mudar o serviço para esta compilação, execute: lptr service upgrade
service-manual-setup = { $reason }; o texto do arquivo de unidade aparece abaixo para uma configuração manual
error-service-no-runtime-dir = XDG_RUNTIME_DIR não está definida; nenhum gerenciador de serviços do usuário está acessível nesta sessão
error-service-no-user-manager = não existe um gerenciador de usuário systemd neste host ({ $condition })
service-condition-no-systemctl = systemctl não está no PATH
service-condition-manager-state = systemctl --user is-system-running respondeu "{ $state }"
error-service-foreground = um serviço está em execução fora do gerenciador de serviços; pare esse serviço primeiro e execute o comando novamente
error-service-not-installed = o serviço não está instalado; execute: lptr service install
error-service-manager-failed = { $tool } encerrou com o código { $code }
error-service-manager-failed-detail = { $tool } encerrou com o código { $code }: { $detail }
error-service-manager-unsupported = o gerenciador de serviços desta plataforma ainda não é compatível; execute: lptr service run
error-service-bootout-past-bound = launchd ainda mantém o agente { $secs } segundos após launchctl bootout; launchd informa { $state }
error-service-start-silent = o serviço não respondeu em { $secs } segundos após o início; o gerenciador de serviços informa { $state }; consulte: lptr service status
error-service-sessions-open =
    { $count ->
        [one] uma sessão está aberta neste ponto e este comando vai encerrá-la; execute-o novamente com --force
       *[other] { $count } sessões estão abertas neste ponto e este comando vai encerrá-las; execute-o novamente com --force
    }
service-force-help = encerre as sessões abertas deste ponto (Linux).
service-force-help-reinstall = encerre as sessões abertas deste ponto quando a instalação terminar o processo que mantém as sessões (Linux).
service-help-example = exemplo: { $command }.
service-run-about = inicie o serviço em primeiro plano.
service-run-log-level-help = o nível de log desta execução: info, debug ou trace. RUST_LOG o substitui; a chave log_level de service.toml é o padrão.
service-run-log-level-unknown = nível de log desconhecido "{ $value }"; use info, debug ou trace
service-logs-about = leia o log do serviço no log do sistema.
service-logs-lines-help = mostre as últimas N linhas (padrão: 100).
service-logs-follow-help = continue lendo as novas linhas.
service-logs-since-help = mostre as linhas após uma duração (10m, 2h, 1d) ou um carimbo de data e hora (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS).
service-logs-since-invalid = "{ $value }" não é uma duração (<N>m, <N>h, <N>d) nem um carimbo de data e hora (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS)
service-logs-json-help = exiba um objeto JSON por linha.
error-service-sessions-unknown = a quantidade de sessões é desconhecida: o serviço não informou a quantidade em { $secs } segundos, ou um processo que mantém as sessões está em execução sem o serviço; este comando pode encerrar sessões abertas; execute-o novamente com --force
error-service-no-home = HOME não está definida; a pasta da unidade é desconhecida
error-service-io-run-tool = não foi possível executar { $tool }: { $error }
error-service-io-binary-path = não foi possível ler o caminho do binário em execução: { $error }
error-service-io-create-folder = não foi possível criar { $path }: { $error }
error-service-io-write-file = não foi possível gravar { $path }: { $error }
error-service-io-remove-file = não foi possível remover { $path }: { $error }
error-service-tool-missing = { $tool } não está no PATH; o log do serviço é lido por essa ferramenta
error-service-busy = o serviço não aceitou a conexão. Reinicie-o com: lptr service run

# The management of an EasyTier network
usage-network-duplicate-peer = a URL do peer { $url } aparece duas vezes
error-network-type-exists = este ponto já tem uma rede do tipo { $type }. Um ponto pode ter apenas uma rede desse tipo.
error-network-type-unsupported = a rede { $name } é uma rede Tailcat e não permite estabelecer um vínculo. Crie o vínculo entre os pontos por Local, Tailscale ou EasyTier.
usage-network-relay = o valor de retransmissão "{ $value }" não é "public" nem um nome DNS
msg-network-add-tailcat-help = adicione uma rede Tailcat. Ela não precisa de uma conta nem de um servidor de controle.
msg-network-add-relay-help = a fonte de retransmissão: "public" para os servidores de retransmissão gratuitos da Tailscale, ou o nome DNS do seu servidor de retransmissão. O padrão é "public".
msg-network-tailcat-notice =
    notice: esta rede usa os servidores de retransmissão gratuitos da Tailscale (tailcat.dev).
      Eles limitam a taxa de dados e não garantem disponibilidade. A Tailscale pode encerrar o acesso a qualquer momento.
      Um servidor de retransmissão vê as chaves do túnel, os endereços de rede e os horários de transmissão dos seus pontos.
      Ele não pode ler seus dados: o LoopTier criptografa todos os dados de ponta a ponta.
      Um servidor de retransmissão próprio: lptr network set <name> --relay <host>
label-cause = Causa
label-tunnel-address = Endereço do túnel
label-relay = Retransmissão
label-relay-region = Região de retransmissão
msg-network-state = "{ $name }": { $state }
msg-network-restarted = rede "{ $name }" reiniciada ({ $state })
msg-network-sessions-closed = sessões encerradas: { $count }
error-network-stopped = a rede "{ $name }" está no estado stopped. Para iniciá-la, execute `lptr network up { $name }`.
msg-network-up-help = inicie a instância de um perfil de rede no estado stopped.
msg-network-down-help = pare a instância de um perfil de rede e mantenha-a no estado stopped. As sessões pela rede terminam.
msg-network-reconnect-help = reinicie a instância de um perfil de rede. As sessões pela rede terminam.
msg-network-add-peer-help = uma URL de peer para conexão. Repita a opção para adicionar mais peers. Sem um peer, o perfil é o primeiro nó da rede.
msg-network-set-help = altere os campos de um perfil de rede. Uma instância em execução reinicia, e suas sessões terminam.
msg-network-set-name-help = o novo nome de exibição do perfil.
msg-network-set-secret-help = leia o novo segredo da rede na entrada padrão.
msg-network-set-peer-help = uma URL de peer da nova lista. Repita a opção para adicionar mais peers. A lista substitui a lista armazenada.
msg-network-set-address-help = o novo endereço virtual: "auto" ou um CIDR.
msg-network-remove-help = remova um perfil de rede com sua instância, sua pasta de estado e seus registros de rota. As sessões pela rede terminam.
usage-network-set-no-field = network set precisa de pelo menos um campo: --name, --secret-stdin, --peer, --address ou --hostname
msg-network-changed = alterados: { $fields }
msg-network-peer-url = Peer: { $url }
msg-network-peer-status = Peer: { $url } ({ $status })
msg-network-peer-cause = Peer: { $url } ({ $status }: { $cause })
label-enabled = Habilitado
header-path = CAMINHO

# The login and the management of a Tailscale network
label-login-url = URL de login
label-control = Controle
label-health = Integridade
label-control-server = Servidor de controle
msg-network-login-help = faça o login do nó em uma rede Tailscale. O comando exibe a URL de login e aguarda o nó ingressar na rede.
msg-network-logout-help = faça logout do nó de uma rede Tailscale. O servidor de controle expira a chave do nó. As sessões pela rede terminam.
msg-network-login-key-help = leia uma chave de autenticação na entrada padrão. O nó ingressa na rede sem um navegador.
msg-network-login-timeout-help = o tempo máximo de espera em segundos. O padrão é 0: sem limite. O login continua em andamento após o limite.
msg-network-login-url = Faça login em: { $url }
msg-network-login-state = "{ $name }": { $state }
msg-network-login-done = a rede "{ $name }" está no estado joined ({ $state }): { $ips }
msg-network-login-joined = a rede "{ $name }" já está no estado joined; nada foi alterado. Para fazer login novamente, execute `lptr network logout { $name }` e depois `lptr network login { $name }`.
msg-network-login-hint = execute `lptr network login { $name }` para fazer login.
msg-network-logout-done = logout da rede "{ $name }" concluído ({ $state })
msg-network-logout-key-stays = a máquina { $hostname } permanece no servidor de controle com uma chave válida. Um administrador pode removê-la nesse servidor.
msg-network-identity-changed = a identidade do nó mudou: o servidor de controle contém uma nova máquina; a máquina antiga permanece expirada até que um administrador a remova
error-login-failed = falha no login: { $detail }
error-login-timeout = o login não terminou em { $secs } segundos. O login continua em andamento. Execute `lptr network show { $name }` para consultar a URL de login.
error-logout-failed = falha no logout: { $detail }. A chave do nó permanece válida no servidor de controle.
error-needs-auth = a rede "{ $name }" está no estado { $state }. Execute `lptr network login { $name }` para fazer login.
error-control-server-change = o servidor de controle de uma rede não pode ser alterado. Execute `lptr network logout` e depois `lptr network login`, ou execute `lptr network remove` e depois `lptr network add`.
msg-network-set-hostname-help = o novo nome do host de um nó Tailscale. O nó aplica a alteração imediatamente, e suas sessões continuam.
msg-network-set-relay-help = a nova fonte de retransmissão de uma rede Tailcat: "public" para os servidores de retransmissão gratuitos da Tailscale, ou o nome DNS do seu servidor de retransmissão. O servidor do túnel reinicia.
msg-network-relay-changed =
    warning: o token desta rede mudou. Um ponto que tenha apenas o token antigo não tem caminho Tailcat.
      Cada ponto vinculado precisa da mesma fonte de retransmissão. Até lá, cada ponto recusa a oferta do outro com a causa "relay_differs".
error-join-failed-relay-saved =
    falha ao ingressar: { $detail }. A nova fonte de retransmissão está salva e será usada na próxima inicialização.
    { msg-network-relay-changed }
