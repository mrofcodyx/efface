# efface

Kit de OPSEC e anti-forense para Linux. Um binário estático, quatro verbos,
somente a biblioteca padrão do Go.

`survey` lê. `clean` apaga. `stomp` recua datas. `quiet` para de gravar.

[English](README.md) · [todas as flags e caminhos](docs/USAGE.md) · [transcrição dos testes](docs/TESTS.md)

* * *

## I. O QUE É

Depois de um engajamento autorizado o host Linux guarda três tipos de memória:
quem entrou e de onde (wtmp, btmp, utmp, lastlog, auth/audit/syslog), o que a
conta digitou (arquivos de histórico) e o que ficou para trás (datas, arquivos
temporários, `~/.ssh/known_hosts`, journal do systemd). O `efface` cobre tudo
numa CLI só, com uma ideia:

    seletor    de quem são os rastros   --user  --host (exato ou glob)  --since  --all
    módulo     quais rastros            --history --known-hosts --logins --logs
                                        --journal --tmp --paths
    dry-run    -n                       mostra o plano, não move um byte

Arquivos são reescritos *no lugar* (truncate + escrita), nunca renomeados: o
daemon que mantém o fd continua gravando no mesmo inode, dono e modo ficam, e
não sobra `.old`.

* * *

## II. BUILD

    go build -trimpath -ldflags "-s -w -X main.version=0.2.0" -o efface .

    make build          # plataforma local
    make static         # dist/efface-linux-amd64 + -arm64, CGO off
    make test           # testes unitários
    make integration    # 66 checagens numa árvore sintética (fixture em python3)

Go 1.22 ou mais novo. Nenhum módulo de terceiros.

* * *

## III. OS QUATRO VERBOS

    efface survey --user root --host '10.10.*'
        Inventário somente leitura: registros de login por arquivo com o último
        casamento, slots do lastlog, históricos, logs de texto, known_hosts,
        journal, tmp, opções de montagem. --json para ferramentas,
        --all-users para todas as contas do passwd.

    efface clean --user root --host '10.10.*'
        Apaga pelo seletor. Sem flag de módulo roda o trio padrão
        --history --logins --logs. Com -n a árvore fica idêntica byte a byte.

    efface stomp --ref /etc/hostname /tmp/payload /tmp/.cache
        Copia atime/mtime de um arquivo de referência, ou define --at TIME
        (-30m, -2h, -7d, now, 'AAAA-MM-DD HH:MM:SS'). -r recursivo, --follow
        segue symlink, --mtime-only / --atime-only, --jitter 30m espalha cada
        arquivo por um deslocamento aleatório.

    efface quiet
        Imprime comandos de shell que impedem a gravação do histórico:
        eval "$(efface quiet)". --install grava /etc/profile.d/00-shell-quiet.sh
        para logins futuros, --remove tira.

Flags, comportamento dos módulos e cada caminho tocado: [docs/USAGE.md](docs/USAGE.md).

* * *

## IV. SELETORES

    user=    nome ou uid no passwd nos registros; identificador com fronteira
             de palavra em linhas de texto ('/' conta como caractere de
             palavra, então /root/.bashrc não casa com o usuário root)
    host=    exato ou glob; registro só casa quando o glob cobre o host
             inteiro (10.10.* não casa com x10.10.1.5); linha de texto casa em
             qualquer posição; host exato nunca casa por substring
    since=   registros a partir de T; linha de texto precisa de timestamp: BSD
             syslog, ISO/RFC3339 (o fuso é respeitado) ou o
             audit(epoch:seq) do auditd
    --all    ignora os três

Campos se somam com E, valores dentro do campo com OU. Entradas hasheadas do
known_hosts (`|1|salt|hmac`) só casam com host exato; glob não lê hash.

* * *

## V. LIMITES

Declarados, não escondidos. Texto completo em [docs/USAGE.md](docs/USAGE.md#limits).

    ctime não volta atrás - qualquer escrita, stomp incluso, joga para agora.
    Sobrescrita é o melhor esforço: journaling, wear levelling de SSD,
    snapshots CoW e backups guardam cópias. --passes N passa N vezes; nada
    vence um snapshot.
    Reescrever no lugar mantém o inode: quem anotou tamanho ou checksum antigo
    percebe a mudança.
    Remover o journal num host vivo para o journald por um instante; entradas
    já enviadas a um coletor remoto não voltam.
    Layouts do utmpx (384 B) e lastlog (292 B) são glibc x86_64/aarch64
    little-endian; registro parcial no fim é preservado intacto.
    --tmp nunca apaga diretórios.

* * *

## VI. TESTES

    go test ./...              13 testes unitários
    bash test/integration.sh   66 checagens numa árvore fixture via --root

Execução registrada: [docs/TESTS.md](docs/TESTS.md). Use sempre `--root DIR`
ou uma VM, nunca o host em que você está.

* * *

## VII. LAYOUT

    main.go        CLI, uso, flags globais
    sysfs.go       mapeamento de caminhos, passwd, tempos, match de ident/glob
    selector.go    semântica do seletor (user / host / since / all)
    logins.go      codecs utmpx + lastlog, filtro no lugar, zerar slots
    logs.go        varredura e reescrita de logs de texto no lugar
    history.go     inventário de históricos por usuário, wipe ou truncate
    knownhosts.go  limpeza de ~/.ssh/known_hosts, entradas planas e hasheadas
    shred.go       sobrescrita + truncate + unlink
    journal.go     coleta e remoção do journal do systemd
    stomp.go       utimensat(2) via syscall crua, recursivo, jitter
    quiet.go       snippet de shell e drop-in em profile.d
    survey.go      inventário somente leitura, texto e JSON
    clean.go       orquestração dos módulos
    test/          fixture gen.py + asserções em integration.sh
    docs/          USAGE.md (referência), TESTS.md (execução capturada)

* * *

## VIII. CRÉDITOS

O espaço é público: Aegrah/PANIX, d4rk007/RedGhost, PaulNorman01/Forensia (lado
Windows) e a literatura de pós-exploração em Linux sobre utmp e lastlog
orientaram a cobertura. O código é Go original, nada copiado. Licença MIT.
