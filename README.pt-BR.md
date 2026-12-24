# efface

Kit de OPSEC e anti-forense para Linux. Um binário estático, quatro verbos,
somente a biblioteca padrão do Go.

`survey` lê. `clean` apaga. `stomp` recua datas. `quiet` para de gravar.

[English](README.md)

* * *

## I. O QUE É

Depois de um engajamento autorizado o host Linux guarda três tipos de memória:
contabilidade de login (wtmp, btmp, utmp, lastlog), logs de texto (auth, audit,
syslog) e resíduos por usuário (históricos, temporários, `~/.ssh/known_hosts`).
O `efface` cobre tudo numa CLI só, com uma regra:

    seletor    de quem são os rastros   --user  --host (exato ou glob)  --since  --all
    módulo     quais rastros            --history --known-hosts --logins --logs
                                        --journal --tmp --paths
    dry-run    -n                       mostra o plano, não move um byte

Arquivos são reescritos *no lugar* (truncate + escrita), nunca renomeados: o
daemon que mantém o fd continua gravando no mesmo inode, dono e modo ficam, e
não sobra `.old`.

* * *

## II. INSTALL

Um comando só, precisa do toolchain do Go (1.22+). Instala em `$(go env GOPATH)/bin`:

    go install github.com/mrofcodyx/efface@latest

O `efface` fica lá; adicione esse diretório ao `PATH` se ainda não estiver
(normalmente `~/go/bin`). Para fixar uma versão use `@v0.2.0`.

Ou compile da fonte:

    go build -trimpath -ldflags "-s -w -X main.version=0.2.0" -o efface .

    make build      # plataforma local
    make static     # dist/efface-linux-amd64 + -arm64, CGO off

Nenhum módulo de terceiros.

* * *

## III. OS QUATRO VERBOS

    efface survey --user root --host '10.10.*'
        Inventário somente leitura: registros de login por arquivo com o último
        casamento, slots do lastlog, históricos, logs, known_hosts, journal,
        tmp, opções de montagem. --json para ferramentas, --all-users para
        todas as contas do passwd.

    efface clean --user root --host '10.10.*'
        Apaga pelo seletor. Sem flag de módulo roda o trio padrão
        --history --logins --logs. -n mostra o plano e não toca em nada.

    efface stomp --ref /etc/hostname /tmp/payload /tmp/.cache
        Copia atime/mtime de um arquivo de referência, ou --at TIME (-30m, -2h,
        -7d, now, 'AAAA-MM-DD HH:MM:SS'). -r recursivo, --follow segue symlink,
        --mtime-only / --atime-only, --jitter 30m espalha cada arquivo.

    efface quiet
        Imprime comandos de shell que impedem a gravação do histórico:
        eval "$(efface quiet)". --install grava /etc/profile.d/00-shell-quiet.sh,
        --remove tira, --path X muda o local.

### Flags

```
globais (antes ou depois do comando)
  --root DIR      opera em DIR como raiz do sistema de arquivos (imagem offline)
  -n, --dry-run   mostra o plano, não muda nada
  -v, --verbose   lista cada item examinado
  --json          saída legível por máquina (survey)
  -V, --version   mostra a versão

seletores
  --user a,b      usuários ou uids (padrão: atual, respeita $SUDO_USER)
  --host h1,h2    hosts/IPs, globs permitidos
  --since T       só a partir de T (-30m, -2h, -7d, now, AAAA-MM-DD HH:MM:SS)
  --all           casa com tudo, ignora user/host/since

clean
  --history       apaga ou trunca históricos por usuário
  --known-hosts   remove entradas casadas de ~/.ssh/known_hosts
  --logins        filtra wtmp, btmp, utmp; zera slots do lastlog
  --logs          tira linhas casadas dos logs de texto, no lugar
  --journal       remove os arquivos do journal (para o journald em host vivo)
  --tmp           remove arquivos em /tmp /var/tmp /dev/shm por --match/--tmp-older
  --paths LIST    apaga arquivos explícitos (dirs com --recursive)
  --all-users     --history / --known-hosts: todas as contas do passwd
  --extra-log L   logs extras para --logs (globs expandidos)
  --match G       globs de nome de arquivo para --tmp, separados por vírgula
  --tmp-older D   filtro de idade para --tmp, ex. 30m, 2h, 7d
  --recursive     --paths pode descer em diretórios
  --mode M        --history: wipe (padrão) ou truncate
  --passes N      passadas de sobrescrita nos arquivos apagados (padrão 1)

stomp
  --ref FILE | --at TIME, -r/--recursive, --follow,
  --atime-only / --mtime-only, --jitter DUR (deslocamento aleatório, máx 7d)

quiet
  --install, --remove, --path FILE
```

Códigos de saída: `0` feito ou nada casou (também `-h`), `1` erro de argumento
ou de módulo, `2` erro de uso.

* * *

## IV. SELETORES

    user=    nome ou uid no passwd nos registros; identificador com fronteira
             de palavra em linhas de texto ('/' conta como caractere de
             palavra, então /root/.bashrc não casa com o usuário root)
    host=    exato ou glob; registro só casa quando o glob cobre o host
             inteiro (10.10.* não casa com x10.10.1.5); linha de texto casa em
             qualquer posição; host exato nunca casa por substring
    since=   registros a partir de T; linha precisa de timestamp: BSD syslog,
             ISO/RFC3339 (fuso respeitado) ou o audit(epoch:seq) do auditd
    --all    ignora os três

Campos se somam com E, valores dentro do campo com OU. Entradas hasheadas do
known_hosts (`|1|salt|hmac`) só casam com host exato; glob não lê hash.

* * *

## V. LIMITES

Declarados, não escondidos.

    ctime não volta atrás - qualquer escrita, stomp incluso, joga para agora.
    Sobrescrita é o melhor esforço: journaling, wear levelling de SSD,
    snapshots CoW e backups guardam cópias. --passes N passa N vezes; nada
    vence um snapshot.
    Reescrever no lugar mantém o inode: quem anotou tamanho ou checksum antigo
    percebe. --mode truncate deixa o histórico vazio visível; wipe o remove,
    o que por si só é uma ausência visível numa conta ativa.
    Remover o journal num host vivo para o journald por um instante; entradas
    já enviadas a um coletor remoto não voltam.
    Layouts do utmpx (384 B) e lastlog (292 B) são glibc x86_64/aarch64
    little-endian; registro parcial no fim é preservado intacto.
    --tmp nunca apaga diretórios e só compara nome de arquivo.
    quiet não é retroativo: combine com clean --history.

* * *

## VI. LAYOUT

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

* * *

## VII. CRÉDITOS

O espaço é público: Aegrah/PANIX, d4rk007/RedGhost, PaulNorman01/Forensia (lado
Windows) e a literatura de pós-exploração em Linux sobre utmp e lastlog
orientaram a cobertura. Go original, licença MIT.
