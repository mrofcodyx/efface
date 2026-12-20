<p align="center"><img src="assets/banner-paper.svg" alt="efface" width="100%"></p>

# efface

Kit de OPSEC e anti-forense para Linux — um binário estático, quatro verbos,
sem dependências fora da stdlib do Go.

`survey` lê. `clean` apaga. `stomp` retrodata. `quiet` para de gravar.
[Read in English](README.md)

* * *

## I. O QUE É

Depois de um engajamento autorizado, um host Linux guarda três tipos de
memória: contabilidade de login (wtmp, btmp, utmp, lastlog), logs de texto
(auth, audit, syslog) e resíduo por utilizador (histórico de shell, ficheiros
temporários, known_hosts). O `efface` trata todos com uma CLI só e uma ideia
consistente:

    um seletor diz de quem são os rastos a tocar;
    um módulo diz que classe de rasto tocar;
    o dry-run mostra o resultado antes de um byte se mexer.

    cmd      efeito                                  mexe no inode
    ------   -------------------------------------   ---------------------
    survey   inventário só de leitura                 não
    clean    remove os rastos selecionados            no local (mesmo inode)
    stomp    define atime/mtime de --ref ou --at      utimensat(2), nanossegundo
    quiet    trecho que desliga histórico do shell    profile.d opcional

Tudo filtra *no próprio ficheiro* (truncate + reescrita), nunca por rename.
Um daemon de syslog ou de login com o fd aberto continua a escrever no mesmo
ficheiro; dono e permissões ficam intactos; não sobra `.old` nem cópia
renomeada.

* * *

## II. COMPILAR

    go build -trimpath -ldflags "-s -w -X main.version=0.1.0" -o efface .

ou

    make build          # plataforma local
    make static         # dist/efface-linux-amd64 + dist/efface-linux-arm64 (CGO off)
    make test           # testes unitários
    make integration    # 48 verificações numa árvore sintética (--root), precisa de python3

Requer Go 1.22 ou mais novo. Nenhum módulo de terceiros.

* * *

## III. OS QUATRO VERBOS

### survey — olhar primeiro

Só leitura. Mostra o que existe para um seletor: contagem de registos e
correspondências por ficheiro de login com o último registo que bate, slots do
lastlog, ficheiros de histórico com número de linhas, linhas correspondentes
por log de texto, entradas de known_hosts, tamanho do journal, inventário de
temporários (total e do uid alvo) e as opções de montagem da raiz (relatime
vs strictatime).

    $ efface survey --user root --host '10.10.*'

    target user=root host=10.10.*  users: root(uid=0)

    logins
      /var/log/wtmp         40 records     28 match  15.0 KiB  last: 2026-12-16 06:17:24 root 179.108.55.227 pts/0
      /var/log/btmp          0 records      0 match  0 B
      lastlog
        root  uid=0  2026-12-16 06:17:24  pts/0  179.108.55.227

    history
      /root/.bash_history       275 lines  6.7 KiB  [root]

    logs
      /var/log/auth.log        812 lines     64 match  91.0 KiB

    known_hosts
      /root/.ssh/known_hosts    6 entries  6 match

    journal
      /var/log/journal          8 files  96.0 MiB

    tmp
      /tmp      428 files  57.2 MiB  owned-by-target 426 (57.2 MiB)

    atime  root mount options: rw,relatime,discard,errors=remount-ro

`--json` devolve os mesmos dados para ferramentas. `--all-users` varre o
histórico e o known_hosts de todas as contas do passwd.

### clean — apagar por seletor

Os módulos são flags explícitas; quando nenhuma é dada, o clean corre o trio
padrão `--history --logins --logs`.

    --history        apaga (shred + unlink) ou trunca os históricos por utilizador
    --logins         filtra registos wtmp, btmp, utmp; zera slots do lastlog
    --logs           remove linhas correspondentes dos logs de texto, reescrevendo no local
    --journal        remove ficheiros do journal do systemd (para o journald em host vivo)
    --tmp            remove ficheiros em /tmp /var/tmp /dev/shm que batem --match
                     e/ou mais antigos que --tmp-older
    --paths LIST     apaga ficheiros explícitos (ou diretórios com --recursive)

Flags dos módulos:

    --user a,b        utilizadores ou uids numéricos (padrão: atual, ciente de $SUDO_USER)
    --host h1,h2      hosts / IPs, globs permitidos (10.10.*)
    --since T         só registos ou linhas de log em/depois de T
    --all             casa com todo registo/linha, ignora user/host/since
    --all-users       --history: todas as contas do passwd (padrão: utilizadores alvo)
    --extra-log LIST  logs extra para --logs
    --match GLOBS     globs de nome de ficheiro para --tmp, separados por vírgula
    --tmp-older DUR    filtro de idade do --tmp, ex.: 30m, 2h, 7d
    --recursive       --paths pode descer em diretórios
    --mode MODE       --history: wipe (padrão) ou truncate
    --passes N        passagens de sobrescrita para cada ficheiro apagado (padrão 1)

Exemplo — apagar os rastos do root que vieram da faixa 10.10.0.0/16:

    $ efface clean --user root --host '10.10.*'
    selector  user=root host=10.10.*

    history   /root/.bash_history          wiped (6.7 KiB)
    logins    /var/log/wtmp            removed 28 of 40 records (12 kept)
    logins    /var/log/btmp            removed 2 of 6 records (4 kept)
    logins    /run/utmp                removed 1 of 2 records (1 kept)
    logins    /var/log/lastlog         cleared 1 of 2 entries
    logs      /var/log/auth.log        removed 64 of 812 lines (748 kept)
    done: 96 action(s)

Use `-n` antes de qualquer execução: cada módulo imprime o plano e a árvore
fica idêntica byte a byte (a suíte de integração garante isso com sha256
sobre todo o fixture).

O seletor é o mecanismo de segurança. Sem seletor e sem `--all`, o clean usa o
utilizador atual (`$SUDO_USER`, senão a entrada do passwd do seu uid). Só
`--user bob` remove todo rasto do bob independente da origem; combinar campos
estreita para a interseção (bob **e** 10.10.* **e** dentro da última hora).

### stomp — retroceder para uma data plausível

Um `utimensat(2)` por caminho, precisão de nanossegundos, sem passar pelo
shell.

    $ efface stomp --ref /etc/hostname /tmp/payload /tmp/.cache
    $ efface stomp --at '2021-06-07 08:09:10' -r /tmp/work
    $ efface stomp --at '-3h' --mtime-only notes.txt

    --ref FILE     copia atime e mtime de FILE (lê os tempos, não o conteúdo)
    --at TIME      absoluto (YYYY-MM-DD[ HH:MM[:SS]]), RFC3339, now, ou -30m / -2h / -7d
    -r, --recursive   desce em diretórios; filhos recebem o carimbo antes do pai
    --follow       segue symlinks e carimba o destino em vez do link
    --atime-only   muda só o atime
    --mtime-only   muda só o mtime

Symlinks são carimbados como symlinks por padrão (`AT_SYMLINK_NOFOLLOW`). O
ctime é posto pelo kernel a cada alteração de inode e não pode ser escrito —
ver Limites.

### quiet — o shell deixa de gravar histórico

Imprime instruções para o shell atual:

    $ eval "$(efface quiet)"

ou instala um drop-in para todo login shell futuro:

    $ efface quiet --install              # /etc/profile.d/00-shell-quiet.sh
    $ efface quiet --remove
    $ efface quiet --install --path /etc/profile.d/custom.sh   # caminho próprio

    # conteúdo do drop-in
    unset HISTFILE
    HISTFILE=/dev/null
    HISTSIZE=0
    HISTFILESIZE=0
    export HISTIGNORE='*'
    set +o history 2>/dev/null || true

* * *

## IV. SELETORES

    user=  nome exato do passwd ou uid em registos estruturados; em log de texto
           casa identificador com fronteiras de palavra, e '/' conta como
           caractere de palavra: o caminho /root/.bashrc não casa com "root"
    host=  exato ou sem caixa em registos; exato ou glob em linhas ('10.10.*',
           '*.corp.example'); nunca casa por substring (10.10.1.5 não casa com
           10.10.1.55)
    since= timestamps BSD do syslog (Dec 19 21:00:00, ano inferido, virada de
           ano tratada) e prefixos ISO/RFC3339; linha sem timestamp não casa
           com um seletor --since
    --all  ignora os três

Campos fazem E; valores dentro de um campo fazem OU. Uma linha ou registo só
é removido quando todos os campos preenchidos casam.

* * *

## V. O QUE É TOCADO

    logins      /var/log/wtmp  /var/log/btmp  /run/utmp
                /var/log/lastlog  (slot zerado, 292 bytes)
    logs        /var/log/auth.log  /var/log/secure  /var/log/messages
                /var/log/syslog  /var/log/daemon.log  /var/log/cron
                /var/log/mail.log  /var/log/vsftpd.log
                /var/log/proftpd/proftpd.log  /var/log/audit/audit.log
    history     ~/.bash_history ~/.zsh_history ~/.sh_history
                ~/.python_history ~/.mysql_history ~/.sqlite_history
                ~/.node_repl_history ~/.rediscli_history ~/.lesshst
                ~/.viminfo ~/.wget-hsts
                ~/.local/share/fish/fish_history
    journal     /var/log/journal/**/*.journal  /run/log/journal/**/*.journal
    tmp         /tmp  /var/tmp  /dev/shm  (só ficheiros regulares e symlinks;
                diretórios nunca são removidos por --tmp)
    quiet       /etc/profile.d/00-shell-quiet.sh (só com --install)

Os caminhos são resolvidos sob `--root DIR` quando dado. É assim que a suíte de
testes exercita todos os módulos numa árvore descartável; também serve numa
imagem montada offline.

    $ efface --root /mnt/image clean --all --logs --logins -n

* * *

## VI. LIMITES

Declarados, não escondidos.

- **ctime não retrocede.** Qualquer escrita no inode (incluindo stomp) põe o
  ctime em agora. O `stat` mostra; `debugfs`/`find -cnewer` também. Só o
  kernel controla. Planeie em torno disso: carimbar um ficheiro faz parecer
  que foi *mesmo* tocado agora em ctime, então prefira `--at` próximo da hora
  da sessão.
- **Sobrescrita é melhor esforço.** O `clean` escreve bytes aleatórios, fsync,
  truncate e unlink. Em ext4/xfs o journal pode guardar blocos; em SSD o wear
  levelling realoca setores; em btrfs/zfs snapshots e CoW mantêm a cópia; cópias
  de segurança mantêm tudo. Uma passagem é o padrão; `--passes N` repete.
  Nada disso vence snapshots.
- **Reescrita no local preserva o inode.** É deliberado (daemons continuam a
  anexar no mesmo ficheiro), mas ferramentas que anotaram tamanho/checksum
  anterior notam a mudança. `--mode truncate` deixa o `<user>.history` vazio
  visível no `ls`; `wipe` remove o ficheiro, o que por si é uma ausência
  visível numa conta ativa.
- **O layout binário é glibc x86_64/aarch64.** Registos utmpx de 384 bytes,
  slots de lastlog de 292 bytes, little-endian, verificado contra
  `<bits/utmp.h>` e um Debian 13 vivo. Builds musl/libc-free divergentes não
  são tratados; o parser checa limites e preserva cauda truncada em vez de
  corromper o ficheiro.
- **Remover o journal num host vivo para o journald** para soltar o journal
  ativo e inicia de novo. Se outra unidade (systemd-journal-remote, auditd
  ForwardToSyslog, rsyslog enviando) já exportou, apagar os ficheiros locais
  não recolhe nada. Pare o envio antes de limpar, ou aceite que as cópias
  existem.
- **O filtro de tempo em log de texto só vê timestamp no início da linha.**
  Registos multi-linha (stack traces, registos audit partidos, continuações
  sem timestamp) casam individualmente; uma linha de continuação sem timestamp
  falha um seletor `--since`.
- **`--tmp` não entra em diretórios além do teste de glob/idade nos ficheiros;
  nunca remove diretórios.** Subdiretórios vazios ficam. Use
  `--paths DIR --recursive` para remoção de diretório deliberada.
- **quiet não é retroativo.** Impede o shell de gravar; não limpa memória de
  um shell a correr, outros shells, scrollback do terminal, gravadores
  externos (script, tee, audit execve) nem o histórico já escrito. Combine com
  `clean --history`.
- **O que o efface não toca de forma alguma:** autenticação noutros logs que
  não listou em `--extra-log`, caches de consumidores de PAM/wtmp, histórico
  em memória de outros processos bash, page cache, swap, ring buffer do kernel,
  buffers de eBPF/tracing, auditoria do plano de controlo cloud (CloudTrail,
  GCP audit, Azure activity), capturas de rede, espaço livre do filesystem
  além da sobrescrita acima, snapshots, backups e cópias remotas em SIEM.

* * *

## VII. PLAYBOOK

    # 0. conhecer o host (só leitura)
    efface survey --user "$USER" --host '10.10.5.17'

    # 1. ensaio: nada muda
    efface -n clean --user "$USER" --host '10.10.5.17' --logins --logs --history

    # 2. aplicar
    efface clean --user "$USER" --host '10.10.5.17' --logins --logs --history

    # 3. artefactos criados durante a sessão
    efface clean --tmp --match 'koth_*,poc_*,scan_*' --tmp-older 30m
    efface clean --paths /tmp/stage,/home/op/loot.tar --recursive

    # 4. timestamps dos sobreviventes
    efface stomp --ref /etc/hostname /tmp/.keep

    # 5. shell para o resto da sessão
    eval "$(efface quiet)"

    # 6. verificar com os mesmos olhos que olharam primeiro
    efface survey --user "$USER" --host '10.10.5.17'

Se o survey ainda mostrar correspondência, parou na camada errada: acrescente o
log com `--extra-log` ou aceite um limite da secção VI (ctime, envio remoto,
snapshot).

* * *

## VIII. TESTES

    go test ./...          # casamento de seletor, codec utmpx/lastlog, filtro no local
    bash test/integration.sh

O `test/integration.sh` constrói uma árvore sintética (`test/gen.py`: passwd,
registos wtmp/btmp/utmp, slots lastlog, auth.log, audit.log, históricos,
known_hosts, ficheiros de journal, temporários) e conduz o binário com `--root`
por 48 asserções: saída e JSON do survey, identidade byte a byte do dry-run
(sha256 da árvore), filtragem registo a registo com os sobreviventes exatos,
filtragem de linhas com preservação de modo, zeragem de slot lastlog, segunda
execução idempotente, modo truncate, `--all`, filtros de glob e idade do tmp,
paths com e sem `--recursive`, remoção do journal, eval do trecho quiet e
install/remove, cópia nanossegundo do stomp, carimbo recursivo, comportamento
só-mtime, códigos de saída.

Verificado em Debian 13, kernel 6.12.121, Go 1.23.4: testes unitários passam,
integração PASS=48 FAIL=0. Ver [docs/TESTS.md](docs/TESTS.md) para o
transcrito capturado da execução aprovada.

* * *

## IX. ESTRUTURA

    main.go        despacho da CLI, env, flags comuns
    sysfs.go       mapeamento de caminhos, passwd, tempos, casamento de identificador
    selector.go    semântica do seletor (user/host/since/all)
    logins.go      codec utmpx + filtro, codec lastlog + zeragem
    logs.go        leitura de log de texto e reescrita no local
    history.go     inventário e wipe/truncate de histórico por utilizador
    shred.go       sobrescrever + truncar + unlink
    journal.go     coleta e remoção do journal do systemd
    stomp.go       utimensat via syscall crua, carimbo recursivo
    quiet.go       trecho de histórico do shell e drop-in profile.d
    survey.go      inventário só de leitura, saída humana e JSON
    clean.go       orquestração dos módulos do `clean`
    test/gen.py    fixture forense sintético
    test/integration.sh  asserções ponta a ponta na árvore --root

* * *

## X. CRÉDITOS

O espaço do problema é público: Aegrah/PANIX, d4rk007/RedGhost, Forensia de
PaulNorman01 (lado Windows) e a literatura de pós-exploração Linux sobre utmp
e lastlog informaram o que cobrir. O código aqui é Go original, nada copiado.
Licença MIT.
