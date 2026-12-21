#!/usr/bin/env bash
#
# cast — показ всех возможностей одной командой (для защиты и для проверки
# после установки). Скрипт сам готовит цели, печатает каждую команду cast,
# её вывод, код выхода и время, а в конце — сводную таблицу.
#
#   bash demo/demo.sh                все команды
#   bash demo/demo.sh basic          только обычные (образ, контейнер, Dockerfile,
#                                    папка, хост, движки)
#   bash demo/demo.sh medium         только новые виды целей
#   bash demo/demo.sh all --pause    пауза перед каждой командой (Enter — дальше)
#
# Опции:
#   --pause            ждать Enter перед каждой командой
#   --top N            передать cast --top N (по умолчанию таблицы целиком;
#                      у кластера всегда --top 20: там тысячи строк)
#   --skip-cluster     пропустить Kubernetes
#   --skip-repo        не сканировать git-репозиторий (нужен интернет)
#   -h, --help         эта справка
#
# Переменные: CAST — какую команду запускать (после установки используется соседний venv),
#             DEMO_LOG — куда писать журнал (по умолчанию ./cast-demo-ДАТА.log),
#             DEMO_RESULTS — файл, куда записать итог строками «команда|код|секунды»
#             (его читает realtests/run.sh).
#
# Что нужно: установленный cast (install.sh ставит и Trivy, и Docker Bench),
# Docker, sudo (Docker Bench проверяет хост от root), интернет (образы, база
# Trivy, репозиторий). Без kubeconfig создаётся временный кластер kind.
# Сканирование корня «/» не показывается: оно идёт до 30 минут.
#
# Скрипт создаёт только своё: временную папку с целями и контейнер
# cast-demo-web (nginx:alpine) и при необходимости кластер kind. При выходе удаляет их.

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE=all PAUSE=0 TOP=0 SKIP_CLUSTER=0 SKIP_REPO=0

while [ "$#" -gt 0 ]; do
    case "$1" in
        basic|medium|all) MODE="$1" ;;
        --pause)          PAUSE=1 ;;
        --top)            [ "$#" -ge 2 ] || { echo "--top требует число" >&2; exit 2; }; TOP="$2"; shift ;;
        --skip-cluster)   SKIP_CLUSTER=1 ;;
        --skip-repo)      SKIP_REPO=1 ;;
        -h|--help)        sed -n '2,/^[^#]/{/^#/p}' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *)                echo "неизвестный параметр: $1 (см. --help)" >&2; exit 2 ;;
    esac
    shift
done

# ------------------------------------------------------------------ вывод
if [ -t 1 ]; then B=$'\033[1m'; D=$'\033[2m'; G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; C=$'\033[36m'; Z=$'\033[0m'
else B=""; D=""; G=""; Y=""; R=""; C=""; Z=""; fi
LOG="${DEMO_LOG:-$PWD/cast-demo-$(date +%Y%m%d-%H%M).log}"
# Вывод идёт через tee (в журнал), и cast видит не терминал, а трубу: без цветов и
# шириной 80. Поэтому ширину и цвет передаём ему явно, пока знаем, что это терминал.
CAST_ENV=()
if [ -t 1 ]; then CAST_ENV=(COLUMNS="$(tput cols 2>/dev/null || echo 120)" FORCE_COLOR=1); fi
# В журнал не пишем кадры индикатора cast (⠋ trivy — …): каждый кадр затирается
# через \r и ESC[2K, остаётся только то, что после последнего затирания; последний
# кадр перед остановкой индикатора стирается следующей строкой \r ESC[1A ESC[2K.
LOG_FILTER='BEGIN { $| = 1 }
s/^.*\r\e\[2K//; s/\e\[\?25[lh]//g;
if (/^\r?\e\[1A\e\[2K\s*$/) { undef $prev; next }
print $prev if defined $prev; $prev = $_;
END { print $prev if defined $prev }'
# Docker определяет терминал по stdout. Сохраняем его до перенаправления в журнал.
exec 3>&1
exec > >(tee >(perl -ne "$LOG_FILTER" >>"$LOG")) 2>&1

say()  { printf '%s\n' "$*"; }
die()  { printf '%sОшибка:%s %s\n' "$R" "$Z" "$*"; exit 2; }

CAST_CMD="${CAST:-cast}"
if [ -z "${CAST:-}" ] && [ -x "$HERE/../venv/bin/cast" ]; then
    CAST_CMD="$HERE/../venv/bin/cast"
fi
CAST_BIN="$(command -v "$CAST_CMD" || true)"
[ -n "$CAST_BIN" ] || die "не найдена команда $CAST_CMD. Установите cast (install.sh) или укажите CAST=/путь/к/cast"

SUDO=()
[ "$(id -u)" -eq 0 ] || SUDO=(sudo)
# Docker: без sudo, если пользователь в группе docker; иначе через sudo
command -v docker >/dev/null || die "Docker не установлен. Повторите установку cast без --skip-docker."
if docker info >/dev/null 2>&1; then DOCKER=(docker); else DOCKER=("${SUDO[@]}" docker); fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/cast-demo.XXXXXX")" || die "не удалось создать временную папку"
CONTAINER="" ROOTFS_ID="" DEMO_KIND=""
cleanup() {
    if [ -n "$DEMO_KIND" ]; then
        say "  Удаляю временный кластер $DEMO_KIND. Docker может запросить пароль sudo."
        run_kind delete cluster --name "$DEMO_KIND" --kubeconfig "$WORK/kubeconfig" ||
            echo "Не удалось удалить временный кластер $DEMO_KIND" >&2
    fi
    if [ -n "$CONTAINER" ]; then "${DOCKER[@]}" rm -f "$CONTAINER" >/dev/null 2>&1 || true; fi
    if [ -n "$ROOTFS_ID" ]; then "${DOCKER[@]}" rm -f "$ROOTFS_ID" >/dev/null 2>&1 || true; fi
    # rootfs распакован с правами текущего пользователя, удаляется без sudo
    rm -rf "$WORK" 2>/dev/null || "${SUDO[@]}" rm -rf "$WORK" 2>/dev/null || true
}
trap cleanup EXIT
trap 'echo; echo "Прервано."; exit 130' INT

# ------------------------------------------------------------ подготовка
prep() {   # показать и выполнить подготовительную команду
    printf '%s  $ %s%s\n' "$D" "$*" "$Z"
    "$@" >/dev/null 2>"$WORK/prep.err" || { cat "$WORK/prep.err"; return 1; }
}

pull_image() {
    local image="$1"
    printf '%s  $ %s pull %s%s\n' "$D" "${DOCKER[*]}" "$image" "$Z"
    if [ -t 3 ]; then
        "${DOCKER[@]}" pull "$image" >&3 || return 1
        say "  $image загружен или уже есть в кэше"
    else
        "${DOCKER[@]}" pull "$image"
    fi
}

has_kubeconfig() {
    local path
    local -a paths
    IFS=: read -r -a paths <<<"${KUBECONFIG:-$HOME/.kube/config}"
    for path in "${paths[@]}"; do
        if [ -f "$path" ] && [ -r "$path" ] && [ -s "$path" ]; then return 0; fi
    done
    return 1
}

say "${B}cast — показ возможностей${Z}"
say "${D}$(date '+%d.%m.%Y %H:%M') · $("$CAST_BIN" -v 2>/dev/null) · $CAST_BIN · журнал: $LOG${Z}"
say ""
say "${B}Подготовка целей${Z} ${D}(в $WORK)${Z}"
cp -r "$HERE/files/." "$WORK/" || die "не удалось скопировать примеры"

"${DOCKER[@]}" info >/dev/null || die "демон Docker недоступен. Проверьте sudo docker info и состояние службы."
pull_image alpine:3.19 || die "не удалось скачать alpine:3.19. Проверьте соединение Docker с реестром и настройки VPN или прокси."
if [ "$MODE" != medium ]; then
    pull_image nginx:alpine || die "не удалось скачать nginx:alpine. Проверьте соединение Docker с реестром и настройки VPN или прокси."
    # Не удаляем чужие контейнеры с тем же именем. Убираем только созданные нами ID.
    say "  $ ${DOCKER[*]} run -d --name cast-demo-web nginx:alpine"
    container_id="$("${DOCKER[@]}" run -d --name cast-demo-web nginx:alpine)" || die "не удалось запустить контейнер"
    CONTAINER="$container_id"
    [ -n "$CONTAINER" ] || die "контейнер cast-demo-web не запустился"
    say "${D}  контейнер cast-demo-web запущен, ID ${CONTAINER:0:12}${Z}"
fi
if [ "$MODE" != basic ]; then
    prep "${DOCKER[@]}" save -o "$WORK/alpine.tar" alpine:3.19 || die "docker save не удался"
    [ -r "$WORK/alpine.tar" ] || "${SUDO[@]}" chown "$(id -u):$(id -g)" "$WORK/alpine.tar"
    say "  $ ${DOCKER[*]} create --name cast-demo-rootfs alpine:3.19"
    rootfs_id="$("${DOCKER[@]}" create --name cast-demo-rootfs alpine:3.19)" || die "docker create не удался"
    ROOTFS_ID="$rootfs_id"
    mkdir -p "$WORK/rootfs" || die "не удалось создать rootfs"
    printf '%s  $ %s export %s | tar -x -C rootfs%s\n' "$D" "${DOCKER[*]}" "${ROOTFS_ID:0:12}" "$Z"
    "${DOCKER[@]}" export "$ROOTFS_ID" | tar -x -C "$WORK/rootfs" --no-same-owner --exclude='dev/*' \
        || die "не удалось извлечь файловую систему Alpine"
    "${DOCKER[@]}" rm -f "$ROOTFS_ID" >/dev/null && ROOTFS_ID=""
    [ -f "$WORK/rootfs/etc/os-release" ] || die "не получилось распаковать корневую ФС alpine"
    MKFS="$(command -v mkfs.ext4 || echo /sbin/mkfs.ext4)"
    if [ -x "$MKFS" ]; then
        if ! prep truncate -s 64M "$WORK/disk.img" || ! prep "$MKFS" -q -F -d "$WORK/rootfs" "$WORK/disk.img"; then
            die "не удалось подготовить образ диска"
        fi
    else
        say "  Пропуск образа диска: нет mkfs.ext4 (пакет e2fsprogs)."
    fi
fi
say "${G}  готово${Z}"

# ------------------------------------------------------------ показ
N=0; TOTAL=0
RESULTS=()   # "команда|код|секунды"
STEPS=()     # "заголовок|права|аргументы cast через \x1f"

add() { STEPS+=("$1|$2|$3"); }
US=$'\x1f'

if [ "$MODE" != medium ]; then
    add "Образ Docker по имени: уязвимые пакеты" user "scan${US}alpine:3.19"
    add "Запущенный контейнер по ID: как он запущен (Docker Bench)" root "scan${US}${CONTAINER:0:12}"
    add "Dockerfile: ошибки в инструкциях сборки" user "scan${US}Dockerfile"
    add "Папка проекта: уязвимые зависимости (requirements.txt)" user "scan${US}./myapp"
    add "Docker-хост, то есть текущая машина (Docker Bench, CIS)" root "scan${US}host"
    add "Какие движки установлены и что умеют" user "engines"
fi
if [ "$MODE" != basic ]; then
    add "Архив образа (docker save), Trivy: image --input" user "scan${US}alpine.tar"
    add "Манифест Kubernetes, Trivy: config" user "scan${US}deploy.yaml"
    add "Terraform, Trivy: config" user "scan${US}main.tf"
    add "Helm-чарт по файлу Chart.yaml, Trivy: config" user "scan${US}helm-chart/Chart.yaml"
    add "docker-compose, Trivy: config (проверок для compose у Trivy нет)" user "scan${US}docker-compose.yml"
    add "Корневая ФС (распакованная ОС), Trivy: rootfs" user "scan${US}./rootfs"
    [ "$SKIP_REPO" -eq 1 ] || add "Git-репозиторий по ссылке, Trivy: repository" user "scan${US}https://github.com/aquasecurity/trivy-ci-test"
    add "SBOM (список пакетов CycloneDX), Trivy: sbom" user "scan${US}sbom.cdx.json"
    [ -f "$WORK/disk.img" ] && add "Образ диска виртуальной машины, Trivy: vm (экспериментально)" user "scan${US}disk.img"
    [ "$SKIP_CLUSTER" -eq 1 ] || add "Кластер Kubernetes из kubeconfig, Trivy: kubernetes (экспериментально, несколько минут)" user "scan${US}cluster${US}--top${US}20"
fi
TOTAL=${#STEPS[@]}

cd "$WORK" || die "нет папки $WORK"
for step in "${STEPS[@]}"; do
    N=$((N + 1))
    title="${step%%|*}"; rest="${step#*|}"; who="${rest%%|*}"; argstr="${rest#*|}"
    IFS="$US" read -r -a args <<<"$argstr"
    if [ "$TOP" != 0 ] && [ "${args[0]}" = scan ] && [[ " ${args[*]} " != *" --top "* ]]; then
        args+=(--top "$TOP")
    fi
    prefix=(); shown="cast"
    if [ "$who" = root ] && [ "${#SUDO[@]}" -gt 0 ]; then prefix=(sudo); shown="sudo cast"; fi
    say ""
    say "${C}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${Z}"
    say "${C}${B} $N/$TOTAL  $title${Z}"
    if [ "$PAUSE" -eq 1 ]; then printf '%s(Enter — выполнить)%s' "$D" "$Z"; read -r _ </dev/tty; fi
    if [ "${args[1]:-}" = cluster ] && ! has_kubeconfig; then
        source "$HERE/cluster.sh" || die "нет файла demo/cluster.sh"
        prepare_cluster || die "Не удалось создать временный kind. Проверьте вывод выше. Журнал: $LOG"
        CAST_ENV+=(CAST_DEMO_KIND=1)
    fi
    say "${B}\$ $shown ${args[*]}${Z}"
    start=$(date +%s)
    # env — потому что sudo сбрасывает переменные окружения
    # Проверка хоста уже есть отдельным шагом.
    "${prefix[@]}" env CAST_SKIP_AUTO_HOST=1 ${CAST_ENV[@]+"${CAST_ENV[@]}"} "$CAST_BIN" "${args[@]}"
    rc=$?
    if [ "${args[1]:-}" = cluster ] && [ "$rc" -ge 2 ]; then
        say "Проверка кластера не завершена. Журнал: $LOG"
    fi
    secs=$(( $(date +%s) - start ))
    case $rc in
        0) meaning="${G}0 — проверка выполнена, critical нет${Z}" ;;
        1) meaning="${Y}1 — найдены critical${Z}" ;;
        2) meaning="${R}2 — проверка не выполнена${Z}" ;;
        130) meaning="${R}130 — прервано${Z}" ;;
        *) meaning="$rc" ;;
    esac
    say "${D}[код выхода${Z} $meaning${D} · ${secs} с]${Z}"
    RESULTS+=("$shown ${args[*]}|$rc|$secs")
done

# ------------------------------------------------------------ итог
say ""
say "${B}Итог${Z}"
# printf считает ширину в байтах, а не в буквах: «№» и «Команда» съезжали. Дополняем сами.
pad() { local s="$1" n="$2"; s="${s:0:$n}"; printf '%s%*s' "$s" $((n - ${#s})) ""; }
printf '%s %s %s %s\n' "$(pad "№" 3)" "$(pad "Команда" 62)" "$(pad "Код" 3)" "Время"
i=0
for r in "${RESULTS[@]}"; do
    i=$((i + 1))
    cmd="${r%%|*}"; rest="${r#*|}"; rc="${rest%%|*}"; secs="${rest#*|}"
    color="$G"; [ "$rc" = 1 ] && color="$Y"; [ "$rc" -ge 2 ] && color="$R"
    printf '%s %s %s%s%s %5s с\n' "$(pad "$i" 3)" "$(pad "$cmd" 62)" "$color" "$(pad "$rc" 3)" "$Z" "$secs"
done
[ -n "${DEMO_RESULTS:-}" ] && printf '%s\n' "${RESULTS[@]}" >"$DEMO_RESULTS"
say ""
say "${D}Коды: 0 — critical нет, 1 — есть critical, 2 — проверка не выполнена.${Z}"
say "${D}Журнал: $LOG (с цветами; открыть: less -R $LOG)${Z}"
