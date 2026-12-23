#!/usr/bin/env bash
#
# cast — установщик. Одна команда ставит саму утилиту и сканеры, которыми она
# пользуется под капотом.
#
#   bash <(curl -fsSL https://raw.githubusercontent.com/doisss/cast/main/install.sh)
#
# (Для форка: CAST_REPO=аккаунт/репозиторий.)
#
# Из локальной копии репозитория (удобно проверять до публикации):
#
#   bash install.sh --local
#
# Что и куда ставится (раскладка, принятая в Linux):
#
#   /opt/cast/venv/               отдельное виртуальное окружение Python с cast
#   /usr/local/bin/cast           команда cast  (основное имя)
#   /usr/local/bin/sarbar         команда sarbar (алиас)
#   Trivy                         пакетом из официального apt-репозитория Aqua Security
#                                 (обновляется обычным `apt upgrade`)
#   /opt/docker-bench-security/   Docker Bench for Security, зафиксированная версия
#
# При необходимости ставит Python, venv и Docker через apt.
# Не добавляет пользователя в группу docker и не меняет правила sudo.
#
# Опции: см. `bash install.sh --help`.
#
set -euo pipefail

REPO="${CAST_REPO:-doisss/cast}"
REF="${CAST_REF:-main}"
DB_REF="${DOCKER_BENCH_REF:-v1.6.1}"
ARCHIVE_URL="${CAST_ARCHIVE_URL:-}"

CAST_HOME="/opt/cast"
BENCH_HOME="/opt/docker-bench-security"
BIN_DIR="/usr/local/bin"

LOCAL=0 DRY=0 FORCE=0 WANT_TRIVY=1 WANT_BENCH=1 WANT_DOCKER=1 WANT_PYTHON=1 LIST_VERSIONS=0

# ------------------------------------------------------------------ вывод
if [ -t 1 ]; then B=$'\033[1m'; G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; Z=$'\033[0m'; else B=""; G=""; Y=""; R=""; Z=""; fi
step() { printf '\n%s==> %s%s\n' "$B" "$*" "$Z"; }
ok()   { printf '    %s✓%s %s\n' "$G" "$Z" "$*"; }
warn() { printf '    %s!%s %s\n' "$Y" "$Z" "$*" >&2; }
die()  { if [ -n "${status_pid:-}" ]; then stop_status; fi; printf '%sОшибка:%s %s\n' "$R" "$Z" "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
cast — установщик (cast + Trivy + Docker Bench).

  bash <(curl -fsSL https://raw.githubusercontent.com/doisss/cast/main/install.sh)
  bash install.sh --local          из локальной копии репозитория

Опции:
  --local              ставить cast из папки, где лежит этот скрипт
  --version vX.Y.Z     поставить конкретную версию (тег релиза), например v0.1.0
  --list-versions      показать версии, опубликованные на GitHub, и выйти
  --ref REF            ветка или тег репозитория (по умолчанию main)
  --skip-trivy         не ставить Trivy
  --skip-docker-bench  не ставить Docker Bench
  --skip-docker        не устанавливать Docker (--no-docker)
  --skip-python        не ставить Python и venv, использовать имеющиеся (--no-python)
  --with-docker        ставить Docker, если его нет (по умолчанию)
  --force              перезаписать чужие команды cast/sarbar в /usr/local/bin
  --dry-run            ничего не менять, только показать, что было бы сделано
  -h, --help           эта справка

Переменные: CAST_REPO (аккаунт/репозиторий, по умолчанию doisss/cast), CAST_REF, CAST_ARCHIVE_URL, DOCKER_BENCH_REF, DOCKER_BENCH_URL.
EOF
}

# ---------------------------------------------------------------- аргументы
# Именно while + shift: в for-цикле список аргументов фиксируется заранее.
while [ "$#" -gt 0 ]; do
    case "$1" in
        --local)             LOCAL=1 ;;
        --ref)               [ "$#" -ge 2 ] || die "--ref требует значение"; REF="$2"; shift ;;
        --version)           [ "$#" -ge 2 ] || die "--version требует значение (например v0.1.0)"
                             REF="$2"; case "$REF" in v*) ;; *) REF="v$REF" ;; esac; shift ;;
        --list-versions)     LIST_VERSIONS=1 ;;
        --skip-trivy)        WANT_TRIVY=0 ;;
        --skip-docker-bench) WANT_BENCH=0 ;;
        --skip-docker|--no-docker) WANT_DOCKER=0 ;;
        --skip-python|--no-python) WANT_PYTHON=0 ;;
        --with-docker)       WANT_DOCKER=1 ;;
        --force)             FORCE=1 ;;
        --dry-run)           DRY=1 ;;
        -h|--help)           usage; exit 0 ;;
        *)                   die "неизвестная опция: $1 (см. --help)" ;;
    esac
    shift
done

# Список версий: теги релизов из GitHub API, без установки и без sudo
if [ "$LIST_VERSIONS" -eq 1 ]; then
    json="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases")" \
        || die "не удалось получить список релизов ${REPO} (нет интернета или репозитория)"
    printf 'Версии cast (%s), новые сверху:\n' "$REPO"
    tags="$(printf '%s\n' "$json" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/    \1/p')"
    printf '%s\n' "${tags:-    (релизов пока нет)}"
    printf '\nУстановить:  bash install.sh --version ВЕРСИЯ\n'
    exit 0
fi

# ------------------------------------------------------------ привилегии
SUDO=()
if [ "$(id -u)" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1; then SUDO=(sudo)
    elif [ "$DRY" -eq 0 ]; then die "нужен root или sudo"; fi
fi

# run: выполнить команду (или только показать её при --dry-run)
run() {
    if [ "$DRY" -eq 1 ]; then printf '    [dry-run] %s\n' "$*"; else "$@"; fi
}
# priv: то же, но с правами root
priv() { run ${SUDO[@]+"${SUDO[@]}"} "$@"; }

TMP=""
status_pid=""
stop_status() {
    [ -n "$status_pid" ] || return 0
    kill "$status_pid" 2>/dev/null || true
    wait "$status_pid" 2>/dev/null || true
    status_pid=""
    printf '\r\033[K' >&2
}
cleanup() {
    stop_status
    [ -n "$TMP" ] || return 0
    # pip под sudo мог создать в папке сборки файлы root — тогда удаляем тоже от root
    rm -rf "$TMP" 2>/dev/null || "${SUDO[@]}" rm -rf "$TMP" 2>/dev/null || true
    return 0
}
trap cleanup EXIT
TMP="$(mktemp -d)"

# ------------------------------------------------------------ проверки
step "Проверка системы"
[ "$(uname -s)" = "Linux" ] || die "установщик рассчитан на Linux (у вас: $(uname -s))"

HAVE_APT=0; command -v apt-get >/dev/null 2>&1 && HAVE_APT=1
if [ "$DRY" -eq 0 ] && [ "${#SUDO[@]}" -gt 0 ]; then
    sudo -v || die "нужны права администратора. После добавления в группу sudo войдите в систему заново."
fi

APT_READY=0
apt_install() {
    [ "$HAVE_APT" -eq 1 ] || die "нет apt-get. Установите вручную: $*"
    if [ "$APT_READY" -eq 0 ]; then
        priv apt-get update || die "не удалось обновить список пакетов. Проверьте сеть и дождитесь завершения других обновлений."
        APT_READY=1
    fi
    # В Debian PackageKit может уже устанавливать обновления. Не снимаем блокировку сами.
    priv apt-get -o DPkg::Lock::Timeout=120 install --no-remove -y "$@" \
        || die "не удалось установить $*. Если apt занят, дождитесь окончания обновлений и повторите запуск."
    hash -r
}

python_ok() {
    [ -n "$1" ] && "$1" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null
}
has_venv() { "$1" -c 'import venv, ensurepip' >/dev/null 2>&1; }
choose_python() {
    local candidate
    PY=""
    # Сначала ищем полностью готовый интерпретатор, затем подходящий без venv.
    for candidate in "$(command -v python3 || true)" /usr/bin/python3; do
        python_ok "$candidate" || continue
        PY="$candidate"
        if has_venv "$PY"; then return 0; fi
    done
    return 1
}

if ! choose_python; then
    [ "$WANT_PYTHON" -eq 1 ] || die "--skip-python требует готовый Python 3.11+ с venv и ensurepip"
    if [ -n "$PY" ]; then
        apt_install python3-venv
    else
        apt_install python3 python3-venv
    fi
    if [ "$DRY" -eq 0 ]; then
        choose_python || die "нужен Python 3.11+ с venv и ensurepip. Проверьте версии python3 и python3-venv."
    fi
fi
if [ -n "$PY" ] && has_venv "$PY"; then ok "$("$PY" --version), venv и ensurepip"; fi
command -v curl >/dev/null 2>&1 || apt_install curl ca-certificates
command -v tar >/dev/null 2>&1 || apt_install tar
command -v gzip >/dev/null 2>&1 || apt_install gzip
command -v perl >/dev/null 2>&1 || apt_install perl-base
if [ "$WANT_DOCKER" -eq 1 ] && [ "$HAVE_APT" -eq 1 ] && ! command -v mkfs.ext4 >/dev/null && [ ! -x /sbin/mkfs.ext4 ]; then
    apt_install e2fsprogs
fi

# ------------------------------------------------------------ Docker
step "Docker"
if command -v docker >/dev/null 2>&1; then
    ok "найден: $(docker --version 2>/dev/null || echo docker)"
elif [ "$WANT_DOCKER" -eq 0 ]; then
    ok "установка пропущена (--skip-docker)"
elif [ "$HAVE_APT" -eq 1 ]; then
    apt_install docker.io
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null; then
        priv systemctl enable --now docker || warn "не удалось включить службу Docker"
    fi
else
    warn "нет apt-get. Установите Docker вручную для проверки контейнеров и хоста."
fi
if [ "$DRY" -eq 0 ] && [ "$WANT_DOCKER" -eq 1 ] && command -v docker >/dev/null; then
    docker info >/dev/null 2>&1 || priv docker info >/dev/null 2>&1 \
        || warn "клиент Docker есть, но демон недоступен. Проверьте sudo docker info и состояние службы."
fi

# В терминале curl рисует полосу на stderr. В журнале остаются этапы и ошибки.
download() {
    local meter=-s
    [ -t 2 ] && [ -z "$status_pid" ] && meter=--progress-bar
    curl -fSL "$meter" --connect-timeout 20 --retry 2 -o "$2" "$1"
}

# config работает без демона. Для старых Debian ставим CLI только в окружение cast.
install_compose() {
    local tool="$CAST_HOME/venv/bin/docker-compose" arch sha
    if "$tool" config --help 2>/dev/null | grep -q -- --no-env-resolution ||
       docker-compose config --help 2>/dev/null | grep -q -- --no-env-resolution ||
       docker compose config --help 2>/dev/null | grep -q -- --no-env-resolution; then
        ok "Docker Compose поддерживает разбор проекта"
        return
    fi
    case "$(uname -m)" in
        x86_64) arch=x86_64; sha=cf2713394ca63900da5d00e0be12045634cea93a504e1ab2f2ae24eed7f2d359 ;;
        arm64|aarch64) arch=aarch64; sha=e169103deb35aa6633a78eca0a2a0658275d573dd689a33c839c71badfa00cce ;;
        *) warn "Установите Docker Compose отдельно для этой архитектуры"; return ;;
    esac
    if [ "$DRY" -eq 1 ]; then
        printf '    [dry-run] Docker Compose v5.8.1 в окружении cast\n'
        return
    fi
    step "Docker Compose для cast"
    download "https://github.com/docker/compose/releases/download/v5.8.1/docker-compose-linux-$arch" "$TMP/compose" ||
        die "Не удалось загрузить Docker Compose. Повторите установку или используйте --skip-docker и scan --raw-compose"
    printf '%s  %s\n' "$sha" "$TMP/compose" | sha256sum -c --quiet - || die "Неверная SHA-256 Docker Compose"
    priv install -m 755 "$TMP/compose" "$tool"
}

# ------------------------------------------------------------ Trivy
install_trivy() {
    if command -v trivy >/dev/null 2>&1; then
        ok "уже установлен: $(trivy --version 2>/dev/null | head -1)"
        return
    fi
    if [ "$HAVE_APT" -ne 1 ]; then
        warn "Автоустановка Trivy поддерживает Debian/Ubuntu/Kali (apt)."
        warn "Установите вручную: https://trivy.dev/latest/getting-started/installation/ — cast найдёт его в PATH."
        return
    fi
    if [ "$DRY" -eq 1 ]; then
        printf '    [dry-run] добавить ключ и репозиторий aquasecurity/trivy-repo (suite "generic"), apt-get install trivy\n'
        return
    fi
    # Репозиторий Trivy публикует единый suite "generic": `lsb_release -sc` на Kali
    # вернул бы kali-rolling, которого в репозитории нет.
    apt_install gnupg ca-certificates
    curl -fsSL https://aquasecurity.github.io/trivy-repo/deb/public.key \
        | gpg --dearmor | "${SUDO[@]+"${SUDO[@]}"}" tee /usr/share/keyrings/trivy.gpg >/dev/null
    echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" \
        | "${SUDO[@]+"${SUDO[@]}"}" tee /etc/apt/sources.list.d/trivy.list >/dev/null
    APT_READY=0
    apt_install trivy
    ok "установлен: $(trivy --version 2>/dev/null | head -1)"
}

step "Trivy (поиск уязвимостей в образе)"
if [ "$WANT_TRIVY" -eq 1 ]; then install_trivy; else ok "пропущено (--skip-trivy)"; fi

# ------------------------------------------------------------ Docker Bench
install_docker_bench() {
    local marker="$BENCH_HOME/.cast-ref"
    if [ -f "$BENCH_HOME/docker-bench-security.sh" ] && [ "$(cat "$marker" 2>/dev/null || true)" = "$DB_REF" ]; then
        ok "уже установлен ($DB_REF) в $BENCH_HOME"
        return
    fi
    if [ "$DRY" -eq 1 ]; then
        printf '    [dry-run] скачать docker-bench-security %s и распаковать в %s\n' "$DB_REF" "$BENCH_HOME"
        return
    fi
    download "${DOCKER_BENCH_URL:-https://github.com/docker/docker-bench-security/archive/refs/tags/${DB_REF}.tar.gz}" \
        "$TMP/bench.tgz" || die "не удалось скачать Docker Bench ${DB_REF}"
    mkdir -p "$TMP/bench"
    tar -xzf "$TMP/bench.tgz" -C "$TMP/bench" --strip-components=1
    [ -f "$TMP/bench/docker-bench-security.sh" ] || die "в архиве Docker Bench нет docker-bench-security.sh"

    priv rm -rf "$BENCH_HOME"
    priv mkdir -p "$BENCH_HOME"
    priv cp -R "$TMP/bench/." "$BENCH_HOME/"
    # Скрипт запускается от root, поэтому файлы должны принадлежать root, а не
    # пользователю, который запустил установщик.
    priv chown -R root:root "$BENCH_HOME"
    # скрипт при старте создаёт ./log; пусть папка уже существует
    priv mkdir -p "$BENCH_HOME/log"
    priv chmod 755 "$BENCH_HOME/docker-bench-security.sh"
    echo "$DB_REF" | "${SUDO[@]+"${SUDO[@]}"}" tee "$marker" >/dev/null
    ok "установлен ($DB_REF) в $BENCH_HOME"
}
step "Docker Bench for Security (проверка настроек Docker по CIS)"
if [ "$WANT_BENCH" -eq 1 ]; then install_docker_bench; else ok "пропущено (--skip-docker-bench)"; fi

# ------------------------------------------------------------ cast
fetch_source() {
    local dest="$TMP/src"
    mkdir -p "$dest"
    if [ "$LOCAL" -eq 1 ]; then
        local here
        here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
        [ -f "$here/pyproject.toml" ] || die "--local: рядом со скриптом нет pyproject.toml ($here)"
        tar -C "$here" --exclude=.venv --exclude=.git --exclude=__pycache__ --exclude='*.egg-info' \
            --exclude=build --exclude=.pytest_cache -cf - . | tar -C "$dest" -xf -
    else
        local url="${ARCHIVE_URL:-https://github.com/${REPO}/archive/${REF}.tar.gz}"
        download "$url" "$TMP/cast.tgz" || die "не удалось скачать $url (проверьте репозиторий и ветку)"
        tar -xzf "$TMP/cast.tgz" -C "$dest" --strip-components=1
        [ -f "$dest/pyproject.toml" ] || die "в скачанном архиве нет pyproject.toml"
    fi
}

# Размер архива GitHub часто неизвестен. Показываем реальные байты и время.
cast_status() {
    stop_status
    if [ ! -t 2 ] || [ "${TERM:-}" = dumb ]; then
        printf '    %s\n' "$1"
        return
    fi
    (
        local frames='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏' i=0 size="" bytes
        while :; do
            if [ "${2:-}" = download ] && [ -f "$TMP/cast.tgz" ]; then
                bytes=$(stat -c %s "$TMP/cast.tgz" 2>/dev/null || echo 0)
                size=" · $((bytes / 1024)) КиБ"
            fi
            printf '\r\033[K    %s%s%s %s%s · %d с' "$G" "${frames:i%10:1}" "$Z" "$1" "$size" "$((SECONDS - started))" >&2
            i=$((i + 1))
            sleep 0.12
        done
    ) &
    status_pid=$!
}

install_cast() {
    if [ "$DRY" -eq 1 ]; then
        printf '    [dry-run] получить исходники (%s), создать %s/venv, pip install\n' \
            "$([ "$LOCAL" -eq 1 ] && echo "локальная папка" || echo "${ARCHIVE_URL:-github.com/${REPO}@${REF}}")" "$CAST_HOME"
        printf '    [dry-run] ссылки %s/cast и %s/sarbar -> %s/venv/bin/\n' "$BIN_DIR" "$BIN_DIR" "$CAST_HOME"
        return
    fi
    local started=$SECONDS src="$TMP/src" python="$CAST_HOME/venv/bin/python"
    if [ "$LOCAL" -eq 1 ]; then
        cast_status "Копирую локальные исходники cast"
    else
        cast_status "Скачиваю исходники cast ($REF)" download
    fi
    fetch_source
    cast_status "Готовлю окружение Python"
    priv mkdir -p "$CAST_HOME"
    if ! python_ok "$python" || ! "$python" -m pip --version >/dev/null 2>&1; then
        priv "$PY" -m venv "$CAST_HOME/venv" || die "не удалось создать окружение Python с pip"
    fi
    cast_status "Устанавливаю cast и зависимости"
    priv "$python" -m pip install --quiet --progress-bar off --upgrade "$src"
    stop_status
    if [ -f "$src/demo/demo.sh" ] && [ -d "$src/demo/files" ]; then
        priv mkdir -p "$CAST_HOME/demo"
        priv cp -R "$src/demo/." "$CAST_HOME/demo/"
        ok "демо и примеры установлены"
    fi
    ok "cast установлен в $CAST_HOME/venv"

    local name dest target
    for name in cast sarbar; do
        dest="$BIN_DIR/$name"; target="$CAST_HOME/venv/bin/$name"
        if [ -e "$dest" ] || [ -L "$dest" ]; then
            if [ "$(readlink -f "$dest")" = "$(readlink -f "$target")" ]; then
                ok "$dest уже указывает на cast"; continue
            fi
            if [ "$FORCE" -eq 1 ]; then
                priv rm -f "$dest"
            else
                warn "$dest уже существует и это не cast — не трогаю (перезаписать: --force)"
                continue
            fi
        fi
        priv ln -s "$target" "$dest"
        ok "команда $name -> $target"
    done
}
step "cast"
install_cast
if [ "$WANT_DOCKER" -eq 1 ]; then install_compose; fi

# ------------------------------------------------------------ итог
step "Проверка результата"
if [ "$DRY" -eq 1 ]; then
    ok "dry-run: ничего не изменено"
    exit 0
fi

"$CAST_HOME/venv/bin/python" - <<'PY'
from cast.scanners import ALL_SCANNERS
import sys
tty = sys.stdout.isatty()
for cls in ALL_SCANNERS:
    s = cls()
    found = s.is_available()
    mark = ("\033[32m✓\033[0m" if tty else "✓") if found else ("\033[31m✗\033[0m" if tty else "✗")
    print(f"    {mark} {s.name:<13} {'найден' if found else 'НЕ найден'}")
PY

for name in cast sarbar; do
    found="$(command -v "$name" || true)"
    if [ -n "$found" ] && [ "$(readlink -f "$found")" != "$(readlink -f "$CAST_HOME/venv/bin/$name")" ]; then
        warn "в PATH раньше стоит другая команда '$name': $found"
        if [ "$found" = "$BIN_DIR/$name" ]; then
            warn "это не cast. Заменить её нашей: перезапустите установщик с --force"
        else
            warn "вероятно, это старая установка: удалите её (см. README) или запускайте $BIN_DIR/$name"
        fi
        warn "точно наш cast: $CAST_HOME/venv/bin/$name"
    fi
done

ok "версия: $("$CAST_HOME/venv/bin/cast" -v 2>/dev/null || echo неизвестна)"
printf '\n%sГотово.%s Попробуйте: cast -h или cast engines\n' "$G$B" "$Z"
if command -v docker >/dev/null 2>&1; then
    printf 'Для проверки Docker-хоста: sudo cast scan host\n'
fi

if [ -f "$CAST_HOME/demo/demo.sh" ]; then
    printf 'Запуск демо от обычного пользователя: cast demo\n'
    printf 'Демо само запросит sudo. Вступать в группу docker не требуется.\n'
fi
if [ -f /etc/profile.d/cast.sh ]; then
    warn "Старая настройка /etc/profile.d/cast.sh сохранена. Проверьте TRIVY_CACHE_DIR перед переносом базы."
fi
