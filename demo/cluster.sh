# Подключается из demo.sh. kind и kubeconfig остаются у обычного пользователя.
run_kind() {
    PATH="$WORK/kind-bin:$PATH" KIND_EXPERIMENTAL_PROVIDER=docker "$KIND_BIN" "$@"
}

prepare_cluster() {
    local arch url sum
    mkdir -m 700 "$WORK/kind-bin" || return 1
    KIND_BIN="$(command -v kind || true)"
    if [ -z "$KIND_BIN" ]; then
        case "$(uname -m)" in
            x86_64) arch=amd64 ;;
            aarch64|arm64) arch=arm64 ;;
            *) echo "Для этой архитектуры установите kind самостоятельно." >&2; return 1 ;;
        esac
        url="https://github.com/kubernetes-sigs/kind/releases/download/v0.24.0/kind-linux-$arch"
        KIND_BIN="$WORK/kind-bin/kind"
        say "  Скачиваю kind v0.24.0 и проверяю SHA-256"
        sum="$(curl -fsSL --retry 2 --connect-timeout 20 "$url.sha256sum")" || return 1
        sum="${sum%%[[:space:]]*}"
        [[ "$sum" =~ ^[0-9a-fA-F]{64}$ ]] || return 1
        curl -fL --progress-bar --retry 2 --connect-timeout 20 -o "$KIND_BIN" "$url" || return 1
        printf '%s  %s\n' "$sum" "$KIND_BIN" | sha256sum -c --quiet - || return 1
        chmod 700 "$KIND_BIN" || return 1
    fi
    if [ "${DOCKER[0]}" = sudo ]; then
        # kind вызывает docker через PATH. Привилегии требуются только клиенту Docker.
        printf '%s\n' '#!/bin/sh' 'PATH=${PATH#*:}; export PATH; exec sudo docker "$@"' > "$WORK/kind-bin/docker" || return 1
        chmod 700 "$WORK/kind-bin/docker" || return 1
    fi
    export KUBECONFIG="$WORK/kubeconfig"
    DEMO_KIND="cast-demo-$(tr -d '-' </proc/sys/kernel/random/uuid)" || return 1
    say "  Создаю временный кластер $DEMO_KIND (один узел)"
    run_kind create cluster --name "$DEMO_KIND" --kubeconfig "$KUBECONFIG" --wait 5m || return 1
    [ -s "$KUBECONFIG" ]
}
