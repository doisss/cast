"""Проверки bash-сценариев без сети, реального sudo, установки пакетов и контейнеров."""
import os
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]


def stub(path, body):
    path.write_text("#!/bin/bash\nset -eu\n" + body + "\n")
    path.chmod(0o755)


def installer(tmp_path, *args, python="ready", docker=False, fail_apt=False):
    # Изолируем PATH и заменяем абсолютные пути в тестовой копии скрипта.
    tools = tmp_path / "bin"
    tools.mkdir()
    for name in ("uname", "mktemp", "rm", "mkdir", "cp", "ln", "tar", "gzip", "perl",
                 "dirname", "readlink", "cat", "touch", "grep"):
        (tools / name).symlink_to(shutil.which(name))
    stub(tools / "id", "echo 0")
    stub(tools / "mkfs.ext4", "exit 1")
    stub(tools / "systemctl", "exit 0")
    stub(tools / "apt-get", """
echo "$*" >> "$HOME/apt"
if [ "$1" = update ]; then exit 0; fi
if [ "$FAIL_APT" = yes ]; then exit 100; fi
for pkg in "$@"; do
    case "$pkg" in
        python3) cp "$HOME/python" "$PATH/python3" ;;
        python3-venv) touch "$HOME/venv-ready" ;;
        docker.io) cp "$HOME/docker" "$PATH/docker" ;;
        curl) cp "$HOME/curl" "$PATH/curl" ;;
    esac
done
""")
    stub(tmp_path / "docker", 'if [ "$1" = compose ]; then echo --no-env-resolution; else echo Docker; fi')
    stub(tmp_path / "curl", "exit 99")
    stub(tmp_path / "python", """
case "$1" in
  -c) if [[ "$2" == *ensurepip* ]]; then test -f "$HOME/venv-ready"; fi ;;
  -m) if [ "$2" = venv ]; then
          mkdir -p "$3/bin"
          cp "$HOME/python" "$3/bin/python"
          cp "$HOME/python" "$3/bin/cast"
          cp "$HOME/python" "$3/bin/sarbar"
      fi ;;
  -) cat >/dev/null ;;
  *) echo Python ;;
esac
""")
    if python != "missing":
        shutil.copy(tmp_path / "python", tools / "python3")
    if python == "ready":
        (tmp_path / "venv-ready").touch()
    if docker:
        shutil.copy(tmp_path / "docker", tools / "docker")
    script = (ROOT / "install.sh").read_text()
    for system, local in [("/usr/bin/python3", tools / "python3"), ("/opt/cast", tmp_path / "opt"),
                          ("/usr/local/bin", tools), ("/opt/docker-bench-security", tmp_path / "bench")]:
        script = script.replace(system, str(local))
    src = tmp_path / "src"
    src.mkdir()
    (src / "install.sh").write_text(script)
    (src / "pyproject.toml").touch()
    shutil.copytree(ROOT / "demo", src / "demo")
    res = subprocess.run(["/bin/bash", "install.sh", "--local", "--skip-trivy",
                          "--skip-docker-bench", *args], cwd=src, text=True, capture_output=True,
                         env=dict(PATH=str(tools), HOME=str(tmp_path), TMPDIR=str(tmp_path),
                                  FAIL_APT="yes" if fail_apt else "no"), timeout=15)
    apt = tmp_path / "apt"
    return res, apt.read_text() if apt.exists() else ""


def test_clean_install(tmp_path):
    r, log = installer(tmp_path, python="missing")
    assert r.returncode == 0, r.stderr
    assert "python3 python3-venv" in log and "docker.io" in log and "curl" in log
    assert "DPkg::Lock::Timeout=120" in log and log.count("update") == 1
    assert "[1/4]" not in r.stdout and "[4/4]" not in r.stdout
    assert "Копирую локальные исходники cast" in r.stdout
    assert "Устанавливаю cast и зависимости" in r.stdout
    assert (tmp_path / "opt/demo/cluster.sh").is_file()
    assert (tmp_path / "opt/demo/files/deploy.yaml").is_file()
    assert (tmp_path / "bin/cast").is_file()


def test_only_venv_missing(tmp_path):
    r, log = installer(tmp_path, python="no-venv", docker=True)
    assert r.returncode == 0, r.stderr
    assert "-y python3-venv" in log and "docker.io" not in log


@pytest.mark.parametrize("flags", [("--no-python", "--no-docker"), ("--skip-python", "--skip-docker")])
def test_opt_out(tmp_path, flags):
    r, log = installer(tmp_path, *flags)
    assert r.returncode == 0, r.stderr
    assert "python3" not in log and "docker.io" not in log


def test_no_python_requires_runtime(tmp_path):
    r, log = installer(tmp_path, "--no-python", python="missing")
    assert r.returncode != 0 and "3.11" in r.stderr and not log


def test_apt_failure_stops_install(tmp_path):
    r, log = installer(tmp_path, python="missing", fail_apt=True)
    assert r.returncode != 0 and "дождитесь" in r.stderr
    assert "docker.io" not in log and not (tmp_path / "opt").exists()


def demo(tmp_path, *args, cluster=False, fail="", terminal=False, strict=False):
    stub(tmp_path / "sudo", 'export VIA_SUDO=1; exec "$@"')
    stub(tmp_path / "id", 'echo 1000')
    stub(tmp_path / "docker", """
echo "$*" >> "$HOME/calls"
case "$1" in
  info) if [ "$FAIL" = permission ]; then test "${VIA_SUDO:-}" = 1; fi ;;
  pull)
    if [ "$FAIL" = pull ]; then echo "TLS handshake timeout" >&2; exit 1; fi
    if [ -t 1 ]; then echo "TTY layers"; else echo "pipe layers"; fi ;;
  run) if [ "$FAIL" = run ]; then exit 1; fi; echo abcdef1234567890 ;;
  save) touch "$3" ;;
  create) echo 1234567890abcdef ;;
  export) tar -C "$HOME" -cf - etc ;;
esac
""")
    stub(tmp_path / "kind", """
echo "kind $*" >> "$HOME/calls"
if [ "$1" = create ]; then
    if [ "$FAIL" = kind ]; then exit 1; fi
    docker info
    echo test > "$KUBECONFIG"
fi
""")
    if fail in ("permission", "checksum"):
        (tmp_path / "kind").rename(tmp_path / "kind-download")
        stub(tmp_path / "curl", """
case "$*" in
    *.sha256sum) if [ "$FAIL" = checksum ]; then sha256sum /dev/null; else sha256sum "$HOME/kind-download"; fi ;;
    *) while [ "$1" != -o ]; do shift; done; cp "$HOME/kind-download" "$2" ;;
esac
""")
    stub(tmp_path / "cast", """
if [ "$1" = -v ]; then echo cast-test; exit; fi
test "$CAST_SKIP_AUTO_HOST" = 1 || exit 72
if [ "${2:-}" = cluster ] && [ ! -f "$HOME/config" ]; then
    test "${CAST_DEMO_KIND:-}" = 1 || exit 73
else
    test "${CAST_DEMO_KIND:-}" != 1 || exit 74
fi
if [ "${2:-}" = cluster ] && [ "$FAIL" = cluster ]; then exit 2; fi
if [ "${2:-}" = ./myapp ] || [[ "${2:-}" == https:* ]]; then exit 1; fi
exit 0
""")
    stub(tmp_path / "mkfs.ext4", "exit 0")
    stub(tmp_path / "truncate", 'touch "$3"')
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/os-release").touch()
    if cluster:
        (tmp_path / "config").write_text("current-context: test\n")
    env = dict(os.environ, HOME=str(tmp_path), PATH=f"{tmp_path}:/usr/bin:/bin",
               CAST=str(tmp_path / "cast"), TMPDIR=str(tmp_path), FAIL=fail,
               DEMO_RESULTS=str(tmp_path / "results"), DEMO_LOG=str(tmp_path / "log"),
               KUBECONFIG=f"{tmp_path}/missing:{tmp_path}/config")
    cmd = ["bash", str(ROOT / "demo/demo.sh"), *args]
    if strict:
        cmd = ["bash", str(ROOT / "realtests/run.sh"), "--require-all", *args]
    if terminal:
        import shlex
        cmd = ["script", "-qec", shlex.join(cmd), "/dev/null"]
    res = subprocess.run(cmd, env=env, cwd=tmp_path, text=True, capture_output=True, timeout=15)
    results = tmp_path / "results"
    rows = results.read_text().splitlines() if results.exists() else []
    return res, rows, (tmp_path / "calls").read_text()


@pytest.mark.parametrize("cluster,expected", [(True, 16), (False, 16)])
def test_demo_steps(tmp_path, cluster, expected):
    r, rows, calls = demo(tmp_path, cluster=cluster)
    assert r.returncode == 0, r.stdout + r.stderr
    assert len(rows) == expected
    assert [row.split("|")[1] for row in rows] == [
        "1" if i in (4, 13) else "0" for i in range(1, expected + 1)]
    assert ("kind create cluster" in calls) != cluster
    assert ("kind delete cluster" in calls) != cluster
    assert ("scan cluster --top 20" in rows[-1])
    assert "pull -q" not in calls and "pipe layers" in r.stdout
    assert "rm -f abcdef1234567890" in calls and "rm -f 1234567890abcdef" in calls
    assert not list(tmp_path.glob("cast-demo.*"))


def test_cluster_explicit_skip(tmp_path):
    _, rows, _ = demo(tmp_path, "--skip-cluster", cluster=True)
    assert len(rows) == 15 and not any("scan cluster" in row for row in rows)


def test_configured_cluster_failure_visible(tmp_path):
    _, rows, _ = demo(tmp_path, cluster=True, fail="cluster")
    assert len(rows) == 16 and rows[-1].split("|")[1] == "2"


def test_failed_pull(tmp_path):
    r, rows, calls = demo(tmp_path, fail="pull")
    assert r.returncode == 2 and "TLS handshake timeout" in r.stdout
    assert not rows and "run -d" not in calls


def test_existing_container_is_not_removed(tmp_path):
    r, rows, calls = demo(tmp_path, fail="run")
    assert r.returncode == 2 and not rows and "rm -f" not in calls


@pytest.mark.skipif(not shutil.which("script"), reason="нет util-linux script")
def test_pull_gets_terminal(tmp_path):
    r, rows, _ = demo(tmp_path, "basic", terminal=True)
    assert r.returncode == 0 and len(rows) == 6
    assert r.stdout.count("TTY layers") == 2
    assert "TTY layers" not in (tmp_path / "log").read_text()

@pytest.mark.parametrize("configured,failure,code", [(True, "", 0), (False, "", 0), (True, "cluster", 1)])
def test_full_run_requires_sixteen_completed_steps(tmp_path, configured, failure, code):
    r, _, _ = demo(tmp_path, cluster=configured, fail=failure, strict=True)
    assert r.returncode == code, r.stdout + r.stderr


def test_failed_kind_cleanup(tmp_path):
    r, rows, calls = demo(tmp_path, fail="kind")
    assert r.returncode != 0 and not rows
    assert "kind delete cluster" in calls and "Не удалось создать" in r.stdout + r.stderr


def test_bootstrap_no_docker_group(tmp_path):
    r, rows, calls = demo(tmp_path, fail="permission")
    assert r.returncode == 0 and len(rows) == 16, r.stdout + r.stderr
    assert "kind delete cluster" in calls


def test_bad_kind_checksum(tmp_path):
    r, rows, calls = demo(tmp_path, fail="checksum")
    assert r.returncode != 0 and not rows and "kind create" not in calls
