"""
Обёртка над Trivy (https://github.com/aquasecurity/trivy).

Trivy ищет известные CVE в пакетах образа (статический анализ: слои, ОС,
зависимости). Мы вызываем его в режиме --format json, чтобы получить
машиночитаемый вывод вместо красивой таблички для терминала, и сами
парсим этот JSON в нашу единую схему Finding.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import time
import subprocess
import tarfile
import threading
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from cast.models import Finding, Severity
from cast.scanners.base import Scanner, ScannerError
from cast.targets import is_dockerfile_name
from cast.utils import find_all_binaries, find_binary

TRIVY_INSTALL_HINT = (
    "https://aquasecurity.github.io/trivy/latest/getting-started/installation/"
)


def _deadline_detail(stderr: str) -> str:
    line = next((line for line in reversed(stderr.splitlines())
                 if "context deadline exceeded" in line.lower()), "context deadline exceeded")
    # Не записываем в журнал временные ссылки с параметрами доступа к слоям.
    return re.sub(r"https?://\S+", "<URL>", line)[-400:]


def _explain_failure(returncode: int, stderr: str) -> str:
    """Trivy при сбое печатает длинную простыню. Узнаём типовые причины и
    говорим по-человечески, что делать; для остального — короткий хвост."""
    text = stderr or ""
    if "permission denied while trying to connect to the docker" in text.lower():
        return (
            "нет доступа к Docker. Запустите через sudo (sudo cast scan ...) или "
            "добавьте себя в группу docker: sudo usermod -aG docker $USER "
            "(затем перелогиньтесь)"
        )
    low = text.lower()
    if "no space left on device" in low:
        where = re.search(r"(/\S+?):? no space left on device", text)
        tmp = os.environ.get("TMPDIR") or "/tmp"
        if where and where.group(1).startswith(tmp.rstrip("/") + "/"):
            # при проверке rootfs и ВМ Trivy распаковывает файлы во временную папку,
            # а /tmp часто маленький tmpfs
            return (
                f"закончилось место во временной папке {tmp} (Trivy пишет туда при проверке: "
                f"{where.group(1)}). Проверьте df -h {tmp} и запустите с временной папкой на "
                "большом диске: TMPDIR=~/tmp-trivy cast scan ... (папку создайте заранее)"
            )
        return (
            "на диске закончилось место. Trivy хранит базу уязвимостей в "
            f"{_db_dir()}. Проверьте df -h, освободите место и повторите"
        )
    if "cache may be in use by another process" in low:
        return (
            "кэш Trivy занят другим процессом (возможно, предыдущий запуск ещё "
            "не завершился). Проверьте: pgrep -a trivy — и дождитесь или "
            "завершите его (sudo pkill trivy)"
        )
    if "could not parse reference" in low:
        return "некорректное имя образа — укажите имя:тег, например alpine:3.19"
    if "context deadline exceeded" in low:
        return "Истекло время проверки. Trivy: " + _deadline_detail(text)
    if "unable to find the specified image" in text:
        return "образ не найден ни локально, ни в реестре — проверьте имя и тег"
    if "kubeconfig" in low or "k8s cluster" in low or "kubernetes cluster" in low:
        tail = " ".join(text.split())[-300:]
        if "localhost:8080" in low and "connection refused" in low:
            return ("Kubernetes не отвечает на localhost:8080. Проверьте адрес API в текущем "
                    "контексте KUBECONFIG или ~/.kube/config и доступ к кластеру "
                    "(kubectl cluster-info). Для демо без кластера есть --skip-cluster.")
        return ("нет доступа к кластеру Kubernetes (нет kubeconfig или кластер не отвечает; "
                f"проверьте kubectl cluster-info). Trivy сообщил: {tail}")
    tail = " ".join(text.split())[-300:]
    return f"trivy завершился с кодом {returncode}: {tail}"


def _is_oci_only_archive(path: Path) -> bool:
    """В архиве есть index.json (OCI-layout), но нет manifest.json (как у docker save)."""
    try:
        with tarfile.open(path) as tar:
            names = {m.name.lstrip("./") for m in tar.getmembers()}
    except (tarfile.TarError, OSError, EOFError):
        return False
    return "index.json" in names and "manifest.json" not in names


_REPEATED_PREFIX = re.compile(r"^([\w.+-]+): (?=\1: )", re.IGNORECASE)


def _vuln_title(vuln: dict) -> str:
    """Название CVE. В базе Trivy у части записей имя пакета повторено дважды
    («util-linux: util-linux: failed …», «django: Django: …») — оставляем одно."""
    title = vuln.get("Title") or vuln.get("VulnerabilityID", "")
    return _REPEATED_PREFIX.sub("", title)


def _vuln_location(vuln: dict, resource: str | None, target_name: str | None) -> str | None:
    """Где найден уязвимый пакет: PkgPath, если Trivy его дал (у rootfs все venv'ы с pip —
    один Target «Python», различаются только путём), иначе Target."""
    path = vuln.get("PkgPath")
    if not path:
        return target_name
    return f"{resource}: {path}" if resource else path


_LOG_ATTR_RE = re.compile(r'(\w+)=("[^"]*"|\S+)')


def _log_fields(line: str) -> tuple[str, dict[str, str]]:
    """Строка журнала Trivy: время, уровень, сообщение, key=value через табуляцию."""
    parts = line.rstrip("\n").split("\t")
    message = parts[2] if len(parts) >= 3 else line
    attrs = {k: v.strip('"') for k, v in _LOG_ATTR_RE.findall(" ".join(parts[3:]))}
    return message, attrs


def _narration(line: str) -> str | None:
    """Что сказать пользователю по строке журнала Trivy (None — ничего)."""
    message, attrs = _log_fields(line)
    if "Detecting vulnerabilities" in message and attrs.get("pkg_num"):
        name = re.match(r"\[([^\]]+)\]", message)
        os_name = f"{name.group(1)} {attrs.get('os_version', '')}".strip() if name else "ОС"
        return f"проверяю {attrs['pkg_num']} пакетов ОС ({os_name}) по базе уязвимостей"
    if "Number of language-specific files" in message and attrs.get("num", "0") != "0":
        return f"проверяю файлы зависимостей языков: {attrs['num']}"
    if "Detected OS" in message:
        fam = attrs.get("family", "")
        ver = attrs.get("version", "")
        return f"образ распакован, ОС: {fam} {ver}".strip()
    return None


# Полоса загрузки Trivy: "58.20 MiB / 128.46 MiB [-----] 45.30% 1.07 MiB p/s 1m5s"
_BAR_RE = re.compile(
    r"([\d.]+ ?[KMGT]?i?B) / ([\d.]+ ?[KMGT]?i?B) \[[^\]]*\]\s+([\d.]+)%(?:\s+([\d.]+ ?[KMGT]?i?B) p/s)?"
)


def _parse_bar(chunk: str) -> tuple[float, str] | None:
    """Достать из куска вывода Trivy долю загрузки и подпись; None — это не полоса."""
    found = _BAR_RE.findall(chunk)
    if not found:
        return None
    done, total, percent, speed = found[-1]
    label = f"{done} / {total}" + (f", {speed}/с" if speed else "")
    return min(1.0, float(percent) / 100), label


def _download(cmd: list[str], on_progress, timeout: int = 1800) -> tuple[int, str]:
    """Запустить загрузку базы так, чтобы Trivy считал терминал настоящим и рисовал полосу
    (через pty), прочитать её и отдать на отрисовку нашему индикатору.
    Возвращает (код возврата, последняя строка вывода без полосы — для сообщения об ошибке)."""
    import pty
    import select

    master, slave = pty.openpty()
    try:
        proc = subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=slave,
            close_fds=True,
        )
    finally:
        os.close(slave)
    deadline = time.monotonic() + timeout
    pending = ""
    last_text = ""
    try:
        while True:
            if time.monotonic() > deadline:
                proc.kill()
                raise subprocess.TimeoutExpired(cmd, timeout)
            ready, _, _ = select.select([master], [], [], 0.5)
            if not ready:
                if proc.poll() is not None:
                    break
                continue
            try:
                data = os.read(master, 4096)
            except OSError:      # Linux: pty закрыт, процесс завершился
                break
            if not data:
                break
            pending += data.decode("utf-8", "replace")
            parts = re.split(r"[\r\n]", pending)
            pending = parts.pop()
            for part in parts + ([pending] if _BAR_RE.search(pending) else []):
                bar = _parse_bar(part)
                if bar:
                    on_progress(*bar)
                elif part.strip():
                    last_text = _log_fields(part)[0].strip()
    finally:
        os.close(master)
    return proc.wait(), last_text


# Долгие цели: корень / или образ диска целиком Trivy за свои 5 минут по умолчанию
# не успевает (на / он ещё и качает Java DB, если находит .jar). Им даём 30 минут.
SLOW_KINDS = ("rootfs", "vm", "repo", "cluster")
SLOW_TIMEOUT = "30m"


def _wait_limit(cmd: list[str]) -> int:
    """Сколько ждать Trivy, секунд: на 5 минут дольше его собственного --timeout
    (чтобы ошибку о нехватке времени сообщил сам Trivy), без --timeout — 10 минут."""
    if "--timeout" in cmd:
        value = cmd[cmd.index("--timeout") + 1]
        if value.endswith("m") and value[:-1].isdigit():
            return int(value[:-1]) * 60 + 300
    return 600


def _exec(cmd: list[str], on_line=None) -> tuple[int, str, str]:
    """Запустить команду, читая stderr построчно. Возвращает (код, stdout, stderr).
    Ограничение по времени больше, чем у самого Trivy (у него по умолчанию 5 минут)."""
    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    out_parts: list[str] = []
    err_parts: list[str] = []

    def read_out():
        out_parts.append(proc.stdout.read())

    def read_err():
        for line in proc.stderr:
            err_parts.append(line)
            if on_line:
                on_line(line)

    threads = [threading.Thread(target=read_out, daemon=True),
               threading.Thread(target=read_err, daemon=True)]
    for th in threads:
        th.start()
    try:
        proc.wait(timeout=_wait_limit(cmd))
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise
    for th in threads:
        th.join(timeout=5)
    return proc.returncode, "".join(out_parts), "".join(err_parts)


def cache_dir() -> Path | None:
    """Без явного переопределения путь выбирает сам Trivy."""
    env = os.environ.get("CAST_CACHE_DIR") or os.environ.get("TRIVY_CACHE_DIR")
    return Path(env) if env else None


def _db_dir() -> Path:
    return (cache_dir() or Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "trivy") / "db"


def _db_needs_update() -> bool:
    """Нужно ли скачать (или обновить) базу уязвимостей. Решаем сами заранее, чтобы
    честно показать скачивание отдельно от проверки: базы нет или истёк NextUpdate."""
    db = _db_dir()
    if not (db / "trivy.db").exists():
        return True
    try:
        next_update = json.loads((db / "metadata.json").read_text(encoding="utf-8"))["NextUpdate"]
        due = datetime.fromisoformat(next_update.replace("Z", "+00:00"))
        return datetime.now(timezone.utc) >= due
    except (OSError, ValueError, KeyError, TypeError):
        return True


def _with_cache(cmd: list[str]) -> list[str]:
    # TRIVY_CACHE_DIR наследуется процессом Trivy напрямую.
    cd = os.environ.get("CAST_CACHE_DIR")
    return [cmd[0], "--cache-dir", str(cd), *cmd[1:]] if cd else cmd


class TrivyScanner(Scanner):
    name = "trivy"
    scope = "image"
    targets = {"image", "fs", "dockerfile", "container",
               "archive", "config", "rootfs", "repo", "sbom", "vm", "cluster"}
    # Для контейнера Trivy по умолчанию не запускается (там главный — Docker Bench);
    # его можно добавить флагом -e trivy: тогда проверится образ этого контейнера.
    default_targets = {"image", "fs", "dockerfile",
                       "archive", "config", "rootfs", "repo", "sbom", "vm", "cluster"}
    description = ("уязвимости в пакетах образа, зависимости и секреты в папке, ошибки "
                   "конфигурации (Dockerfile, Kubernetes, Terraform, Helm, CloudFormation), "
                   "SBOM, git-репозитории, корневые ФС, образы ВМ и кластер Kubernetes")

    progress_hint = "проверяю"

    def is_available(self) -> bool:
        try:
            find_binary("trivy", TRIVY_INSTALL_HINT)
            return True
        except Exception:
            return False

    def version(self, binary: str | None = None) -> str | None:
        try:
            binary = binary or find_binary("trivy", TRIVY_INSTALL_HINT)
            out = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=20)
        except Exception:
            return None
        match = re.search(r"Version:\s*(\S+)", out.stdout or "")
        return match.group(1) if match else None

    def other_copies(self) -> list[tuple[str, str | None]]:
        return [(path, self.version(path)) for path in find_all_binaries("trivy")[1:]]

    def path(self) -> str | None:
        try:
            return find_binary("trivy", TRIVY_INSTALL_HINT)
        except Exception:
            return None

    def scan_image(self, image: str) -> list[Finding]:
        binary = find_binary("trivy", TRIVY_INSTALL_HINT)
        raw_json = self._run_trivy(binary, image)
        return self._parse(raw_json)

    def scan_target(self, target) -> list[Finding]:
        binary = find_binary("trivy", TRIVY_INSTALL_HINT)
        if target.kind == "dockerfile":
            self.ui.say("проверяю Dockerfile")
            return self._parse(self._scan_dockerfile(binary, Path(target.value).expanduser()))
        if target.kind == "config" and target.subtype == "docker-compose":
            self.ui.say("проверяю Docker Compose по правилам Rego проекта cast")
            if target.compose_mode != "raw":
                from cast.compose import scan_project
                return scan_project(self, binary, target)
            return self._scan_compose(binary, Path(target.value).expanduser())
        if target.kind == "config":
            # только ошибки конфигурации: база уязвимостей не нужна
            self.ui.say(f"проверяю конфигурацию {target.value}")
            return self._parse(self._run([binary, "config", "--quiet", "--format", "json",
                                          str(Path(target.value).expanduser())]))
        if target.kind not in self.targets:
            raise ScannerError(f"trivy не умеет проверять цель типа «{target.kind}»")

        # Сначала база уязвимостей — отдельным шагом и с настоящей полосой загрузки,
        # потом сама проверка: пользователь видит то, что происходит на самом деле.
        self._ensure_db(binary)
        if target.kind == "image":
            if getattr(target, "image_missing", False):
                self.ui.say(f"скачиваю образ {target.value} из реестра")
            else:
                self.ui.say(f"открываю образ {target.value}")
            return self._parse(self._run_trivy(binary, target.value))
        if target.kind == "container":
            self.ui.say(f"открываю образ контейнера ({target.image_name})")
            # контейнер = его образ; ID образа точнее имени (тег мог уехать на другой образ)
            return self._parse(self._run_trivy(binary, target.image_ref or target.image_name))
        if target.kind == "fs":
            self.ui.say(f"читаю файлы папки {target.value}")
            # misconfig включаем явно, чтобы заодно проверялся Dockerfile внутри папки
            cmd = [binary, "fs", "--format", "json", "--skip-db-update",
                   "--scanners", "vuln,secret,misconfig", target.value]
            return self._parse(self._run(cmd))
        # остальные цели — своей командой Trivy и с его набором проверок по умолчанию
        what = {
            "archive": f"открываю архив образа {target.value}",
            "rootfs": f"читаю корневую ФС {target.value}",
            "repo": f"скачиваю репозиторий {target.value}",
            "sbom": f"проверяю пакеты из SBOM {target.value}",
            "vm": f"открываю образ диска ВМ {target.value}",
            "cluster": "опрашиваю кластер Kubernetes",
        }[target.kind]
        self.ui.say(what)
        if target.kind == "archive" and _is_oci_only_archive(Path(target.value).expanduser()):
            return self._parse(self._scan_oci_archive(binary, target))
        if target.kind == "cluster" and os.getenv("CAST_DEMO_KIND") == "1":
            return self._parse(self._demo_cluster(binary))
        return self._parse(self._run(self.command(binary, target)))

    def _scan_compose(self, binary: str, path: Path) -> list[Finding]:
        """Проверяем только указанный YAML. PASS обязателен для контроля охвата."""
        policies = Path(__file__).resolve().parents[1] / "policies" / "compose"
        raw = self._run([binary, "config", "--quiet", "--format", "json",
                         "--skip-check-update", "--misconfig-scanners",
                         "json" if path.suffix.lower() == ".json" else "yaml",
                         "--config-check", str(policies), "--check-namespaces", "cast",
                         "--include-non-failures", str(path.resolve())])
        try:
            checks = [m for r in json.loads(raw).get("Results") or []
                      for m in r.get("Misconfigurations") or []
                      if (m.get("Namespace") or "").startswith("cast.compose.")]
        except (ValueError, AttributeError, TypeError) as exc:
            raise ScannerError("Ошибка формата отчёта Trivy по Compose") from exc
        expected = {f"CAST-CMP-{i:03d}" for i in range(20)}
        done = {m.get("ID") for m in checks if m.get("Status") in ("PASS", "FAIL")}
        if any(m.get("Status") not in {"PASS", "FAIL"} for m in checks):
            raise ScannerError("Trivy не смог однозначно проверить правила Compose.")
        if expected - done:
            raise ScannerError("Не все правила Compose выполнены. Проверьте YAML, версию "
                               "Trivy и наличие файлов Rego. Нет результатов: "
                               + ", ".join(sorted(expected - done)))
        if any(m.get("ID") == "CAST-CMP-000" and m.get("Status") != "PASS" for m in checks):
            raise ScannerError("В Compose нужен непустой раздел services с описаниями сервисов.")
        return self._parse(raw)

    def _demo_cluster(self, binary: str) -> str:
        """Один полный проход по временному kind, включая узел и образы."""
        cmd = [binary, "kubernetes", "--format", "json", "--skip-db-update",
               "--timeout", "10m", "--parallel", "2"]
        started = time.monotonic()
        stopped = threading.Event()
        phase = "подключение к API и запуск сборщика данных узла"

        def report(message):
            print(f"  Kubernetes · {message}", file=sys.stderr, flush=True)

        def observe(line):
            nonlocal phase
            if "Scanning K8s" in line:
                phase = "анализ ресурсов и образов"
                report(phase)
            self._narrate(line)

        def heartbeat():
            while not stopped.wait(30):
                report(f"{phase}, прошло {int(time.monotonic() - started)} с")

        report(f"{phase}. Лимит Trivy 10 мин.")
        timer = threading.Thread(target=heartbeat, daemon=True)
        timer.start()
        try:
            code, out, err = _exec(cmd, observe)
        except subprocess.TimeoutExpired as exc:
            raise ScannerError(f"Trivy остановлен через {exc.timeout:.0f} с. Этап: {phase}") from exc
        except OSError as exc:
            raise ScannerError(f"не удалось запустить trivy: {exc}") from exc
        finally:
            stopped.set()
            timer.join()
        if code != 0:
            detail = _explain_failure(code, err)
            if code == -9:
                detail = "процесс Trivy завершён сигналом SIGKILL. Проверьте журнал ядра на OOM"
            raise ScannerError(f"Этап: {phase}. {detail}")
        return out

    @staticmethod
    def command(binary: str, target) -> list[str]:
        """Команда Trivy для архива, rootfs, репозитория, SBOM, ВМ и кластера."""
        common = ["--format", "json", "--skip-db-update"]
        if target.kind in SLOW_KINDS:
            common += ["--timeout", SLOW_TIMEOUT]
        if target.kind == "archive":
            return [binary, "image", *common, "--input", str(Path(target.value).expanduser())]
        if target.kind == "cluster":
            return [binary, "kubernetes", *common]
        sub = {"rootfs": "rootfs", "repo": "repository", "sbom": "sbom", "vm": "vm"}[target.kind]
        value = target.value if target.kind == "repo" else str(Path(target.value).expanduser())
        return [binary, sub, *common, value]

    def _ensure_db(self, binary: str) -> None:
        if not _db_needs_update():
            return
        self.ui.say("скачиваю базу уязвимостей через Trivy")
        cmd = _with_cache([binary, "image", "--download-db-only"])
        try:
            returncode, tail = _download(cmd, self.ui.progress)
        except (subprocess.TimeoutExpired, OSError) as exc:
            returncode, tail = 1, str(exc)
        if returncode != 0 and not (_db_dir() / "trivy.db").exists():
            raise ScannerError(
                f"не удалось скачать базу уязвимостей ({tail or f'trivy завершился с кодом {returncode}'}). "
                "Проверьте интернет и свободное место: df -h"
            )
        # если база уже есть, но обновить не вышло (нет сети) — проверяем по имеющейся

    # -- внутренняя кухня, вынесена отдельно ради тестируемости --------

    def _scan_dockerfile(self, binary: str, path: Path) -> str:
        """trivy config принимает папку, а не файл, и узнаёт Dockerfile по имени.
        Поэтому кладём копию файла во временную папку под именем Dockerfile."""
        with tempfile.TemporaryDirectory() as tmp:
            name = path.name if is_dockerfile_name(path.name) else "Dockerfile"
            shutil.copy(path, Path(tmp) / name)
            return self._run([binary, "config", "--quiet", "--format", "json", tmp])

    def _scan_oci_archive(self, binary: str, target) -> str:
        """OCI-архив без manifest.json (podman save --format oci-archive, skopeo oci-archive:)
        trivy image --input принимает только папкой. Распаковываем во временную папку."""
        with tempfile.TemporaryDirectory() as tmp:
            try:
                with tarfile.open(Path(target.value).expanduser()) as tar:
                    # В старых сборках Python нет filter="data". В пустой
                    # каталог копируем только содержимое обычных файлов OCI.
                    for entry in tar:
                        relative = Path(entry.name)
                        if relative.is_absolute() or ".." in relative.parts:
                            raise tarfile.TarError("недопустимый путь в архиве OCI")
                        dest = Path(tmp) / relative
                        if entry.isdir():
                            dest.mkdir(parents=True, exist_ok=True)
                        elif entry.isfile():
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            with tar.extractfile(entry) as source, dest.open("xb") as output:
                                shutil.copyfileobj(source, output)
                        else:
                            raise tarfile.TarError("ссылки и специальные файлы в архиве OCI запрещены")
            except (tarfile.TarError, OSError) as exc:
                raise ScannerError(f"не удалось распаковать архив {target.value}: {exc}") from exc
            cmd = self.command(binary, target)
            return self._run([*cmd[:-1], tmp])

    def _run_trivy(self, binary: str, image: str) -> str:
        return self._run([binary, "image", "--format", "json", "--skip-db-update", image])

    def _run(self, cmd: list[str]) -> str:
        """Запуск Trivy. Его журнал (stderr) читаем на лету и пересказываем
        пользователю только то, что Trivy действительно сообщил."""
        try:
            returncode, stdout, stderr = _exec(_with_cache(cmd), self._narrate)
        except subprocess.TimeoutExpired as exc:
            raise ScannerError(
                f"trivy не уложился в {exc.timeout // 60:.0f} мин и был остановлен. "
                "Для большой цели (например, корня /) это бывает: повторите, уже скачанное "
                "берётся из кэша"
            ) from exc
        except OSError as exc:
            raise ScannerError(f"не удалось запустить trivy: {exc}") from exc
        if returncode != 0:
            raise ScannerError(_explain_failure(returncode, stderr))
        return stdout

    def _narrate(self, line: str) -> None:
        text = _narration(line)
        if text:
            self.ui.say(text)

    def _parse(self, raw_json: str) -> list[Finding]:
        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise ScannerError(f"не удалось разобрать JSON от trivy: {exc}") from exc

        # trivy kubernetes кладёт Results внутрь каждого ресурса кластера
        results = [(None, r) for r in data.get("Results", []) or []]
        for res in data.get("Resources", []) or []:
            where = "/".join(p for p in (res.get("Namespace"), res.get("Kind"), res.get("Name")) if p)
            results += [(where, r) for r in res.get("Results", []) or []]

        findings: list[Finding] = []
        for resource, result in results:
            layer_digest = None
            pkg_type = result.get("Type")
            target_name = result.get("Target")
            if resource:
                target_name = f"{resource}: {target_name}" if target_name else resource
            for vuln in result.get("Vulnerabilities", []) or []:
                layer = vuln.get("Layer") or {}
                layer_digest = layer.get("Digest") or layer_digest
                findings.append(
                    Finding(
                        source_tool=self.name,
                        check_id=vuln.get("VulnerabilityID", "UNKNOWN"),
                        title=_vuln_title(vuln),
                        severity=Severity.from_trivy(vuln.get("Severity", "")),
                        description=vuln.get("Description", ""),
                        package=vuln.get("PkgName"),
                        installed_version=vuln.get("InstalledVersion"),
                        fixed_version=vuln.get("FixedVersion"),
                        layer=layer_digest,
                        pkg_type=pkg_type,
                        location=_vuln_location(vuln, resource, target_name),
                        url=vuln.get("PrimaryURL"),
                        fix_status=vuln.get("Status"),
                    )
                )
            # ошибки конфигурации (Dockerfile, yaml, terraform ...)
            for mis in result.get("Misconfigurations", []) or []:
                if (mis.get("Status") or "FAIL").upper() == "PASS":
                    continue
                cause = mis.get("CauseMetadata") or {}
                line, end = cause.get("StartLine"), cause.get("EndLine")
                if line and end and end != line:
                    line = f"{line}-{end}"       # место целиком, как пишет сам Trivy: deploy.yaml:14-17
                where = f"{target_name}:{line}" if target_name and line else target_name
                code = [{"number": c.get("Number"), "content": c.get("Content") or "",
                         "is_cause": bool(c.get("IsCause"))}
                        for c in ((cause.get("Code") or {}).get("Lines") or []) if c.get("Number")]
                findings.append(
                    Finding(
                        source_tool=self.name,
                        check_id=mis.get("ID") or mis.get("AVDID") or "MISCONFIG",
                        title=mis.get("Title") or mis.get("Message") or "",
                        severity=Severity.from_trivy(mis.get("Severity", "")),
                        description=mis.get("Description") or mis.get("Message") or "",
                        package=None,
                        pkg_type="config",
                        location=where,
                        code_lines=code,
                        remediation=mis.get("Resolution") or None,
                        message=mis.get("Message") or None,
                        url=mis.get("PrimaryURL"),
                    )
                )
            # найденные секреты (пароли, ключи)
            for secret in result.get("Secrets", []) or []:
                line = secret.get("StartLine")
                where = f"{target_name}:{line}" if target_name and line else target_name
                findings.append(
                    Finding(
                        source_tool=self.name,
                        check_id=secret.get("RuleID") or "SECRET",
                        title=secret.get("Title") or "Найден секрет",
                        severity=Severity.from_trivy(secret.get("Severity", "")),
                        description=secret.get("Title") or "",
                        package=None,
                        pkg_type="secret",
                        location=where,
                    )
                )
        return findings
