"""Сборка модели локального проекта через Compose CLI. Контейнеры не создаются."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from cast.scanners.base import ScannerError


def compose_command():
    bundled = Path(sys.prefix) / "bin/docker-compose"
    candidates = [[str(bundled)], ["docker-compose"], ["docker", "compose"]]
    for cmd in candidates:
        if not shutil.which(cmd[0]):
            continue
        try:
            proc = subprocess.run([*cmd, "config", "--help"], capture_output=True,
                                  text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if proc.returncode == 0 and "--no-env-resolution" in proc.stdout:
            return cmd
    raise ScannerError("Нужен Docker Compose с поддержкой config --no-env-resolution. "
                       "Обновите cast через install.sh или используйте --raw-compose.")


def model(target):
    files = [Path(f).expanduser().absolute() for f in [target.value, *target.compose_files]]
    command = compose_command()
    flags = []
    for path in files:
        flags += ["-f", str(path)]
    for name in target.compose_env:
        path = Path(name).expanduser().absolute()
        if not path.is_file():
            raise ScannerError(f"Файл переменных не найден: {path}")
        flags += ["--env-file", str(path)]
    for profile in target.compose_profiles or ["*"]:
        flags += ["--profile", profile]
    if not re.search("[a-zA-Z0-9]", files[0].parent.name):
        flags += ["--project-name", "cast"]
    cmd = [*command, *flags, "config", "--format", "json", "--no-env-resolution"]
    # Список файлов всегда явный. Чужой COMPOSE_FILE не должен подменять цель.
    env = os.environ.copy()
    for key in ("COMPOSE_FILE", "COMPOSE_PROFILES", "COMPOSE_ENV_FILES", "COMPOSE_DISABLE_ENV_FILE"):
        env.pop(key, None)
    try:
        proc = subprocess.run(cmd, cwd=files[0].parent, capture_output=True,
                              text=True, errors="replace", timeout=45, env=env)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ScannerError(f"Не удалось прочитать проект Compose: {exc}") from exc
    missing = sorted(set(re.findall(r'"([A-Za-z_][A-Za-z_0-9]*)" variable is not set',
                                    proc.stderr.replace('\\"', '"'))))
    if missing:
        raise ScannerError("Не заданы переменные Compose: " + ", ".join(missing)
                           + ". Укажите их в .env или через --env-file.")
    if proc.returncode:
        # Не переносим содержимое .env и произвольные значения из stderr в отчёт.
        lines = re.findall(r"line [0-9]+|services\.[\w.-]+", proc.stderr)
        where = f" ({lines[-1]})" if lines else ""
        raise ScannerError(f"Docker Compose не смог собрать конфигурацию{where}. "
                           "Проверьте синтаксис, обязательные переменные, зависимости и профили "
                           "командой docker compose config -q.")
    try:
        project_data = json.loads(proc.stdout)
        services = project_data["services"]
    except (ValueError, KeyError, TypeError) as exc:
        raise ScannerError("Docker Compose не вернул модель services") from exc
    if not isinstance(services, dict) or not services or not all(isinstance(s, dict) for s in services.values()):
        raise ScannerError("Нет активных сервисов Compose. Проверьте profiles и services.")
    # Compose по умолчанию именует собранный образ <проект>-<сервис>.
    # Обращаемся только к локальному Docker, не ищем эти имена в реестре.
    project = project_data.get("name")
    for name, service in services.items():
        if project and "build" in service and not service.get("image"):
            service["image"] = f"{project}-{name}"
    return services


def scan_project(scanner, binary, target):
    target.compose_checked.clear()
    target.compose_errors.clear()
    scanner.ui.say("собираю итоговую конфигурацию Docker Compose")
    services = model(target)
    # Не сохраняем environment, команды, параметры сборки и значения секретов.
    keys = {"image", "privileged", "volumes", "network_mode", "pid", "cap_add", "ipc",
            "security_opt", "user", "devices", "userns_mode", "uts", "ports", "cgroup"}
    clean = {name: {k: v for k, v in svc.items() if k in keys} for name, svc in services.items()}
    for name, svc in services.items():
        for hook in ("post_start", "pre_stop"):
            clean[name][hook] = [{"privileged": h.get("privileged", False)}
                                 for h in svc.get(hook) or [] if isinstance(h, dict)]
    with tempfile.TemporaryDirectory(prefix="cast-compose-") as work:
        path = Path(work) / "compose.json"
        path.write_text(json.dumps({"services": clean}), encoding="utf-8")
        findings = scanner._scan_compose(binary, path)
    for finding in findings:
        finding.location = target.label
    target.compose_checked.append("Сервисы Compose: " + ", ".join(services))
    if target.compose_mode == "config":
        target.compose_checked.append("Образы пропущены по --skip-images.")
        return findings

    jobs = {}
    for name, svc in services.items():
        image = svc.get("image")
        if not image:
            target.compose_errors.append(f"{name}: нет имени готового образа. Для build укажите "
                                         "image и заранее соберите образ. cast не выполняет сборку.")
            continue
        if not isinstance(image, str) or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.:/@-]*", image):
            target.compose_errors.append(f"{name}: некорректная или неподдерживаемая ссылка на образ.")
            continue
        platform = svc.get("platform") or ""
        if not isinstance(platform, str) or (platform and not re.fullmatch(r"[\w.-]+/[\w.-]+(?:/[\w.-]+)?", platform)):
            target.compose_errors.append(f"{name}: не удалось определить платформу образа.")
            continue
        policy = svc.get("pull_policy")
        source = ("docker" if "build" in svc or policy in ("never", "build") else
                  "remote" if policy == "always" else "")
        jobs.setdefault((image, platform, source), []).append(name)
    if jobs:
        try:
            scanner._ensure_db(binary)
        except ScannerError as exc:
            target.compose_errors.append(f"Образы не проверены. {exc}")
            return findings
    for (image, platform, source), names in jobs.items():
        label = f"{', '.join(names)} → {image}" + (f" ({platform})" if platform else "")
        scanner.ui.say(f"проверяю пакеты {label}")
        cmd = [binary, "image", "--format", "json", "--skip-db-update", "--scanners", "vuln"]
        if platform:
            cmd += ["--platform", platform]
        if source:
            cmd += ["--image-src", source]
        try:
            raw = scanner._run([*cmd, image])
            try:
                payload = json.loads(raw)
            except ValueError as exc:
                raise ScannerError("неверный JSON от Trivy") from exc
            if not isinstance(payload, dict) or not payload.get("Results"):
                target.compose_errors.append(f"{label}: Trivy не вернул сведений о пакетах образа.")
                continue
            rows = scanner._parse(raw)
        except ScannerError as exc:
            reason = re.sub(r"https?://\S+", "<URL>", str(exc))
            if source == "docker":
                reason = "нужен локальный образ и доступ к Docker (build или pull_policy). " + reason
            target.compose_errors.append(f"{label}: {reason}")
            continue
        for row in rows:
            row.location = label + (f" · {row.location}" if row.location else "")
        findings.extend(rows)
        target.compose_checked.append(f"{label} · замечаний по пакетам: {len(rows)}")
    return findings
