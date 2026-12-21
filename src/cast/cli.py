"""
CLI — тонкий слой поверх pipeline.run_scan().

Вся логика анализа живёт в pipeline/scanners/scoring/dedup и ничего
не знает про argparse, терминал или печать. Это сознательное разделение —
та же самая run_scan() завтра может быть вызвана из дашборда без единой
правки в этом файле.

Команды scan, demo, engines и web.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import time
from pathlib import Path

from contextlib import contextmanager

from rich.console import Console
from rich.text import Text

from cast import __version__, state
from cast.context import ScanContext
from cast.scanners import ProgressUI
from cast.pipeline import EngineSelectionError, ScanResult, run_scan
from cast.report import console as console_report
from cast.report import html_report, json_report
from cast.scanners import ALL_SCANNERS
from cast.targets import KIND_TITLES, RESERVED_WORDS, Target, TargetError, resolve_target

HELP = """\
CAST — Container Automated Security Testing

Оболочка над Trivy и Docker Bench for Security. Выбирает движок под цель,
применяет правила Compose, приводит результаты к единому виду, убирает
дубли и расставляет приоритеты. Команда `sarbar` — псевдоним `cast`.

ИСПОЛЬЗОВАНИЕ
  cast scan ЦЕЛЬ [-e ДВИЖОК] [-f ФОРМАТ] [-o ФАЙЛ] [--requirements ПУТЬ]
                 [--top N]
  cast engines
  cast demo [basic|medium|all] [--pause] [--top N] [--skip-cluster] [--skip-repo]
  cast web [--local] [--port N] [--no-browser] [--reset-password] [--no-sudo]
  cast -h | -v

КОМАНДЫ
  scan      проверить цель и показать отчёт
  demo      запустить демонстрацию (справка: cast demo --help)
  engines   показать движки: установлены ли, версия, что умеют проверять
  web       открыть веб-интерфейс в браузере. Доступен с этой машины и с
            других машин сети (адреса печатаются при запуске); --local —
            только с этой. Порт 8765, занят — берётся следующий свободный.
            Вход по логину и паролю: при первом запуске cast спросит их и
            сохранит; --reset-password — задать заново. Запускается от root
            через sudo (host и Docker проверяются только от root);
            --no-sudo — от текущего пользователя

ЦЕЛЬ — что проверять (вид определяется по записи, угадывать не нужно)
  alpine:3.19, nginx      образ: любое имя без «./» и «/»
  3f2a9c1b7d4e            запущенный контейнер: ID из docker ps
  Dockerfile              Dockerfile (Dockerfile, Dockerfile.*, *.Dockerfile,
                          Containerfile)
  deploy.yaml, main.tf    конфигурация: Kubernetes, Terraform (.tf, .tf.json),
                          Helm (Chart.yaml), CloudFormation, docker-compose
  alpine.tar              архив образа (docker save): .tar, .tar.gz, .tgz
                          с manifest.json или index.json внутри
  sbom.cdx.json           SBOM: CycloneDX или SPDX (узнаётся по содержимому)
  disk.qcow2              образ диска ВМ: .vmdk, .qcow2, .vhd, .vhdx, .img, .raw
  ., ./app, ../x, /srv    папка: путь, начинающийся с «.», «/» или «~»
  /, ./rootfs             корневая ФС: папка, в которой есть etc/os-release
  ./chart                 Helm-чарт: папка, в которой есть Chart.yaml
  https://..., git@...    git-репозиторий (Trivy скачает его сам)
  host                    Docker-хост, то есть текущая машина
  cluster                 кластер Kubernetes из текущего контекста kubeconfig

  Порядок определения: зарезервированное слово, адрес репозитория, путь,
  существующий файл, ID запущенного контейнера, иначе имя образа.

  Явная запись, если автоопределение не подходит:
    cast scan image nginx           образ, даже если рядом есть папка nginx
    cast scan container ИМЯ|ID      контейнер по имени
    cast scan dockerfile ПУТЬ       Dockerfile с нестандартным именем
    cast scan fs ПУТЬ               папка (даже если в ней есть etc/os-release)
    cast scan compose ФАЙЛ [ФАЙЛ...]  итоговые настройки и образы Compose
      --env-file ФАЙЛ     переменные проекта (можно повторять)
      --profile ИМЯ       выбрать профиль (по умолчанию все)
      --skip-images       не скачивать и не проверять образы
      --raw-compose       только явные настройки одного файла без Docker Compose
    cast scan config ПУТЬ           файл или папка конфигурации
    cast scan rootfs ПУТЬ           корневая ФС
    cast scan archive ФАЙЛ          архив образа
    cast scan sbom ФАЙЛ             SBOM
    cast scan vm ФАЙЛ               образ диска ВМ
    cast scan repo АДРЕС            git-репозиторий
  Слова host, cluster, image, container, dockerfile, fs, config, rootfs,
  archive, sbom, vm, repo зарезервированы.

ПАРАМЕТРЫ cast scan
  -e, --engine ДВИЖОК     запустить только эти движки (через запятую):
                          trivy, docker-bench. Без флага движок выбирается
                          по цели
  -f, --format ФОРМАТ     сохранить отчёт файлом: html, json или html,json.
                          Файл создаётся в текущей папке, имя даётся само
  -o, --output ФАЙЛ       сохранить отчёт под своим именем; формат по
                          расширению (.html или .json)
  --requirements ПУТЬ     requirements.txt приложения: уязвимости в пакетах,
                          которые приложение реально использует, получают
                          более высокий приоритет
  --top N                 показать в консоли только N первых строк каждой
                          таблицы (по умолчанию все)
  -h, --help              показать эту справку
  -v, --version           показать версию

ЧЕМ ПРОВЕРЯЕТСЯ ЦЕЛЬ
  образ        trivy         уязвимости в пакетах
  папка        trivy         уязвимые зависимости, секреты, ошибки конфигурации
                             (в том числе Dockerfile внутри)
  Dockerfile   trivy         ошибки конфигурации
  конфигурация trivy         ошибки конфигурации (trivy config). Для
                             Docker Compose применяются правила Rego и проверяются образы
  архив образа trivy         уязвимости в пакетах, секреты (trivy image --input)
  корневая ФС  trivy         уязвимости в пакетах, секреты (trivy rootfs)
  репозиторий  trivy         уязвимые зависимости, секреты (trivy repository)
  SBOM         trivy         уязвимости в перечисленных пакетах (trivy sbom)
  образ ВМ     trivy         уязвимости в пакетах, секреты (trivy vm; в Trivy
                             экспериментально)
  кластер      trivy         уязвимости образов, ошибки конфигурации, секреты,
                             RBAC (trivy kubernetes; в Trivy экспериментально;
                             нужен доступ к кластеру, как у kubectl)
  контейнер    docker-bench  как запущен контейнер (CIS Docker Benchmark);
                             содержимое образа проверяет «-e trivy»
  host         docker-bench  настройки Docker-хоста (CIS Docker Benchmark):
                             весь скрипт, разделы 1–7, как при прямом запуске; в заголовке — Всего,
                             PASS/WARN/INFO/NOTE и Score (число самого скрипта)
  Самый первый cast scan заодно проверяет хост; потом — только cast scan host.

ОТЧЁТЫ
  Таблица в консоли печатается всегда. Файлы — только по флагу, в них попадают
  все находки, в том числе PASS у Docker Bench:
    -f html           отчёт для чтения в браузере
    -f json           данные для скриптов и дальнейшей обработки
    -f html,json      оба файла сразу
    -o отчёт.html     файл со своим именем

ПРИМЕРЫ
  cast scan alpine:3.19                 уязвимости пакетов образа
  cast scan 3f2a9c1b7d4e                как запущен контейнер
  cast scan 3f2a9c1b7d4e -e trivy       пакеты образа этого контейнера
  cast scan ./myapp --requirements requirements.txt
  cast scan deploy.yaml                 ошибки конфигурации Kubernetes
  cast scan main.tf                     ошибки конфигурации Terraform
  cast scan alpine.tar                  архив образа из docker save
  cast scan sbom.cdx.json               уязвимости по SBOM
  cast scan /                           корневая ФС текущей машины (долго, до 30 мин)
  cast scan https://github.com/aquasecurity/trivy-ci-test
  cast scan cluster                     кластер Kubernetes
  cast scan host -f html                проверка хоста с HTML-отчётом
  cast scan alpine -o alpine.json       JSON под своим именем

КОДЫ ВОЗВРАТА
  0   проверка выполнена, critical нет
  1   найдена критичная уязвимость (critical)
  2   проверка не выполнена: движок упал или цель указана неверно
  130 прервано по Ctrl+C

ПРАВА
  Docker и Docker Bench требуют доступа к демону Docker: запускайте через sudo
  или добавьте себя в группу docker.

ФАЙЛЫ И ПЕРЕМЕННЫЕ
  ~/.cache/trivy               штатный кэш Trivy (TRIVY_CACHE_DIR для обеих
                               команд, CAST_CACHE_DIR только для cast)
  /opt/docker-bench-security   Docker Bench (CAST_DOCKER_BENCH_DIR — другая
                               папка)
  CAST_STATE_DIR               где хранить отметку о первом запуске
  TMPDIR                       временная папка Trivy. На корне / он скачивает
                               туда Java DB (больше 700 МБ): если /tmp мал,
                               укажите папку на диске
"""


class _HelpAction(argparse.Action):
    """Единственная справка: -h у любой команды печатает её же."""

    def __init__(self, option_strings, dest=argparse.SUPPRESS, default=argparse.SUPPRESS, help=None):
        super().__init__(option_strings, dest=dest, default=default, nargs=0, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        print(HELP, end="")
        parser.exit()


def _russian_error(message: str) -> str:
    """Сообщения argparse по-русски. Незнакомое сообщение оставляем как есть, чтобы не потерять смысл."""
    m = re.match(r"argument КОМАНДА: invalid choice: '?([^' ]*)'? \(choose from (.*)\)", message)
    if m:
        wrong = m.group(1)
        text = f"нет команды «{wrong}». Команды: scan, demo, engines, web"
        if wrong in RESERVED_WORDS or wrong not in ("scan", "demo", "engines", "web"):
            text += f". Может быть, вы имели в виду: cast scan {wrong}"
        return text
    m = re.match(r"argument ([^:]+): invalid int value: '?([^']*)'?", message)
    if m:
        return f"{m.group(1)} ждёт целое число, а получено «{m.group(2)}»"
    m = re.match(r"argument ([^:]+): expected one argument", message)
    if m:
        return f"после {m.group(1)} нужно указать значение"
    m = re.match(r"unrecognized arguments: (.*)", message)
    if m:
        return f"неизвестный параметр: {m.group(1)}"
    m = re.match(r"ambiguous option: (\S+) could match (.*)", message)
    if m:
        return f"параметр {m.group(1)} подходит к нескольким: {m.group(2)}"
    return message


class _RuParser(argparse.ArgumentParser):
    """argparse пишет ошибки по-английски; cast говорит по-русски везде.
    Сокращения флагов выключены: иначе «--to 3» молча становилось «--top 3»."""

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)

    def error(self, message: str):
        self.exit(2, f"Ошибка: {_russian_error(message)}\nСправка: cast -h\n")


def build_parser() -> argparse.ArgumentParser:
    parser = _RuParser(prog="cast", usage="cast КОМАНДА ... (справка: cast -h)",
                                     add_help=False)
    subparsers = parser.add_subparsers(dest="command", metavar="КОМАНДА")
    parser.add_argument("-h", "--help", action=_HelpAction)
    parser.add_argument("-v", "--version", action="version", version=f"cast {__version__}")

    scan_parser = subparsers.add_parser("scan", add_help=False,
                                        usage="cast scan ЦЕЛЬ [параметры] (справка: cast -h)")
    scan_parser.add_argument("-h", "--help", action=_HelpAction)
    scan_parser.add_argument("target", nargs="*", metavar="ЦЕЛЬ")
    scan_parser.add_argument("-e", "--engine", metavar="ДВИЖОК")
    scan_parser.add_argument("-f", "--format", metavar="ФОРМАТ", default="console")
    scan_parser.add_argument("-o", "--output", type=Path, metavar="ФАЙЛ")
    scan_parser.add_argument("--env-file", action="append", default=[])
    scan_parser.add_argument("--profile", action="append", default=[])
    scan_parser.add_argument("--skip-images", action="store_true")
    scan_parser.add_argument("--raw-compose", action="store_true")
    scan_parser.add_argument("--requirements", type=Path, default=None, metavar="ПУТЬ")
    scan_parser.add_argument("--top", type=int, default=0, metavar="N")

    engines_parser = subparsers.add_parser("engines", add_help=False, usage="cast engines")
    engines_parser.add_argument("-h", "--help", action=_HelpAction)

    web_parser = subparsers.add_parser("web", add_help=False,
                                       usage="cast web [--local] [--port N] [--no-browser] [--reset-password] [--no-sudo]")
    web_parser.add_argument("-h", "--help", action=_HelpAction)
    web_parser.add_argument("--port", type=int, default=None, metavar="N")
    web_parser.add_argument("--local", action="store_true")
    web_parser.add_argument("--reset-password", action="store_true")
    web_parser.add_argument("--no-browser", action="store_true")
    web_parser.add_argument("--no-sudo", action="store_true")
    return parser


def _load_context(requirements_path: Path | None, console: Console) -> ScanContext:
    if requirements_path is None:
        return ScanContext.empty()
    if not requirements_path.exists():
        console.print(
            f"[yellow]⚠ Файл {requirements_path} не найден, "
            "контекстная приоритизация по зависимостям отключена.[/yellow]"
        )
        return ScanContext.empty()
    return ScanContext.from_requirements_file(requirements_path)


_TARGET_WORDS = {
    "image": "образ", "container": "контейнер", "dockerfile": "Dockerfile",
    "fs": "папку", "host": "Docker-хост", "archive": "архив образа",
    "config": "конфигурацию", "rootfs": "корневую ФС", "repo": "репозиторий",
    "sbom": "SBOM", "vm": "образ диска ВМ", "cluster": "кластер Kubernetes",
}


def cmd_engines(console: Console) -> int:
    console.print("Движки cast:\n")
    for cls in ALL_SCANNERS:
        engine = cls()
        kinds = ", ".join(KIND_TITLES[k] for k in KIND_TITLES if k in engine.targets)
        defaults = ", ".join(KIND_TITLES[k] for k in KIND_TITLES if k in engine.default_targets)
        if engine.is_available():
            console.print(
                f"[green]✓[/green] {engine.name:<13} {engine.version() or '?':<8} "
                f"{engine.path() or ''}"
            )
            for path, version in engine.other_copies():
                console.print(f"    [yellow]также установлен:[/yellow] {path} {version or ''}  "
                              "[dim](cast его не запускает: берёт первый найденный)[/dim]")
        else:
            console.print(f"[red]✗[/red] {engine.name:<13} [red]не установлен[/red] "
                          "(установка: sudo bash install.sh --local)")
        console.print(f"    {engine.description}")
        console.print(f"    умеет проверять: {kinds}")
        console.print(f"    запускается сам для: {defaults}\n")
    console.print("[dim]Выбрать движок вручную: cast scan ЦЕЛЬ -e trivy | -e docker-bench[/dim]")
    return 0


def _parse_formats(raw: str) -> list[str]:
    formats: list[str] = []
    for part in (raw or "console").split(","):
        part = part.strip().lower()
        if not part:
            continue
        if part not in ("console", "html", "json"):
            raise ValueError(f"неизвестный формат «{part}». Допустимо: html, json (можно оба через запятую)")
        if part != "console" and part not in formats:
            formats.append(part)
    return formats


def _auto_name(result: ScanResult, ext: str) -> Path:
    label = result.target.container_name if result.target and result.target.kind == "container" \
        else (result.target.value if result.target else result.image)
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", label).strip("-.")[:50] or "report"
    stamp = time.strftime("%Y-%m-%d_%H-%M-%S")
    return Path(f"cast-{result.kind}-{slug}-{stamp}.{ext}")


def _write_reports(result: ScanResult, formats: list[str], output: Path | None,
                   console: Console) -> None:
    jobs: list[tuple[str, Path]] = []
    if output is not None:
        ext = output.suffix.lower().lstrip(".")
        if ext not in ("html", "json"):
            raise ValueError("для -o укажите имя с расширением .html или .json")
        jobs.append((ext, output))
        formats = [f for f in formats if f != ext]
    for fmt in formats:
        jobs.append((fmt, _auto_name(result, fmt)))
    for fmt, path in jobs:
        (html_report if fmt == "html" else json_report).write(result, path)
        console.print(f"[dim]{fmt.upper()}-отчёт сохранён: {path}[/dim]")


def _scan_once(target: Target, engines, context, console: Console) -> ScanResult:
    """Один проход run_scan с индикатором: что делает какой движок."""
    status = console.status("[bold]Подготовка...[/bold]")
    current = {"engine": ""}

    class CliUI(ProgressUI):
        text = ""

        def say(self, text: str) -> None:
            self.text = text
            status.update(f"[bold]{current['engine']}[/bold] — {text}")

        def progress(self, fraction: float, label: str = "") -> None:
            width = 24
            filled = max(0, min(width, round(fraction * width)))
            bar = f"[green]{'█' * filled}[/green][dim]{'░' * (width - filled)}[/dim]"
            status.update(f"[bold]{current['engine']}[/bold] — {self.text}  {bar} "
                          f"{fraction * 100:3.0f}%  [dim]{label}[/dim]")

        @contextmanager
        def live(self):
            status.stop()   # пока Trivy рисует полосу загрузки, наш индикатор не мешает
            try:
                yield
            finally:
                status.start()

    def on_progress(event: str, scanner, detail: str = "") -> None:
        if event == "start":
            current["engine"] = scanner.name
            status.update(f"[bold]{scanner.name}[/bold] — {scanner.progress_hint or 'работаю'}")
        # итог и ошибки печатает отчёт: строка результата или красная плашка

    with status:
        return run_scan(target, context=context, on_progress=on_progress,
                        engines=engines, ui=CliUI())


def cmd_scan(args, console: Console) -> int:
    try:
        formats = _parse_formats(args.format)
        target = resolve_target(args.target)
        if target.subtype == "docker-compose":
            if args.raw_compose:
                if target.compose_files or args.env_file or args.profile:
                    raise TargetError("--raw-compose принимает один файл без --env-file и --profile")
            else:
                target.compose_mode = "config" if args.skip_images else "full"
                target.compose_env = args.env_file
                target.compose_profiles = args.profile
                target.notes = []
        elif args.env_file or args.profile or args.skip_images or args.raw_compose:
            raise TargetError("Параметры Compose требуют файл Docker Compose")
    except (ValueError, TargetError) as exc:
        console.print(f"[red]Ошибка:[/red] {exc}")
        return 2
    for note in target.notes:
        console.print(Text(f"ⓘ {note}", style="yellow"))

    engines = [e.strip() for e in args.engine.split(",") if e.strip()] if args.engine else None
    context = _load_context(args.requirements, console)

    try:
        result = _scan_once(target, engines, context, console)
    except EngineSelectionError as exc:
        console.print(f"[red]Ошибка:[/red] {exc}")
        return 2

    console_report.render(result, console=console, top=args.top)

    try:
        _write_reports(result, formats, args.output, console)
    except ValueError as exc:
        console.print(f"[red]Ошибка:[/red] {exc}")
        return 2

    if target.kind == "host":
        if not result.image_scan_failed:
            state.mark_host_checked()
    elif (engines is None and not result.primary_failed
          and os.environ.get("CAST_SKIP_AUTO_HOST") != "1" and not state.host_check_done()):
        console.print("[bold]Это первый запуск cast. Дополнительно проверяю Docker-хост.[/bold]")
        host_result = _scan_once(Target("host", "host"), None, ScanContext.empty(), console)
        if host_result.primary_failed:
            reason = "; ".join(detail for _, detail in host_result.skipped_scanners)
            console.print(Text(f"Дополнительная проверка хоста не выполнена. {reason}\n"
                               "Повторить отдельно: sudo cast scan host. "
                               "Код выхода относится к основной цели.", style="yellow"))
        else:
            console_report.render(host_result, console=console, top=args.top)
            state.mark_host_checked()

    if result.image_scan_failed or target.compose_errors:
        return 2
    return 1 if result.counts_by_severity["critical"] > 0 else 0


def cmd_demo(args: list[str]) -> int:
    import subprocess
    prefix = Path(sys.prefix)
    base = Path(__file__).resolve().parents[2]
    choices = [prefix / "share/cast/demo/demo.sh"]
    if prefix.name == "venv" and prefix.parent.name == "cast":
        choices.insert(0, prefix.parent / "demo/demo.sh")
    if (base / "pyproject.toml").is_file() and (base / "src/cast/cli.py").resolve() == Path(__file__).resolve():
        choices.insert(0, base / "demo/demo.sh")
    for script in choices:
        if script.is_file():
            try:
                env = os.environ.copy()
                executable = prefix / "bin/cast"
                if executable.is_file():
                    env["CAST"] = str(executable)
                return subprocess.run(["bash", str(script), *args], env=env).returncode
            except KeyboardInterrupt:
                return 130
            except OSError as exc:
                print(f"Не удалось запустить демо: {exc}", file=sys.stderr)
                return 2
    print("Демо не найдено. Повторите установку cast.", file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["demo"]:
        return cmd_demo(argv[1:])
    parser = build_parser()
    args = parser.parse_args(argv)
    console = Console()

    try:
        if args.command == "scan":
            return cmd_scan(args, console)
        if args.command == "engines":
            return cmd_engines(console)
        if args.command == "web":
            from cast.web.server import rerun_with_sudo, serve
            if not args.no_sudo and (code := rerun_with_sudo(console)) is not None:
                return code
            return serve(args.port or 8765, open_browser=not args.no_browser, console=console,
                         local=args.local, port_fixed=args.port is not None,
                         reset_password=args.reset_password)
    except KeyboardInterrupt:
        console.print("\n[yellow]Прервано пользователем.[/yellow]")
        return 130

    print(HELP, end="")
    return 0


def entry_point() -> None:
    """Используется в console_scripts (см. pyproject.toml): и cast, и sarbar
    указывают на одну и ту же функцию — вызывать утилиту можно любым из двух имён."""
    sys.exit(main())


if __name__ == "__main__":
    entry_point()
