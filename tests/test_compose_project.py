"""Интеграция Compose, реальных политик Trivy и передачи параметров образов."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from cast import cli, compose
from cast.scanners.base import ScannerError
from cast.scanners.trivy import TrivyScanner
from cast.targets import resolve_target


def test_demo_forwards_args(monkeypatch):
    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 2)

    monkeypatch.setattr(subprocess, "run", run)
    assert cli.main(["demo", "medium", "--skip-cluster", "--top", "4"]) == 2
    assert calls[0][0] == "bash" and Path(calls[0][1]).name == "demo.sh"
    assert calls[0][2:] == ["medium", "--skip-cluster", "--top", "4"]


def test_demo_help():
    assert cli.main(["demo", "--help"]) == 0


@pytest.fixture
def project(tmp_path, monkeypatch):
    try:
        compose.compose_command()
    except ScannerError:
        pytest.skip("нужен современный Docker Compose")
    if not shutil.which("trivy"):
        pytest.skip("нужен Trivy")
    monkeypatch.setenv("CAST_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("CAST_SKIP_AUTO_HOST", "1")
    monkeypatch.delenv("CAST_TEST_TAG", raising=False)
    monkeypatch.delenv("CAST_TEST_ADMIN", raising=False)
    (tmp_path / ".env").write_text("CAST_TEST_TAG=1.25\n")
    (tmp_path / "prod.env").write_text("CAST_TEST_TAG=1.26\nCAST_TEST_ADMIN=true\n")
    (tmp_path / "base.yaml").write_text("""x-base: &default
  image: nginx:${CAST_TEST_TAG}
services:
  web:
    <<: *default
    environment:
      TOKEN: excluded-from-report
    privileged: ${CAST_TEST_ADMIN:-false}
  worker:
    <<: *default
    profiles: [jobs]
""")
    (tmp_path / "override.yaml").write_text("""services:
  worker:
    pid: host
""")
    return tmp_path


def test_real_merge_and_env(project):
    base = project / "base.yaml"
    t = resolve_target([str(base)])
    assert t.subtype == "docker-compose"
    assert compose.model(t)["web"]["image"] == "nginx:1.25"
    t.compose_profiles = ["other"]
    assert set(compose.model(t)) == {"web"}
    out = project / "report.json"
    assert cli.main(["scan", str(base), str(project / "override.yaml"),
                     "--env-file", str(project / "prod.env"),
                     "--skip-images", "-o", str(out)]) == 0
    data = json.loads(out.read_text())
    assert data["compose"]["mode"] == "config"
    assert "excluded-from-report" not in out.read_text()
    assert {f["check_id"] for f in data["findings"]} == {"CAST-CMP-001", "CAST-CMP-004"}


def test_missing_vars(project):
    (project / ".env").unlink()
    with pytest.raises(ScannerError, match="CAST_TEST_TAG"):
        compose.model(resolve_target([str(project / "base.yaml")]))


def test_unbuilt_service_returns_incomplete(project, monkeypatch):
    monkeypatch.setattr(TrivyScanner, "_ensure_db", lambda *args: None)
    original = TrivyScanner._run

    def missing(self, cmd):
        if cmd[1] == "image":
            assert cmd[cmd.index("--image-src") + 1] == "docker"
            assert cmd[-1].endswith("-custom")
            raise ScannerError("нет локального образа")
        return original(self, cmd)

    monkeypatch.setattr(TrivyScanner, "_run", missing)
    path = project / "compose.yml"
    path.write_text("services:\n  custom:\n    build: .\n    privileged: true\n")
    output = project / "out.json"
    assert cli.main(["scan", str(path), "-o", str(output)]) == 2
    data = json.loads(output.read_text())
    assert not data["compose"]["complete"]
    assert data["summary"]["high"] == 1
    assert "build" in data["compose"]["errors"][0]


def test_images_merged_by_platform_and_failures_preserved(monkeypatch):
    target = resolve_target(["demo/files/docker-compose.yml"])
    target.compose_mode = "full"
    scanner = TrivyScanner()
    monkeypatch.setattr(compose, "model", lambda t: {
        "web": {"image": "test:1"}, "worker": {"image": "test:1"},
        "arm": {"image": "test:1", "platform": "linux/arm64"},
        "local": {"image": "custom:1", "build": {"context": "."}},
        "remote": {"image": "broken:2", "pull_policy": "always"}})
    monkeypatch.setattr(scanner, "_scan_compose", lambda *args: [])
    monkeypatch.setattr(scanner, "_ensure_db", lambda binary: None)
    calls = []

    def invoke(cmd):
        calls.append(cmd)
        if cmd[-1] == "broken:2":
            raise ScannerError("denied")
        return json.dumps({"Results": [{"Target": "lib", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-TEST", "PkgName": "lib", "Severity": "HIGH"}]}]})

    monkeypatch.setattr(scanner, "_run", invoke)
    results = compose.scan_project(scanner, "trivy", target)
    assert len(calls) == 4 and len(results) == 3
    assert "web, worker" in results[0].location
    assert "linux/arm64" in calls[1] and "docker" in calls[2] and "remote" in calls[3]
    assert len(target.compose_errors) == 1 and "denied" in target.compose_errors[0]


def test_real_additional_rules(project):
    path = project / "compose.yaml"
    path.write_text("""services:
  db:
    image: postgres
    ports: ["5432:5432", "127.0.0.1:8000:80"]
    security_opt: [seccomp=unconfined, apparmor=unconfined, 'label=disable']
    ipc: host
    cgroup: host
    userns_mode: host
    uts: host
    user: '0:100'
    cap_add: [NET_ADMIN]
    volumes: ["/:/host:ro", "/etc:/etc2:ro"]
    devices: ["/dev/test:/dev/test"]
""")
    target = resolve_target([str(path)])
    target.compose_mode = "config"
    findings = TrivyScanner().scan_target(target)
    assert {f.check_id for f in findings} == {f"CAST-CMP-{n:03d}" for n in range(6, 20)}


def test_include_extends_and_privileged_hook(project):
    (project / "common.yml").write_text("services:\n  base:\n    image: nginx:alpine\n    pid: host\n")
    (project / "extra.yaml").write_text("services:\n  db:\n    image: redis:7\n")
    path = project / "compose.yaml"
    path.write_text("""include:
  - extra.yaml
services:
  web:
    extends:
      file: common.yml
      service: base
    post_start:
      - command: echo test
        privileged: true
""")
    target = resolve_target(["compose", str(path)])
    target.compose_mode = "config"
    findings = TrivyScanner().scan_target(target)
    assert {f.check_id for f in findings} == {"CAST-CMP-001", "CAST-CMP-004"}
    assert "db" in target.compose_checked[0]


def test_broken_yaml_fails_without_exposing_values(project):
    path = project / "compose.yaml"
    path.write_text("services: [secret-value")
    with pytest.raises(ScannerError) as exc:
        compose.model(resolve_target([str(path)]))
    assert "secret-value" not in str(exc.value)
