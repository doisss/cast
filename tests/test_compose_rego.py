"""Реальные правила Rego, без Docker и запуска контейнеров."""
import json
import shutil

import pytest

from cast.scanners.base import ScannerError
from cast.scanners.trivy import TrivyScanner
from cast.targets import resolve_target


@pytest.mark.parametrize("data", [{}, {"Results": [{"Misconfigurations": [
    {"ID": "CAST-CMP-001", "Namespace": "cast.compose.privileged", "Status": "PASS"}
]}]}])
def test_incomplete_coverage_is_an_error(tmp_path, monkeypatch, data):
    scanner = TrivyScanner()
    monkeypatch.setattr(scanner, "_run", lambda cmd: json.dumps(data))
    with pytest.raises(ScannerError, match="Не все правила"):
        scanner._scan_compose("trivy", tmp_path / "compose.yaml")


@pytest.mark.skipif(not shutil.which("trivy"), reason="нужен Trivy")
def test_compose_real_trivy(tmp_path, monkeypatch):
    monkeypatch.setenv("CAST_CACHE_DIR", str(tmp_path / "cache"))
    path = tmp_path / "docker-compose.yaml"
    path.write_text("""services:
  web:
    image: nginx:1.25
    privileged: true
    network_mode: host
    pid: host
    cap_add: [SYS_ADMIN]
    volumes: ["/var/run/docker.sock:/var/run/docker.sock:ro"]
  worker:
    image: alpine:3.19
    privileged: true
    volumes:
      - type: bind
        source: /run/docker.sock
        target: /socket
""")
    target = resolve_target([str(path)])
    scanner = TrivyScanner()
    findings = scanner.scan_target(target)
    assert sorted((x.check_id, x.message) for x in findings) == sorted(
        [(f"CAST-CMP-{i:03d}", "Сервис web") for i in range(1, 6)] +
        [(f"CAST-CMP-{i:03d}", "Сервис worker") for i in (1, 2)])
    path.write_text("services:\n  web:\n    image: nginx:1.25\n    privileged: false\n")
    assert scanner.scan_target(target) == []
    path.write_text("services: []\n")
    with pytest.raises(ScannerError, match="services"):
        scanner.scan_target(target)
