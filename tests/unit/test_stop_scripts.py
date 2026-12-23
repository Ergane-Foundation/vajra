"""Unit tests for scripts/stop.sh and scripts/stop_macos.sh (#25)."""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ["stop.sh", "stop_macos.sh"]
# Replaced by stubs, so a test never touches the host's firewall, kernel settings or processes
STUBS = ["iptables", "ip6tables", "iptables-restore", "nft", "sysctl", "pkill"]


@pytest.fixture
def pipeline(tmp_path):
    """A copy of the scripts with an empty logs directory, and stubs that record how they were called."""
    (tmp_path / "scripts").mkdir()
    (tmp_path / "logs").mkdir()
    (tmp_path / "bin").mkdir()
    for name in SCRIPTS:
        shutil.copy(REPO_ROOT / "scripts" / name, tmp_path / "scripts" / name)
    for name in STUBS:
        stub = tmp_path / "bin" / name
        stub.write_text(f'#!/bin/sh\necho "{name} $*" >> "{tmp_path}/calls"\nexit 1\n')
        stub.chmod(0o755)
    (tmp_path / "calls").touch()
    return tmp_path


@pytest.fixture
def spawn(tmp_path):
    """Start processes that show up under a given name, and clean them up afterwards."""
    started = []

    def _spawn(name):
        process = subprocess.Popen(["bash", "-c", f'exec -a "{name}" sleep 60'])
        started.append(process)
        while name not in _command(process.pid):
            assert process.poll() is None
        return process

    yield _spawn
    for process in started:
        process.kill()
        process.wait()


def _command(pid):
    return subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True).stdout


def _run(pipeline, script, *args):
    env = {**os.environ, "PATH": f"{pipeline / 'bin'}:{os.environ['PATH']}"}
    result = subprocess.run(
        ["bash", str(pipeline / "scripts" / script), *args], env=env, capture_output=True, text=True, timeout=30
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


@pytest.mark.parametrize("script", SCRIPTS)
def test_header_help_and_parser_agree_on_flags(pipeline, script):
    text = (REPO_ROOT / "scripts" / script).read_text()
    header = set(re.findall(r"^#\s+sudo \S+ (--[a-z-]+)", text, re.M))
    parsed = set(re.findall(r"^\s+(--[a-z-]+)(?:\|-h)?\)$", text, re.M))
    shown = set(re.findall(r"^\s+(--[a-z-]+)", _run(pipeline, script, "--help"), re.M))
    assert header == parsed == shown == {"--clear-logs", "--help"}


@pytest.mark.parametrize("script", SCRIPTS)
def test_stops_suricata_and_event_stream_by_pid_file(pipeline, spawn, script):
    suricata = spawn("suricata")
    eve_watcher = spawn("vajra.pipeline.eve_watcher")
    (pipeline / "logs" / "suricata.pid").write_text(f"{suricata.pid}\n")
    (pipeline / "logs" / "eve_watcher.pid").write_text(f"{eve_watcher.pid}\n")

    _run(pipeline, script)

    assert suricata.wait(timeout=5) != 0
    assert eve_watcher.wait(timeout=5) != 0
    assert not list((pipeline / "logs").glob("*.pid"))


@pytest.mark.parametrize("script", SCRIPTS)
def test_leaves_a_system_wide_suricata_alone(pipeline, script):
    out = _run(pipeline, script)

    calls = (pipeline / "calls").read_text()
    assert "pkill -f vajra.pipeline.eve_watcher" in calls
    assert not re.search(r"^pkill .*suricata", calls, re.M)
    assert "Not running (no logs/suricata.pid)" in out


@pytest.mark.parametrize("script", SCRIPTS)
def test_does_not_kill_a_reused_pid(pipeline, spawn, script):
    other = spawn("some-other-service")
    (pipeline / "logs" / "suricata.pid").write_text(f"{other.pid}\n")

    _run(pipeline, script)

    assert other.poll() is None
    assert not (pipeline / "logs" / "suricata.pid").exists()
