# SPDX-License-Identifier: Apache-2.0
"""Exercise verification-script boundaries without target hardware access."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
VERIFY = ROOT / "verify"


def load(relative):
    path = VERIFY / relative
    name = "ocr_followup_" + relative.replace("/", "_").replace(".", "_")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def environment(directory, **extra):
    return {**os.environ, "TMPDIR": str(directory), "PYTHONDONTWRITEBYTECODE": "1", **extra}


@pytest.mark.parametrize("before,command,after,status,stage", [
    (0, 0, 0, 0, "complete"),
    (7, 0, 0, 7, "environment-before"),
    (0, 9, 0, 9, "command"),
    (0, 0, 7, 1, "environment-after"),
    (0, 9, 7, 9, "command"),
])
def test_board_completion_requires_final_environment(tmp_path, before, command, after, status, stage):
    source = (VERIFY / "ime_q3_gemm/run-board.sh").read_text()
    start = source.index("environment() {")
    end = source.index("\nprintf 'environment-before", start)
    probe = f"""environment_calls=0
environment() {{
    environment_calls=$((environment_calls + 1))
    if test "$environment_calls" -eq 1; then return {before}; fi
    return {after}
}}
"""
    source = source[:start] + probe + source[end:]
    source = source.replace("printf 0 > /proc/set_ai_thread || exit $?", ":")
    source = source.replace('exec timeout 240s taskset -c 8 ./bench "$@"',
                            f"exit {command}")
    script = tmp_path / "run-board.sh"
    script.write_text(source)
    result = subprocess.run(["sh", str(script)], cwd=tmp_path, text=True,
                            capture_output=True, env=environment(tmp_path))
    assert result.returncode == status, result.stderr
    assert (tmp_path / "exit-status.txt").read_text() == f"{status}\n"
    assert (tmp_path / "run-stage.txt").read_text() == f"{stage}\n"


def test_reverse_cflags_reject_bad_quotes_before_preparing(tmp_path, monkeypatch):
    runner = load("rvv1024_transition/run_verify.py")
    case = next(iter(runner.CASES.values()))

    def unexpected(*args, **kwargs):
        raise AssertionError("invalid flags must fail before translation or tool lookup")

    monkeypatch.setattr(runner, "translate_case", unexpected)
    monkeypatch.setattr(runner, "require_tool", unexpected)
    with pytest.raises(SystemExit, match="invalid --cflags: No closing quotation"):
        runner.build_case(case, tmp_path, "cc", '-DX="')


def test_reverse_cflags_keep_quoted_arguments(tmp_path, monkeypatch):
    runner = load("rvv1024_transition/run_verify.py")
    commands = []
    monkeypatch.setattr(runner, "require_tool", lambda *args: "mock-cc")
    monkeypatch.setattr(runner, "run_command", lambda command, cwd: commands.append(command))
    runner.build_case(next(iter(runner.CASES.values())), tmp_path, "cc",
                      '-O2 -DNAME="a b"', prepared=True)
    assert commands == [["mock-cc", "-O2", "-DNAME=a b", "main.c", "translated.s", "-o", "verify.elf"]]


@pytest.mark.parametrize("options", [[], ["--direction", "forward"],
                                     ["--direction", "reverse", "--operators", "q5", "f16", "--n", "0"]])
@pytest.mark.parametrize("failed", [False, True])
def test_paired_execution_matches_recorded_plan(tmp_path, monkeypatch, options, failed):
    baseline, candidate = tmp_path / "baseline", tmp_path / "candidate"
    baseline.mkdir()
    candidate.mkdir()
    (baseline / "run.py").write_text(
        'from pathlib import Path\nHERE=Path(__file__).resolve().parent\n'
        'def command(direction,op,mode,n,samples,sample_ms):\n'
        '    return [str(HERE/("bench-"+direction)),op,str(n)]\n'
    )
    for directory in (baseline, candidate):
        for direction in ("forward", "reverse"):
            (directory / f"bench-{direction}").write_bytes(b"mock binary")
    calls = []

    def measure(command, **kwargs):
        binary = Path(command[0])
        calls.append((binary.name.removeprefix("bench-"), command[1], int(command[2]), binary.parent.name))
        if failed and len(calls) == 2:
            raise subprocess.CalledProcessError(1, command)
        return subprocess.CompletedProcess(command, 0, json.dumps(
            {"validation": "PASS", "expected": 0, "input_hash": ["x", "y"]}), "")

    monkeypatch.setattr(subprocess, "run", measure)
    monkeypatch.setattr(sys, "argv", ["paired.py", "--baseline", str(baseline),
                                    "--candidate", str(candidate), "--samples", "2", *options])
    if failed:
        with pytest.raises(subprocess.CalledProcessError):
            runpy.run_path(str(VERIFY / "rvv_bidirectional_hotspots/paired.py"), run_name="__main__")
    else:
        runpy.run_path(str(VERIFY / "rvv_bidirectional_hotspots/paired.py"), run_name="__main__")
    manifest = json.loads((candidate / "paired-manifest.json").read_text())
    assert manifest["complete"] is not failed
    if not failed:
        expected = [(*item, variant) for item in manifest["plan"]
                    for variant in ("baseline", "candidate", "candidate", "baseline")]
        assert calls == expected
        records = (candidate / "paired.jsonl").read_text().splitlines()
        assert len(records) == len(expected)


@pytest.mark.parametrize("counter", ["cycles:u", "instructions:u"])
@pytest.mark.parametrize("value", [None, "<not counted>", "NaN", "-1"])
def test_perf_rejects_missing_or_invalid_required_counters(tmp_path, counter, value):
    summary = load("rvv_bidirectional_hotspots/summarize.py")
    values = {"cycles:u": "100", "instructions:u": "200"}
    values[counter] = value
    (tmp_path / "perf-case.stat").write_text("".join(
        f"{value},,{name}\n" for name, value in values.items() if value is not None))
    with pytest.raises(ValueError, match="Incomplete perf counters"):
        summary.profile(tmp_path)


def test_perf_requires_positive_cycles_and_accepts_integer_counts(tmp_path):
    summary = load("rvv_bidirectional_hotspots/summarize.py")
    path = tmp_path / "perf-case.stat"
    path.write_text("0,,cycles:u\n100,,instructions:u\n")
    with pytest.raises(ValueError, match="positive cycles"):
        summary.profile(tmp_path)
    (tmp_path / "perf-case.annotate").write_text("")
    cycles = (1 << 64) - 1
    path.write_text(f"{cycles},,cycles:u\n0,,instructions:u\n<not counted>,,branches:u\n")
    result = summary.profile(tmp_path)["perf-case"]
    assert result["counters"] == {"cycles:u": cycles, "instructions:u": 0}
    assert result["ipc"] == 0


@pytest.mark.parametrize("position", [0, 1, 2])
@pytest.mark.parametrize("invalid", ["relative", "missing", "directory", None])
def test_q3_build_checks_object_paths_before_tools(tmp_path, position, invalid):
    script = tmp_path / "build.sh"
    script.write_text((VERIFY / "rvv_q3_gemm/build.sh").read_text())
    arguments = []
    for index in range(3):
        path = tmp_path / f"kernel {index}.o"
        path.write_bytes(b"object")
        arguments.append(str(path))
    if invalid == "relative":
        arguments[position] = Path(arguments[position]).name
    elif invalid == "missing":
        arguments[position] = str(tmp_path / "missing.o")
    elif invalid == "directory":
        arguments[position] = str(tmp_path)
    tool = tmp_path / "clang"
    tool.write_text('#!/bin/sh\n: > "$TOOL_STARTED"\nexit 93\n')
    tool.chmod(0o755)
    started = tmp_path / "tool-started"
    result = subprocess.run(["sh", str(script), *arguments, "3"], cwd=ROOT,
                            capture_output=True, text=True,
                            env=environment(tmp_path, PATH=str(tmp_path) + os.pathsep + os.environ["PATH"],
                                            TOOL_STARTED=str(started)))
    assert result.returncode == (2 if invalid else 93), result.stderr
    assert started.exists() is (invalid is None)
    if invalid:
        assert ("must be absolute" if invalid == "relative" else "object not found") in result.stderr


def test_reference_hash_failure_reports_actual_and_expected(tmp_path):
    for name in ("run_paired.py", "validation.py"):
        shutil.copyfile(VERIFY / "rvv_q3_gemm" / name, tmp_path / name)
    binary = b"mock binary"
    (tmp_path / "bench-paired-forward").write_bytes(binary)
    (tmp_path / "build-forward.json").write_text(json.dumps(
        {"binary_sha256": hashlib.sha256(binary).hexdigest(), "default_samples": 50}))
    expected = "0" * 64
    (tmp_path / "workload.json").write_text(json.dumps(
        {"cases": [{"name": "ffn_up_m32"}], "reference_sha256": {"ffn_up_m32": expected}}))
    reference = b"incorrect reference"
    (tmp_path / "ffn_up_m32.ref").write_bytes(reference)
    result = subprocess.run([sys.executable, "-O", str(tmp_path / "run_paired.py"), "--direction", "forward"],
                            capture_output=True, text=True, env=environment(tmp_path, PATH=str(tmp_path)))
    assert result.returncode != 0
    assert f"actual_sha256='{hashlib.sha256(reference).hexdigest()}'" in result.stderr
    assert f"expected_sha256='{expected}'" in result.stderr
