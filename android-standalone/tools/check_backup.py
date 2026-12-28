# SPDX-License-Identifier: MIT
"""Check the Java writer against the live Python bridge and desktop recovery."""

from __future__ import annotations

import argparse
import io
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path


TOOLS = Path(__file__).resolve().parent
MAIN = TOOLS.parent / "app/src/main"
ROOT = TOOLS.parent.parent
sys.dont_write_bytecode = True
sys.path[:0] = [str(ROOT / "src"), str(MAIN / "python")]

import mobile_runtime as mobile
from layered_memory import MemoryService
from layered_memory.backup import PRIMARY, STUDY, BackupError, restore_backup, verify_backup
from layered_memory.study_guardrail import StudyLedgerService


def build_and_test_java(jar: Path, classes: Path) -> list[str]:
    javac = shutil.which("javac")
    compiler = [javac, "--release", "17"] if javac else [
        "java", "com.sun.tools.javac.Main", "-source", "17", "-target", "17", "-Xlint:-options",
    ]
    package = MAIN / "java/com/layeredmemory/standalone"
    subprocess.run([
        *compiler, "-proc:none", "-encoding", "UTF-8", "-cp", jar, "-d", classes,
        package / "BackupEncryption.java", package / "BackupJob.java",
        TOOLS / "BackupInterop.java", TOOLS / "BackupJobTest.java",
    ], cwd=classes, check=True)
    java = ["java", "-Xmx128m", "-cp", os.pathsep.join(map(str, (classes, jar)))]
    subprocess.run([*java, "com.layeredmemory.standalone.BackupJobTest"], cwd=classes, check=True)
    return [*java, "com.layeredmemory.standalone.BackupInterop"]


def require_rejection(archive: Path, target: Path, password: str) -> None:
    try:
        restore_backup(archive, target, password=password)
    except BackupError as exc:
        if "authentication failed" not in str(exc) or target.exists():
            raise
    else:
        raise AssertionError("Invalid encrypted input was restored")


def check_backup(root: Path, jar: Path) -> None:
    driver = build_and_test_java(jar, root)
    job = root / "private"
    job.mkdir(mode=0o700)
    source = job / "snapshot.zip"
    access = mobile._access()
    text = ("晚饭", "猪脚饭 🍚")
    try:
        with redirect_stdout(io.StringIO()):
            mobile.init_and_start_server(str(root / "layered_memory.db"))
        point = mobile.record_point(*text)["point_id"]
        study = StudyLedgerService(mobile._require_service())
        card = study.capture_note(
            access, source_key="dns", canonical_key="dns", question="port?",
            raw_transcript="DNS 53", summary="DNS 53", now=1,
        )
        study.submit_recall_attempt(access, card["memory_id"], "DNS 53", now=2)
        expected = study.get_workspace_snapshot(access, now=3)
        result = mobile.prepare_backup(str(job))
        if not result["ok"] or not result["has_study"] or result["size_bytes"] != source.stat().st_size:
            raise AssertionError("Android did not stage a paired backup")
    finally:
        mobile.stop_server()

    manifest = verify_backup(source)
    if set(manifest["files"]) != {PRIMARY, STUDY}:
        raise AssertionError("Missing database in the staged archive")
    password = f" 旅行 🔐 {secrets.token_hex(16)} "
    first, second = root / "first.lmb", root / "second.lmb"
    for archive in (first, second):
        subprocess.run(
            [*driver, source, archive], input=(password + "\n").encode("utf-8"),
            cwd=root, check=True,
        )
        if verify_backup(archive, password=password) != manifest:
            raise AssertionError("Desktop verification returned a different manifest")

    # The v1 header holds an 8-byte marker, a 16-byte salt and a 12-byte nonce.
    with first.open("rb") as a, second.open("rb") as b:
        header_a, header_b = a.read(36), b.read(36)
    if header_a[8:24] == header_b[8:24] or header_a[24:] == header_b[24:]:
        raise AssertionError("A second export reused salt or nonce")

    target = root / "restored"
    restore_backup(first, target, password=password)
    service = MemoryService(target / PRIMARY)
    if service.read_point(access, point) != text:
        raise AssertionError("Restored point differs from the mobile record")
    if StudyLedgerService(service).get_workspace_snapshot(access, now=3) != expected:
        raise AssertionError("Restored study progress differs from the mobile record")

    require_rejection(first, root / "wrong-password", password.strip())
    with second.open("r+b") as file:
        file.seek(second.stat().st_size // 2)
        original = file.read(1)
        file.seek(-1, os.SEEK_CUR)
        file.write(bytes([original[0] ^ 1]))
    require_rejection(second, root / "tampered", password)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bcprov", type=Path, help="Bouncy Castle provider JAR used by the APK")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="lm-android-backup-") as work:
        check_backup(Path(work).resolve(), args.bcprov.resolve(strict=True))
    print("Android exports passed desktop verification, paired restore and rejection checks.")
