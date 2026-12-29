#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""delivery_package_check.py 的公开 CLI 回归测试。"""
from __future__ import annotations

import io
import json
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path
from typing import List

HERE = Path(__file__).resolve().parent
CHECKER = HERE / "delivery_package_check.py"
CONTRACTS = HERE / "contracts.py"
PY = sys.executable
PASSED = 0
FAILED = 0


def check(condition: bool, message: str) -> None:
    global PASSED, FAILED
    if condition:
        PASSED += 1
        print("PASS  " + message)
    else:
        FAILED += 1
        print("FAIL  " + message)


def run(args: List[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [PY, str(CHECKER)] + args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def contract_ok(path: Path) -> bool:
    proc = subprocess.run(
        [PY, str(CONTRACTS), "--kind", "delivery-package-check",
         "--file", str(path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    return proc.returncode == 0


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="package-check-selftest-") as raw:
        root = Path(raw)
        package = root / "package"
        package.mkdir()
        (package / "50-secrets.local").write_text("secret\n", encoding="utf-8")
        result = root / "result.json"

        proc = run(["--input", str(package), "--json", str(result)])
        doc = read_json(result) if result.is_file() else {}
        check(proc.returncode == 1, "含 50-secrets.local 的交付目录退出 1")
        check(doc.get("status") == "BLOCKED"
              and doc.get("findings", [{}])[0].get("code") == "FORBIDDEN_SECRET_FILE",
              "结构化结果标明 FORBIDDEN_SECRET_FILE")
        check("secret\n" not in result.read_text(encoding="utf-8"),
              "结果不回显秘密文件内容")

        unsafe_output = package / "result.json"
        proc_direct = run(
            ["--input", str(package), "--json", str(unsafe_output)])
        guard_ok = proc_direct.returncode == 2 and not unsafe_output.exists()
        outside_result = root / "outside-result.json"
        unsafe_link = package / "result-link.json"
        try:
            unsafe_link.symlink_to(outside_result)
        except (OSError, NotImplementedError):
            pass
        else:
            proc_link = run(
                ["--input", str(package), "--json", str(unsafe_link)])
            guard_ok = (
                guard_ok
                and proc_link.returncode == 2
                and unsafe_link.is_symlink()
                and not outside_result.exists()
            )
        check(guard_ok,
              "结果文件不得写入待交付输入")

        variants = root / "variants"
        (variants / "nested").mkdir(parents=True)
        (variants / "nested" / "50-SeCrets.LoCAL").write_text(
            "secret\n", encoding="utf-8")
        variant_result = root / "variant-result.json"
        proc = run(["--input", str(variants), "--json", str(variant_result)])
        variant_doc = read_json(variant_result) if variant_result.is_file() else {}
        members = [item.get("member") for item in variant_doc.get("findings", [])]
        check(proc.returncode == 1
              and "nested/50-SeCrets.LoCAL" in members,
              "大小写与嵌套路径变体仍被阻断")

        safe_zip = root / "safe.zip"
        safe_nested_zip = io.BytesIO()
        with zipfile.ZipFile(safe_nested_zip, "w") as archive:
            archive.writestr("50-secrets.local.example", "not a secret\n")
        safe_nested_tar = io.BytesIO()
        with tarfile.open(fileobj=safe_nested_tar, mode="w") as archive:
            info = tarfile.TarInfo("50-secrets.local.example")
            payload = b"not a secret\n"
            info.size = len(payload)
            archive.addfile(info, fileobj=io.BytesIO(payload))
        with zipfile.ZipFile(safe_zip, "w") as archive:
            archive.writestr("report.md", "safe report\n")
            archive.writestr("50-secrets.local.example", "not a secret\n")
            archive.writestr("nested-safe.zip", safe_nested_zip.getvalue())
            archive.writestr("nested-safe.tar", safe_nested_tar.getvalue())
        safe_zip_result = root / "safe-zip-result.json"
        proc = run(["--input", str(safe_zip), "--json", str(safe_zip_result)])
        check(proc.returncode == 0,
              "正常 ZIP（含嵌套归档）不误报相似文件名")
        check(contract_ok(safe_zip_result),
              "PASS 结果通过 delivery-package-check 契约校验")
        tampered = read_json(safe_zip_result)
        tampered["status"] = "BLOCKED"
        tampered_result = root / "tampered-result.json"
        tampered_result.write_text(
            json.dumps(tampered, ensure_ascii=False), encoding="utf-8")
        missing_match = read_json(safe_zip_result)
        missing_match.update(status="BLOCKED", passed=False)
        missing_match["findings"] = [{
            "code": "FORBIDDEN_SECRET_FILE",
            "member": "50-secrets.local",
        }]
        missing_match["summary"]["findings"] = 1
        missing_match_result = root / "missing-match-result.json"
        missing_match_result.write_text(
            json.dumps(missing_match, ensure_ascii=False), encoding="utf-8")
        bool_count = read_json(safe_zip_result)
        bool_count["summary"]["findings"] = False
        bool_count_result = root / "bool-count-result.json"
        bool_count_result.write_text(
            json.dumps(bool_count, ensure_ascii=False), encoding="utf-8")
        check(all(not contract_ok(path) for path in (
            tampered_result, missing_match_result, bool_count_result)),
            "契约拒绝状态不一致、缺少 match 与布尔计数的结果")

        bad_zip = root / "bad.zip"
        zip_variants = {
            "nested/50-Secrets.LOCAL",
            "nested/50-Secrets.LOCAL. ",
            "nested/５０－ｓｅｃｒｅｔｓ．ｌｏｃａｌ",
            "nested/50-secrets.local::$DATA",
            "nested\uff0f50-secrets.local",
            "C:50-secrets.local",
        }
        bad_nested_zip = io.BytesIO()
        with zipfile.ZipFile(bad_nested_zip, "w") as archive:
            archive.writestr("nested/50-Secrets.LOCAL", "secret\n")
        bad_nested_tar = io.BytesIO()
        with tarfile.open(fileobj=bad_nested_tar, mode="w") as archive:
            info = tarfile.TarInfo("nested/50-secrets.local")
            payload = b"secret\n"
            info.size = len(payload)
            archive.addfile(info, fileobj=io.BytesIO(payload))
        with zipfile.ZipFile(bad_zip, "w") as archive:
            for member in sorted(zip_variants):
                archive.writestr(member, "secret\n")
            archive.writestr("inner.zip", bad_nested_zip.getvalue())
            archive.writestr("inner.tar", bad_nested_tar.getvalue())
        expected_zip_members = zip_variants | {
            "inner.zip!/nested/50-Secrets.LOCAL",
            "inner.tar!/nested/50-secrets.local",
        }
        bad_zip_result = root / "bad-zip-result.json"
        proc = run(["--input", str(bad_zip), "--json", str(bad_zip_result)])
        bad_zip_doc = read_json(bad_zip_result) if bad_zip_result.is_file() else {}
        zip_findings = {
            item.get("member") for item in bad_zip_doc.get("findings", [])
        }
        check(proc.returncode == 1
              and expected_zip_members <= zip_findings,
              "含路径变体及嵌套归档秘密文件的 ZIP 退出 1")

        safe_tar = root / "safe.tar.gz"
        safe_inner_tar = io.BytesIO()
        with tarfile.open(fileobj=safe_inner_tar, mode="w") as archive:
            info = tarfile.TarInfo("50-secrets.local.example")
            payload = b"not a secret\n"
            info.size = len(payload)
            archive.addfile(info, fileobj=io.BytesIO(payload))
        with tarfile.open(safe_tar, "w:gz") as archive:
            for name in ("report.md", "50-secrets.local.example"):
                info = tarfile.TarInfo(name)
                payload = b"safe\n"
                info.size = len(payload)
                archive.addfile(info, fileobj=io.BytesIO(payload))
            info = tarfile.TarInfo("nested-safe.tar")
            payload = safe_inner_tar.getvalue()
            info.size = len(payload)
            archive.addfile(info, fileobj=io.BytesIO(payload))

        safe_tar_result = root / "safe-tar-result.json"
        safe_proc = run(
            ["--input", str(safe_tar), "--json", str(safe_tar_result)])
        truncated_tar = root / "truncated.tar.gz"
        truncated_tar.write_bytes(safe_tar.read_bytes()[:-10])
        truncated_result = root / "truncated-tar-result.json"
        truncated_proc = run(
            ["--input", str(truncated_tar), "--json", str(truncated_result)])
        check(safe_proc.returncode == 0
              and truncated_proc.returncode == 2
              and "[error]" in truncated_proc.stderr
              and "Traceback" not in truncated_proc.stderr,
              "正常 tar.gz 不误报相似文件名，截断归档退出 2")

        bad_tar = root / "bad.tar"
        bad_inner_tar = io.BytesIO()
        with tarfile.open(fileobj=bad_inner_tar, mode="w") as archive:
            info = tarfile.TarInfo("50-secrets.local")
            payload = b"secret\n"
            info.size = len(payload)
            archive.addfile(info, fileobj=io.BytesIO(payload))
        with tarfile.open(bad_tar, "w") as archive:
            info = tarfile.TarInfo("nested\\50-Secrets.LOCAL")
            archive.addfile(info)
            info = tarfile.TarInfo("inner.tar")
            payload = bad_inner_tar.getvalue()
            info.size = len(payload)
            archive.addfile(info, fileobj=io.BytesIO(payload))
        bad_tar_result = root / "bad-tar-result.json"
        proc = run(["--input", str(bad_tar), "--json", str(bad_tar_result)])
        bad_tar_doc = read_json(bad_tar_result) if bad_tar_result.is_file() else {}
        bad_tar_members = {
            item.get("member") for item in bad_tar_doc.get("findings", [])
        }
        check(proc.returncode == 1
              and {
                  "nested\\50-Secrets.LOCAL",
                  "inner.tar!/50-secrets.local",
              } <= bad_tar_members,
              "含反斜杠路径变体及嵌套归档秘密文件的 tar 退出 1")

        link_tar = root / "secret-link.tar"
        with tarfile.open(link_tar, "w") as archive:
            info = tarfile.TarInfo("release-link")
            info.type = tarfile.SYMTYPE
            info.linkname = "files/50-Secrets.LOCAL"
            archive.addfile(info)
        link_tar_result = root / "link-tar-result.json"
        proc = run(["--input", str(link_tar), "--json", str(link_tar_result)])
        link_tar_doc = read_json(link_tar_result) if link_tar_result.is_file() else {}
        check(proc.returncode == 1
              and link_tar_doc.get("findings", [{}])[0].get("member")
              == "release-link",
              "归档中指向秘密文件的链接退出 1")

    print("[delivery_package_check_selftest] 通过: %d 失败: %d 总断言: %d"
          % (PASSED, FAILED, PASSED + FAILED))
    return 1 if FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())
