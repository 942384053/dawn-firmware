from __future__ import annotations

import io
import os
import struct
import time
import zipfile
import zlib
from pathlib import Path

import pytest
from Crypto.Cipher import DES
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def _wait_task(client: TestClient, task_id: str, timeout: float = 20.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r = client.get(f"/api/tasks/{task_id}")
        assert r.status_code == 200
        data = r.json()
        if data["status"] in ("completed", "failed", "cancelled"):
            return data
        time.sleep(0.2)
    raise TimeoutError(f"Task {task_id} did not finish within {timeout}s")


def _make_minimal_elf_arm() -> bytes:
    # Minimal 64-byte valid 32-bit LE ARM ELF executable header
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 1  # 32-bit
    hdr[5] = 1  # LE
    hdr[6] = 1  # EV_CURRENT
    struct.pack_into("<HH", hdr, 16, 2, 0x28)  # ET_EXEC, EM_ARM
    return bytes(hdr)


def test_health_capabilities_and_spa(client: TestClient):
    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.json()["status"] == "ok"
    assert h.json()["tools_available"] > 10

    cap = client.get("/api/capabilities")
    assert cap.status_code == 200
    cdata = cap.json()
    assert len(cdata["pre_decryptors"]) >= 4
    assert len(cdata["decryptors"]) >= 12
    assert len(cdata["config_decryptors"]) >= 7
    assert len(cdata["extractors"]) >= 10

    spa = client.get("/")
    assert spa.status_code == 200
    assert "<!doctype html>" in spa.text.lower() or "<html" in spa.text.lower()


def test_dahua_dh_zip_and_file_apis(client: TestClient):
    # Create a real ZIP with an ELF + script + config, then replace PK -> DH
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("rootfs/bin/httpd", _make_minimal_elf_arm())
        zf.writestr("rootfs/etc/init.d/rcS", "#!/bin/sh\necho starting\n")
        zf.writestr("rootfs/etc/config.conf", "admin=secret123\nport=8080\n")
    raw = bytearray(buf.getvalue())
    assert raw[:4] == b"PK\x03\x04"
    raw[0:2] = b"DH"

    up = client.post(
        "/api/tasks/upload",
        files={"files": ("General_IPC_Test.bin", bytes(raw), "application/octet-stream")},
    )
    assert up.status_code == 201
    task_id = up.json()["task"]["id"]

    detail = _wait_task(client, task_id)
    assert detail["status"] == "completed"
    assert detail["detected_vendor"] == "Dahua"
    assert detail["decryption_status"] == "repaired"
    assert detail["extracted_files_count"] >= 3
    assert detail["elf_count"] >= 1
    assert "ARM" in (detail["detected_arch"] or "")
    assert detail["entropy"] and len(detail["entropy"]["points"]) >= 1
    assert any(s["plugin_id"] == "dahua_dh_to_pk" and s["status"] == "success" for s in detail["pipeline"])

    # File tree & search
    ft = client.get(f"/api/tasks/{task_id}/files?view=tree")
    assert ft.status_code == 200
    assert ft.json()["elf_count"] >= 1

    elf_flat = client.get(f"/api/tasks/{task_id}/files?view=flat&category=elf")
    assert elf_flat.status_code == 200
    assert len(elf_flat.json()["items"]) >= 1
    elf_path = elf_flat.json()["items"][0]["path"]

    # Find rcS path for preview
    all_flat = client.get(f"/api/tasks/{task_id}/files?view=flat&q=rcS").json()["items"]
    assert len(all_flat) >= 1
    rcs_path = all_flat[0]["path"]

    prev = client.get(f"/api/tasks/{task_id}/files/preview", params={"path": rcs_path})
    assert prev.status_code == 200
    assert "echo starting" in (prev.json()["text_preview"] or "")

    # Path traversal guard on preview & download
    trav = client.get(f"/api/tasks/{task_id}/files/download", params={"path": "../../../../etc/passwd"})
    assert trav.status_code == 403

    # Single-file download, zip bundle, decrypted artifact, MCP report
    dl = client.get(f"/api/tasks/{task_id}/files/download", params={"path": elf_path})
    assert dl.status_code == 200
    assert dl.content.startswith(b"\x7fELF")

    dl_all = client.get(f"/api/tasks/{task_id}/download-all")
    assert dl_all.status_code == 200
    assert dl_all.content.startswith(b"PK\x03\x04")

    dl_dec = client.get(f"/api/tasks/{task_id}/download-decrypted")
    assert dl_dec.status_code == 200
    assert dl_dec.content.startswith(b"PK\x03\x04")

    mcp = client.get(f"/api/tasks/{task_id}/mcp-report")
    assert mcp.status_code == 200
    assert mcp.json()["schema_version"] == "1.0"
    assert mcp.json()["filesystem_summary"]["elf_count"] >= 1

    # Cleanup
    d = client.delete(f"/api/tasks/{task_id}")
    assert d.status_code == 200
    assert d.json()["deleted"] is True


def test_nand_swap_hiwifi_and_tenda_repairs(client: TestClient):
    # 1. NAND 4-byte swap: '#IBU' -> 'UBI#'
    swapped_ubi = b"#IBU" + b"\x00\x00\x00\x01" + b"\x00" * 504 + b"!IBU" + b"\x00" * 508
    up = client.post("/api/tasks/upload", files={"files": ("nand_dump.bin", swapped_ubi)})
    assert up.status_code == 201
    tid1 = up.json()["task"]["id"]
    d1 = _wait_task(client, tid1)
    assert d1["decryption_status"] == "repaired"
    assert any(s["plugin_id"] == "nand_endian_swap" and s["status"] == "success" for s in d1["pipeline"])
    dl1 = client.get(f"/api/tasks/{tid1}/download-decrypted")
    assert dl1.status_code == 200 and dl1.content[:4] == b"UBI#"
    client.delete(f"/api/tasks/{tid1}")

    # 2. HiWiFi SquashFS superblock XOR 0xFF
    sq = bytearray(128)
    sq[0:4] = b"hsqs"
    sq[0x04:0x08] = bytes(b ^ 0xFF for b in struct.pack("<I", 42))
    sq[0x14:0x16] = b"\xfb\xff"  # 0x0004 ^ 0xFF
    sq[0x1C:0x20] = b"\xfb\xff\xff\xff"  # major=4, minor=0 ^ 0xFF
    up2 = client.post("/api/tasks/upload", files={"files": ("hiwifi_test.bin", bytes(sq))})
    tid2 = up2.json()["task"]["id"]
    d2 = _wait_task(client, tid2)
    assert d2["decryption_status"] == "repaired"
    dl2 = client.get(f"/api/tasks/{tid2}/download-decrypted")
    assert dl2.status_code == 200
    assert dl2.content[0x1C:0x20] == b"\x04\x00\x00\x00"
    assert dl2.content[0x14:0x16] == b"\x04\x00"
    client.delete(f"/api/tasks/{tid2}")

    # 3. Tenda 'nice' + 'Tenda\x00'
    td = bytearray(128)
    td[0:4] = b"nice"
    struct.pack_into("<HH", td, 28, 4, 0)
    td[64:70] = b"Tenda\x00"
    td[70:72] = b"\x00\x04"
    up3 = client.post("/api/tasks/upload", files={"files": ("tenda_test.bin", bytes(td))})
    tid3 = up3.json()["task"]["id"]
    d3 = _wait_task(client, tid3)
    assert d3["decryption_status"] == "repaired"
    dl3 = client.get(f"/api/tasks/{tid3}/download-decrypted")
    assert dl3.content[0:4] == b"hsqs"
    assert dl3.content[64:70] == b"\xfd7zXZ\x00"
    client.delete(f"/api/tasks/{tid3}")


def test_hikvision_dav_decryptor(client: TestClient):
    # Construct valid Hikvision digicap.dav with XOR-16 header containing 1 embedded file
    key = bytes([0xBA, 0xCD, 0xBC, 0xFE, 0xD6, 0xCA, 0xDD, 0xD3, 0xBA, 0xB9, 0xA3, 0xAB, 0xBF, 0xCB, 0xB5, 0xBE])
    payload = b"#!/bin/sh\necho hikvision_ok\n" + _make_minimal_elf_arm()
    header_len = 108 + 44
    hdr = bytearray(header_len)
    hdr[0:4] = b"SWKH"
    struct.pack_into("<II", hdr, 8, header_len, 1)  # header_len, file_count=1
    hdr[108 : 108 + 9] = b"test.elf\x00"
    struct.pack_into("<III", hdr, 108 + 32, header_len, len(payload), 0)
    enc_hdr = bytes(hdr[i] ^ key[i % 16] for i in range(len(hdr)))

    up = client.post("/api/tasks/upload", files={"files": ("digicap.dav", enc_hdr + payload)})
    tid = up.json()["task"]["id"]
    d = _wait_task(client, tid)
    assert d["status"] == "completed"
    assert d["detected_vendor"] == "Hikvision"
    assert d["decryption_status"] == "decrypted"
    assert d["decryptor_used"] == "hikvision_dav"
    assert d["extracted_files_count"] >= 1
    client.delete(f"/api/tasks/{tid}")


def test_zip_slip_blocked(client: TestClient):
    sentinel = Path("/tmp/fdw_zip_slip_evil_should_not_exist.txt")
    sentinel.unlink(missing_ok=True)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../../../../../../tmp/fdw_zip_slip_evil_should_not_exist.txt", "EVIL")
        zf.writestr("safe/hello.txt", "SAFE_CONTENT")

    up = client.post("/api/tasks/upload", files={"files": ("zipslip_test.zip", buf.getvalue())})
    tid = up.json()["task"]["id"]
    d = _wait_task(client, tid)
    assert d["status"] == "completed"
    assert not sentinel.exists(), "Zip Slip wrote outside sandbox!"
    assert any("Zip Slip" in lg["message"] or "Blocked" in lg["message"] for lg in d["logs"])
    client.delete(f"/api/tasks/{tid}")


def test_config_decryption_endpoints(client: TestClient):
    # 1. TP-Link conf.bin (DES-ECB + MD5 + zlib)
    xml = b'<?xml version="1.0"?><InternetGatewayDevice><AdminPassword>SuperSecret</AdminPassword></InternetGatewayDevice>'
    zdata = zlib.compress(xml)
    import hashlib
    raw = hashlib.md5(zdata).digest() + zdata
    pad = (8 - (len(raw) % 8)) % 8
    enc = DES.new(bytes.fromhex("478DA50BF9E3D2CF"), DES.MODE_ECB).encrypt(raw + b"\x00" * pad)

    r1 = client.post("/api/config/decrypt", files={"file": ("conf.bin", enc)}, data={"vendor_hint": "auto"})
    assert r1.status_code == 200
    j1 = r1.json()
    assert j1["success"] is True
    assert j1["vendor"] == "TP-Link"
    assert "SuperSecret" in (j1["plaintext_preview"] or "")
    dl1 = client.get(j1["download_url"])
    assert dl1.status_code == 200 and b"SuperSecret" in dl1.content
    client.delete(f"/api/config/{j1['id']}")

    # 2. Cisco Type 7 text paste via JSON
    r2 = client.post(
        "/api/config/decrypt",
        json={
            "filename": "router.cfg",
            "content_text": "username admin password 7 060506324F41\n",
            "vendor_hint": "auto",
        },
    )
    assert r2.status_code == 200
    j2 = r2.json()
    assert j2["success"] is True
    assert "[DECODED:" in (j2["plaintext_preview"] or "")
    client.delete(f"/api/config/{j2['id']}")
