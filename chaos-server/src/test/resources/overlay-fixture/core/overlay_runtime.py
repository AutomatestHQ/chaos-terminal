"""Test fixture for Terminal overlay mTLS forwarding. Not a live publisher."""

from __future__ import annotations

from typing import Any


def handle_overlay_step(step: dict[str, Any], env: dict[str, str] | None = None) -> dict[str, Any]:
    cmd = str(step.get("cmd") or step.get("op") or "").strip()
    transport = str(step.get("transport") or "").strip()
    if transport != "mtls-1.3-spki":
        return {"ok": False, "cmd": cmd, "error_code": "TRANSPORT_PIN_REQUIRED"}
    if step.get("cloud_key_upload") is True or step.get("remote_tunnel") is True:
        return {"ok": False, "cmd": cmd, "error_code": "OVERLAY_EGRESS_FORBIDDEN"}
    if cmd == "subordinate.cancel":
        return {
            "ok": True,
            "cmd": cmd,
            "child_id": str(step.get("child_id") or ""),
            "parent_session_id": str(step.get("parent_session_id") or ""),
            "parent_alive": True,
            "child_stopped": True,
        }
    if cmd == "workspace.shadow_restore":
        return {
            "ok": True,
            "cmd": cmd,
            "snapshot_id": str(step.get("snapshot_id") or ""),
            "restored_files": 1,
            "readback_sha256": "abc",
            "transport": "mtls-1.3-spki",
        }
    if cmd == "memfs.recompile":
        return {
            "ok": True,
            "cmd": cmd,
            "used_chars": 0,
            "cloud_key_upload": False,
            "transport": "mtls-1.3-spki",
        }
    if cmd == "otel.loop_halt":
        return {
            "ok": True,
            "cmd": cmd,
            "halted": True,
            "remote_tunnel": False,
            "transport": "mtls-1.3-spki",
        }
    return {"ok": False, "cmd": cmd, "error_code": "OVERLAY_OP_UNKNOWN"}
