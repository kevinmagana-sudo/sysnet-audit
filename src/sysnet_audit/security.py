"""Módulo básico de auditoría de permisos y configuración en Linux."""

import os
import stat
from typing import Any, Dict, List


def check_file_permissions(targets: List[str] | None = None) -> List[Dict[str, Any]]:
    """Verifica permisos octales de archivos sensibles y detecta escritura para otros."""
    paths = targets if targets is not None else ["/etc/passwd", "/etc/shadow", "/etc/ssh/sshd_config"]
    results: List[Dict[str, Any]] = []

    for path in paths:
        if not os.path.exists(path):
            results.append({"path": path, "exists": False, "risk": "INFO"})
            continue

        mode = os.stat(path).st_mode
        octal_perms = oct(stat.S_IMODE(mode))
        world_writable = bool(mode & stat.S_IWOTH)

        risk = "INFO"
        if path == "/etc/shadow" and octal_perms not in ("0o640", "0o600", "0o0"):
            risk = "HIGH"
        elif world_writable:
            risk = "HIGH"

        results.append({
            "path": path,
            "exists": True,
            "permissions": octal_perms,
            "world_writable": world_writable,
            "risk": risk,
        })
    return results
