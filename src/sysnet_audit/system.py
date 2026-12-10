"""Módulo de métricas del sistema Linux: memoria, disco y servicios systemd."""

import os
import shutil
import subprocess
from typing import Any, Dict, List


def get_memory_usage(meminfo_path: str = "/proc/meminfo") -> Dict[str, Any]:
    """Lee /proc/meminfo y calcula memoria total, disponible y porcentaje usado."""
    if not os.path.exists(meminfo_path):
        return {"error": f"Archivo no encontrado: {meminfo_path}"}

    meminfo: Dict[str, int] = {}
    with open(meminfo_path, "r", encoding="utf-8") as handle:
        for line in handle:
            if ":" not in line:
                continue
            key, rest = line.split(":", 1)
            tokens = rest.strip().split()
            if tokens and tokens[0].isdigit():
                meminfo[key.strip()] = int(tokens[0])

    total_kb = meminfo.get("MemTotal", 0)
    avail_kb = meminfo.get("MemAvailable", 0)
    if total_kb <= 0:
        return {"error": "MemTotal inválido o ausente"}

    used_kb = max(total_kb - avail_kb, 0)
    total_mb = round(total_kb / 1024, 2)
    used_mb = round(used_kb / 1024, 2)
    avail_mb = round(avail_kb / 1024, 2)
    percent_used = round((used_kb / total_kb) * 100, 2)

    return {
        "total_mb": total_mb,
        "used_mb": used_mb,
        "available_mb": avail_mb,
        "percent_used": percent_used,
    }


def get_disk_usage(path: str = "/") -> Dict[str, Any]:
    """Devuelve el uso de disco en GB y porcentaje para una ruta dada."""
    usage = shutil.disk_usage(path)
    total_gb = round(usage.total / (1024**3), 2)
    used_gb = round(usage.used / (1024**3), 2)
    free_gb = round(usage.free / (1024**3), 2)
    percent_used = round((usage.used / usage.total) * 100, 2) if usage.total > 0 else 0.0

    return {
        "mount": path,
        "total_gb": total_gb,
        "used_gb": used_gb,
        "free_gb": free_gb,
        "percent_used": percent_used,
    }


def check_services(services: List[str]) -> List[Dict[str, str]]:
    """Consulta el estado de servicios gestionados por systemd."""
    statuses: List[Dict[str, str]] = []
    for svc in services:
        try:
            proc = subprocess.run(
                ["systemctl", "is-active", svc],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            state = proc.stdout.strip() or "inactive"
        except FileNotFoundError:
            state = "systemctl-not-found"
        except subprocess.TimeoutExpired:
            state = "timeout"
        statuses.append({"service": svc, "state": state})
    return statuses
