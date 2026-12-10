"""Módulo de salida y exportación de reportes (consola, JSON y CSV)."""

import csv
import json
import os
from typing import Any, Dict, List


def print_summary(report: Dict[str, Any]) -> None:
    """Imprime un resumen legible de la auditoría en la terminal."""
    print("=== SYSNET-AUDIT REPORTE ===")
    mem = report.get("memory", {})
    if "percent_used" in mem:
        print(f"RAM: {mem['used_mb']} MB / {mem['total_mb']} MB ({mem['percent_used']}%)")

    disk = report.get("disk", {})
    if "percent_used" in disk:
        print(f"Disco ({disk.get('mount', '/')}): {disk['used_gb']} GB / {disk['total_gb']} GB ({disk['percent_used']}%)")

    latency = report.get("latency", {})
    if latency.get("reachable"):
        print(f"Latencia ({latency.get('host')}): {latency.get('latency_ms')} ms")
    else:
        print(f"Latencia ({latency.get('host')}): No alcanzable")

    open_ports = report.get("open_ports", [])
    print(f"Puertos locales abiertos: {len(open_ports)}")
    for item in open_ports:
        print(f"  - Puerto {item['port']} ({item['service']}) [{item['risk']}]")

    perms = report.get("permissions", [])
    high_risk = [p for p in perms if p.get("risk") == "HIGH"]
    print(f"Hallazgos de permisos en riesgo alto: {len(high_risk)}")


def save_json(report: Dict[str, Any], output_path: str) -> str:
    """Guarda el reporte completo en formato JSON."""
    parent = os.path.dirname(output_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False)
    return output_path


def save_ports_csv(open_ports: List[Dict[str, Any]], output_path: str) -> str:
    """Exporta los puertos abiertos a un archivo CSV."""
    parent = os.path.dirname(output_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fieldnames = ["port", "service", "status", "risk"]
    with open(output_path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in open_ports:
            writer.writerow({k: row.get(k, "") for k in fieldnames})
    return output_path
