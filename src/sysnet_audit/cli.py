"""Interfaz de línea de comandos para sysnet-audit."""

import argparse
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List

from sysnet_audit.network import check_tcp_latency, scan_local_ports
from sysnet_audit.reporter import print_summary, save_json, save_ports_csv
from sysnet_audit.security import check_file_permissions
from sysnet_audit.system import check_services, get_disk_usage, get_memory_usage


def parse_ports(raw_ports: str | None) -> List[int] | None:
    """Convierte una cadena de puertos separados por coma en una lista de enteros."""
    if not raw_ports:
        return None
    ports: List[int] = []
    for piece in raw_ports.split(","):
        cleaned = piece.strip()
        if not cleaned.isdigit():
            raise ValueError(f"Puerto inválido: '{cleaned}'")
        port_num = int(cleaned)
        if not (1 <= port_num <= 65535):
            raise ValueError(f"Puerto fuera de rango (1-65535): {port_num}")
        ports.append(port_num)
    return ports


def run_audit(
    mount: str = "/",
    host: str = "8.8.8.8",
    port: int = 53,
    ports: List[int] | None = None,
    services: List[str] | None = None,
) -> Dict[str, Any]:
    """Ejecuta la auditoría completa y devuelve un diccionario estructurado."""
    svc_list = services if services is not None else ["ssh", "cron"]
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "memory": get_memory_usage(),
        "disk": get_disk_usage(mount),
        "latency": check_tcp_latency(host=host, port=port),
        "open_ports": scan_local_ports(ports=ports),
        "services": check_services(svc_list),
        "permissions": check_file_permissions(),
    }


def build_parser() -> argparse.ArgumentParser:
    """Construye el parser de argumentos CLI."""
    parser = argparse.ArgumentParser(
        prog="sysnet-audit",
        description="Auditor de red, recursos del sistema y permisos en Linux.",
    )
    parser.add_argument("--mount", default="/", help="Ruta de montaje a auditar (por defecto: /)")
    parser.add_argument("--host", default="8.8.8.8", help="Host remoto para prueba de latencia TCP")
    parser.add_argument("--port", type=int, default=53, help="Puerto TCP remoto para prueba de latencia")
    parser.add_argument("--ports", default=None, help="Puertos locales separados por coma (ej. 22,80,443)")
    parser.add_argument("--services", default="ssh,cron", help="Servicios systemd separados por coma")
    parser.add_argument("--json-out", default=None, help="Ruta para guardar reporte JSON")
    parser.add_argument("--csv-out", default=None, help="Ruta para exportar puertos abiertos a CSV")
    return parser


def main(argv: List[str] | None = None) -> int:
    """Punto de entrada principal de la CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        target_ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"Error de argumentos: {exc}", file=sys.stderr)
        return 2

    service_list = [s.strip() for s in args.services.split(",") if s.strip()]
    report = run_audit(
        mount=args.mount,
        host=args.host,
        port=args.port,
        ports=target_ports,
        services=service_list,
    )

    print_summary(report)

    if args.json_out:
        save_json(report, args.json_out)
        print(f"Reporte JSON guardado en: {args.json_out}")

    if args.csv_out:
        save_ports_csv(report.get("open_ports", []), args.csv_out)
        print(f"Reporte CSV de puertos guardado en: {args.csv_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
