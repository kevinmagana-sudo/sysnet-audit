"""Módulo de auditoría de red: puertos locales y latencia TCP."""

import socket
import time
from typing import Any, Dict, List


COMMON_PORTS: Dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    443: "HTTPS",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
}

HIGH_RISK_PORTS = {21, 23, 3306, 6379}


def scan_local_ports(ports: List[int] | None = None, timeout: float = 0.3) -> List[Dict[str, Any]]:
    """Escanea puertos TCP en 127.0.0.1 y reporta los que aceptan conexión."""
    target_ports = ports if ports is not None else list(COMMON_PORTS.keys())
    findings: List[Dict[str, Any]] = []

    for port in target_ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                findings.append({
                    "port": port,
                    "service": COMMON_PORTS.get(port, "Unknown"),
                    "status": "OPEN",
                    "risk": "HIGH" if port in HIGH_RISK_PORTS else "INFO",
                })
    return findings


def check_tcp_latency(host: str = "8.8.8.8", port: int = 53, timeout: float = 2.0) -> Dict[str, Any]:
    """Mide el tiempo de conexión TCP en milisegundos hacia un host remoto."""
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
            return {
                "host": host,
                "port": port,
                "reachable": True,
                "latency_ms": elapsed_ms,
            }
    except (socket.timeout, OSError) as exc:
        return {
            "host": host,
            "port": port,
            "reachable": False,
            "error": str(exc),
        }
