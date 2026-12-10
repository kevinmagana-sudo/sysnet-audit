"""Pruebas unitarias para sysnet-audit."""

import json
import os
import socket
import tempfile
import unittest
from unittest.mock import patch

from sysnet_audit.cli import parse_ports
from sysnet_audit.network import check_tcp_latency, scan_local_ports
from sysnet_audit.reporter import save_json, save_ports_csv
from sysnet_audit.security import check_file_permissions
from sysnet_audit.system import get_disk_usage, get_memory_usage


class TestSysnetAudit(unittest.TestCase):
    def test_parse_ports_valid_and_invalid(self) -> None:
        self.assertEqual(parse_ports("22, 80, 443"), [22, 80, 443])
        with self.assertRaises(ValueError):
            parse_ports("80,99999")
        with self.assertRaises(ValueError):
            parse_ports("abc")

    def test_scan_local_ports_detects_listening_socket(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            bound_port = srv.getsockname()[1]
            found = scan_local_ports(ports=[bound_port], timeout=0.5)
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0]["port"], bound_port)
            self.assertEqual(found[0]["status"], "OPEN")

    def test_check_tcp_latency_unreachable_port(self) -> None:
        res = check_tcp_latency(host="127.0.0.1", port=65432, timeout=0.2)
        self.assertFalse(res["reachable"])

    def test_get_memory_usage_from_sample_file(self) -> None:
        sample = "MemTotal:       8192000 kB\nMemAvailable:   4096000 kB\n"
        with tempfile.NamedTemporaryFile("w+", encoding="utf-8", delete=False) as tmp:
            tmp.write(sample)
            tmp_path = tmp.name
        try:
            mem = get_memory_usage(tmp_path)
            self.assertEqual(mem["total_mb"], 8000.0)
            self.assertEqual(mem["available_mb"], 4000.0)
            self.assertEqual(mem["percent_used"], 50.0)
        finally:
            os.remove(tmp_path)

    def test_get_disk_usage_root(self) -> None:
        disk = get_disk_usage("/")
        self.assertGreater(disk["total_gb"], 0)
        self.assertIn("percent_used", disk)

    def test_check_file_permissions_temp_file(self) -> None:
        with tempfile.NamedTemporaryFile("w+", delete=False) as tmp:
            tmp_path = tmp.name
        try:
            os.chmod(tmp_path, 0o600)
            res = check_file_permissions([tmp_path])
            self.assertEqual(len(res), 1)
            self.assertEqual(res[0]["permissions"], "0o600")
            self.assertFalse(res[0]["world_writable"])
        finally:
            os.remove(tmp_path)

    def test_reporters_write_json_and_csv(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            json_file = os.path.join(tmpdir, "report.json")
            csv_file = os.path.join(tmpdir, "ports.csv")
            payload = {"open_ports": [{"port": 22, "service": "SSH", "status": "OPEN", "risk": "INFO"}]}

            save_json(payload, json_file)
            save_ports_csv(payload["open_ports"], csv_file)

            with open(json_file, "r", encoding="utf-8") as handle:
                loaded = json.load(handle)
            self.assertEqual(loaded["open_ports"][0]["port"], 22)

            with open(csv_file, "r", encoding="utf-8") as handle:
                content = handle.read()
            self.assertIn("22,SSH,OPEN,INFO", content)


if __name__ == "__main__":
    unittest.main()
