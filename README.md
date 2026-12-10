# sysnet-audit

Herramienta modular en Python (sin dependencias externas obligatorias) para auditar puertos locales, latencia TCP, memoria, disco, servicios `systemd` y permisos de archivos críticos en Linux, con exportación a JSON y CSV.

## Estructura

- `src/sysnet_audit/network.py`: Escaneo de puertos TCP locales y medición de latencia.
- `src/sysnet_audit/system.py`: Lectura de `/proc/meminfo`, uso de disco y estado de servicios `systemd`.
- `src/sysnet_audit/security.py`: Verificación de permisos en archivos sensibles.
- `src/sysnet_audit/reporter.py`: Salida por consola y exportación a JSON/CSV.
- `src/sysnet_audit/cli.py`: Interfaz de línea de comandos con `argparse`.
- `tests/test_audit.py`: Pruebas unitarias con `unittest`.

## Uso

Ejecutar pruebas unitarias:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
