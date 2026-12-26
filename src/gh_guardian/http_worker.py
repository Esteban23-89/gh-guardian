"""Transporte HTTPS aislado. Entrada y salida JSON por tuberías."""
import http.client
import json
import sys


def _http_worker():
    # HTTPSConnection directo, sin proxies ni seguimiento de redirecciones.
    method, path, headers, body, timeout = json.load(sys.stdin)
    conn = http.client.HTTPSConnection("api.github.com", timeout=timeout)
    try:
        conn.request(method, path, None if body is None else json.dumps(body), headers)
        response = conn.getresponse()
        raw = response.read(131073)
        if len(raw) > 131072 or 300 <= response.status < 400:
            raise ValueError("respuesta_invalida")
        json.dump([response.status, json.loads(raw) if raw else {}], sys.stdout)
    finally:
        conn.close()


if __name__ == "__main__":
    _http_worker()
