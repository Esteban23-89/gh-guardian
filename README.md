# gh-guardian

Un servicio local para que un proceso pueda trabajar en una rama de GitHub sin recibir la clave de la App ni su token de instalación. El administrador concede un mandato a un UID de Linux, con repositorio, rama exacta, acciones y plazo de hasta 24 horas.

| Acción | Efecto |
| --- | --- |
| `read_ref` | Devuelve el SHA de la punta de la rama autorizada. |
| `push_commit` | Crea o reemplaza un archivo de hasta 11 KiB en un commit. Exige el SHA esperado. Si falta la rama, puede crearla desde `main` con la base concedida y el SHA correcto. |
| `open_pr` | Crea un PR en borrador hacia `main` o devuelve el PR abierto existente, sin cambiar su estado. |

Solo admite ramas `refs/heads/cc/<nombre>` con letras minúsculas, números y guiones. El nombre comienza por letra o número y mide hasta 63 caracteres. Se excluyen `main` y `master`. No admite force push, merge, borrado ni rutas con componentes que empiecen por `.git`, incluida `.github/`.

## Requisitos

- Linux con sockets Unix y `SO_PEERCRED`, Python 3.10 o posterior y OpenSSL en `/usr/bin/openssl`. El programa usa la biblioteca estándar de Python.
- Para instalar, usa un entorno virtual con pip y setuptools. El ejemplo usa systemd.
- Una GitHub App propia instalada solo en los repositorios necesarios. Para las tres operaciones necesita lectura y escritura de Contents y Pull requests. Anota el ID de App y el de instalación. Guarda el PEM fuera del repositorio.
- Una cuenta dedicada al servicio y otra para cada cliente que deba tener permisos distintos. En el ejemplo ya existe la cuenta cliente `agente`.

## Instalación en Linux

Desde una copia revisada del código, construye la rueda como usuario sin privilegios. Comprueba el artefacto antes de instalarlo. La cuenta del servicio y los clientes deben carecer de escritura en el entorno instalado y sus directorios padre.

```sh
python3 -m pip wheel --no-deps --wheel-dir dist .
sudo python3 -m venv /opt/gh-guardian
sudo /opt/gh-guardian/bin/python -m pip install --no-index --no-deps dist/gh_guardian-0.3.0-py3-none-any.whl
sudo chown -R root:root /opt/gh-guardian
sudo chmod -R go-w /opt/gh-guardian

sudo groupadd --system gh-clients
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin gh-guardian
sudo usermod -aG gh-clients agente
sudo install -d -o gh-guardian -g gh-guardian -m 0700 /var/lib/gh-guardian
sudo install -o gh-guardian -g gh-guardian -m 0400 /ruta/privada/app.pem /var/lib/gh-guardian/app.pem
```

Renueva la sesión del cliente para aplicar el grupo. El PEM debe ser un archivo regular del servicio, sin enlaces, con modo `0400` o `0600`. Usa rutas absolutas sin enlaces simbólicos.

Guarda esta unidad como `/etc/systemd/system/gh-guardian.service`, propiedad de root. Sustituye ambos ID.

```ini
[Unit]
Description=gh-guardian

[Service]
User=gh-guardian
Group=gh-clients
RuntimeDirectory=gh-guardian
RuntimeDirectoryMode=0750
UMask=0077
ExecStart=/opt/gh-guardian/bin/gh-guardian serve --backend github-app --private-dir /var/lib/gh-guardian --client-socket /run/gh-guardian/client.sock --group-clients --app-id 12345 --installation-id 67890 --key-path /var/lib/gh-guardian/app.pem
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/gh-guardian /run/gh-guardian
LimitCORE=0
TimeoutStopSec=30
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now gh-guardian
sudo -u gh-guardian /opt/gh-guardian/bin/gh-guardian status --admin-socket /var/lib/gh-guardian/admin.sock
```

El directorio privado contiene el socket administrativo, los mandatos y `audit.jsonl`. El grupo solo necesita acceso al socket cliente. El estado local no comprueba la conexión con GitHub.

## Ejemplo completo

Usa Bash como operador con permiso para ejecutar las órdenes bajo ambas cuentas. Sustituye `org/demo` y usa una rama existente `cc/notas` distinta de la predeterminada. Cada ejecución necesita un identificador nuevo. Si falta la rama, obtén por separado el SHA de `main` y úsalo en el primer commit en lugar de ejecutar `read-ref`.

```bash
set -euo pipefail
bin=/opt/gh-guardian/bin/gh-guardian
admin=/var/lib/gh-guardian/admin.sock
mid="notas-$(date +%s)"
scope=(--mandate "$mid" --repo org/demo --branch refs/heads/cc/notas --metadata base=main)
client=(--client-socket /run/gh-guardian/client.sock --server-uid "$(id -u gh-guardian)")

sudo -u gh-guardian "$bin" grant --admin-socket "$admin" "${scope[@]}" \
  --uid "$(id -u agente)" --ttl 900 --action read_ref --action push_commit --action open_pr

revocar() {
  sudo -u gh-guardian "$bin" revoke --admin-socket "$admin" --mandate "$mid" --drain 10
}
trap revocar EXIT

extraer_sha() {
  python3 -c 'import json,sys
r=json.load(sys.stdin)
print(r,file=sys.stderr)
if not r["ok"] or r["result"].get("warning"): sys.exit(1)
print(r["result"]["sha"])'
}
sha=$(sudo -u agente "$bin" read-ref "${client[@]}" "${scope[@]}" | extraer_sha)
nuevo=$(sudo -u agente "$bin" client "${client[@]}" "${scope[@]}" --action push_commit \
  --param expected_head="$sha" --param path=notas.txt --param message="Añadir notas" \
  --param content_b64="$(printf 'Notas de revisión\n' | base64 -w0)" | extraer_sha)
sudo -u agente "$bin" client "${client[@]}" "${scope[@]}" --action open_pr \
  --param expected_head="$nuevo" --param title="Revisar notas" --param body="Cambio en notas.txt"
trap - EXIT
revocar
```

Revisa `in_flight` al revocar. Si sigue por encima de cero, consulta `status --mandate` con el socket administrativo. Ante `resultado_indeterminado`, comprueba la rama y los PR antes de repetir. Si aparece `revocacion_no_confirmada`, revisa la instalación y el registro privado. La escritura puede haber terminado correctamente.

## Límites y pruebas

- Dos procesos con el mismo UID comparten permisos. Root controla la máquina. El backend real exige `--group-clients` y una cuenta de servicio sin privilegios. Reserva `--allow-same-uid` para pruebas aisladas. Nunca se concede un mandato real al UID 0.
- Protege `main` en GitHub y revisa CI y Actions. Un cambio en código, dependencias o scripts puede ejecutar tareas aunque se bloquee `.github/`.
- Python puede conservar copias en RAM. El detector de secretos reconoce algunos patrones. Evita datos sensibles en argumentos, archivos y nombres.
- El límite de trama es 16 KiB para todo el JSON. Los metadatos pueden reducir el tamaño útil. Solo se ha probado en Linux. Consulta [el modelo de amenazas](THREAT_MODEL.md).

Desde el repositorio, ejecuta la suite sin credenciales ni tráfico a GitHub.

```sh
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
```

## Futuras actualizaciones

- Validar Windows, WSL y otros sistemas.
- Admitir commits de varios archivos.
- Hacer configurables el prefijo de rama, la base y las rutas permitidas.
- Rotar `audit.jsonl` con límites de retención.
- Automatizar las pruebas y la instalación del paquete en CI.
