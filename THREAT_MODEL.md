# Modelo de amenazas (`gh-guardian v0.2.0`)

## Qué sí protege
1. **Custodia de la clave privada (`.pem`):** vive en un directorio `0700` propiedad de un usuario de sistema sin `/home` ni escritorio (`/usr/bin/nologin`), inaccesible para los agentes.
2. **Tokens efímeros sin caché:** cada operación pide un token de instalación limitado a un solo repositorio y permisos mínimos, y ejecuta `DELETE /installation/token` en `finally`.
3. **Alcance estricto por mandato:** validación `fullmatch` de repositorio, rama exacta `refs/heads/cc/...` y SHA. Prohibidos `main`, `master`, `force`, `delete`, `merge` y rutas `.github/`.
4. **Canal administrativo separado:** `grant`, `status` y `revoke` solo corren por `admin.sock` (`0600`). Un cliente lento en el socket público no bloquea un `revoke`.
5. **Integridad local:** `O_NOFOLLOW`, `fstat`, `flock` de instancia única, deadline monotónico anti-Slowloris y auditoría privada (`audit.jsonl`).

## Qué NO protege
1. **Agentes bajo el mismo `UID` Linux:** `SO_PEERCRED` identifica el usuario del kernel, no la sesión del agente. Dos procesos del mismo usuario comparten mandato.
2. **Escalada a `root`:** si un agente dispone de `sudo` sin contraseña o grupo `docker`, puede romper el aislamiento del sistema operativo.
3. **GitHub Actions:** desactiva Actions y evita secretos en el repositorio piloto; también protege `main` con reglas de rama sin bypass para la App.
4. **Borrado garantizado en RAM:** Python no garantiza sobrescribir físicamente la memoria de un string tras liberar su referencia.
