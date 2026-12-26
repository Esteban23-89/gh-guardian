"""Núcleo del guardián: política, almacén privado, instancia única y revocación.

Solo biblioteca estándar de Python 3 en Linux.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat
import threading
from typing import Any, Callable, Iterator, Protocol

from . import VERSION

STORE_SCHEMA = 1
MAX_WINDOW_SECONDS = 86400
MAX_MANDATES = 1000
MAX_STORE_BYTES = 8 * 1024 * 1024
MAX_SCOPE_BYTES = 8 * 1024
MAX_NAME_CHARS = 256
# El kernel presenta como 65534 a cualquier UID sin correspondencia en el espacio de
# nombres actual: no identifica a nadie, así que nunca puede recibir permisos.
OVERFLOW_UID = 65534
INVALID_UID = 2**32 - 1

STATUS_ACTION = "estado_mandato"
ADMIN_OPS = frozenset({"grant", "revoke_mandate", "revoke_uid", "status"})
RESERVED_ACTIONS = ADMIN_OPS | {"revoke"}

FORBIDDEN_RESULT_KEYS = frozenset(
    {
        "token",
        "secret",
        "private_key",
        "password",
        "credential",
        "credentials",
        "authorization",
        "store_path",
        "state_path",
    }
)
SECRET = re.compile(rb"(?:gh[pousr]_|github_pat_)[a-z0-9_]{16,}|-----BEGIN [A-Z ]*PRIVATE KEY", re.I)
_MANDATE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


class IsolationError(PermissionError):
    """Fallo cerrado: enlace simbólico, permisos inseguros o almacén corrupto."""


class InstanceLockedError(IsolationError):
    """Otro guardián vivo ya posee el mismo almacén o el mismo socket."""


class RevocationNotPersisted(IsolationError):
    """La revocación rige en este proceso, pero no pudo escribirse en disco."""


# --------------------------------------------------------------------------- rutas


def open_owned_dir(path: Path, *, create_mode: int | None, forbidden_bits: int) -> int:
    """Abre un directorio propio recorriendo la ruta sin seguir ningún enlace simbólico.

    Cada componente se abre relativo al anterior con O_NOFOLLOW, de modo que cambiar un
    tramo por un enlace durante el recorrido también falla.
    """
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts or len(path.parts) < 2:
        raise IsolationError("se requiere ruta absoluta sin '..'")
    walk = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        fd = os.open(path.anchor, walk)
        try:
            for index, part in enumerate(path.parts[1:], start=2):
                if create_mode is not None and index == len(path.parts):
                    try:
                        os.mkdir(part, create_mode, dir_fd=fd)
                        os.chmod(part, create_mode, dir_fd=fd)
                    except FileExistsError:
                        pass
                child = os.open(part, walk, dir_fd=fd)
                os.close(fd)
                fd = child
            real = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
        finally:
            os.close(fd)
    except OSError as exc:
        raise IsolationError("directorio inexistente, inaccesible o con enlace simbólico") from exc
    st = os.fstat(real)
    if st.st_uid != os.geteuid() or st.st_mode & forbidden_bits:
        os.close(real)
        raise IsolationError("propietario o permisos inseguros en directorio")
    return real


def open_private_dir(path: Path, *, create: bool = False) -> int:
    """Directorio del almacén y del canal de administración: exactamente del dueño (0700)."""
    return open_owned_dir(path, create_mode=0o700 if create else None, forbidden_bits=0o077)


def _check_private_file(st: os.stat_result) -> None:
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise IsolationError("se exige un fichero regular sin enlaces")
    if st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise IsolationError("propietario o permisos inseguros en fichero privado")


class InstanceLock:
    """`flock` exclusivo no bloqueante. El fichero no se borra: borrarlo crearía una carrera."""

    def __init__(self, dir_fd: int, name: str) -> None:
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW
        try:
            fd = os.open(name, flags, 0o600, dir_fd=dir_fd)
        except OSError as exc:
            raise IsolationError("no se pudo abrir el fichero de bloqueo") from exc
        try:
            _check_private_file(os.fstat(fd))
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.close(fd)
            raise InstanceLockedError("ya hay otro guardián activo") from exc
        except BaseException:
            os.close(fd)
            raise
        self._fd = fd

    def release(self) -> None:
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1


# ------------------------------------------------------------------------- almacén


def no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("clave_json_duplicada")
        obj[key] = value
    return obj


def _check_record(record: Any) -> None:
    ok = (
        isinstance(record, dict)
        and type(record.get("closed")) is bool
        and all(type(record.get(k)) is int for k in ("not_before", "not_after", "last_clock"))
        and isinstance(record.get("uid_grants"), dict)
        and all(isinstance(actions, list) for actions in record["uid_grants"].values())
        and isinstance(record.get("revoked_uids"), list)
    )
    if not ok:
        raise ValueError("registro de mandato inválido")
    ResourceScope.from_dict(record.get("scope"))


class SafeJsonStore:
    """Persistencia JSON atómica: dir_fd, O_NOFOLLOW, 0600, fsync y os.replace."""

    def __init__(self, state_path: Path, *, create_dir: bool = False) -> None:
        self.path = Path(state_path)
        dir_fd = open_private_dir(self.path.parent, create=create_dir)
        try:
            self._check_target(dir_fd)
        finally:
            os.close(dir_fd)

    def _check_target(self, dir_fd: int) -> None:
        try:
            st = os.lstat(self.path.name, dir_fd=dir_fd)
        except FileNotFoundError:
            return
        _check_private_file(st)

    def load(self) -> dict[str, Any]:
        dir_fd = open_private_dir(self.path.parent)
        try:
            try:
                fd = os.open(self.path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
            except FileNotFoundError:
                return {"schema": STORE_SCHEMA, "mandates": {}}
            except OSError as exc:
                raise IsolationError("no se pudo abrir el almacén de forma segura") from exc
        finally:
            os.close(dir_fd)
        with os.fdopen(fd, "rb") as fh:
            _check_private_file(os.fstat(fh.fileno()))
            raw = fh.read(MAX_STORE_BYTES + 1)
        try:
            if len(raw) > MAX_STORE_BYTES:
                raise ValueError("almacén demasiado grande")
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicate_keys)
            if not isinstance(data, dict) or data.get("schema") != STORE_SCHEMA:
                raise ValueError("esquema desconocido")
            if not isinstance(data.get("mandates"), dict):
                raise ValueError("estructura inválida")
            retired = data.get("retired", [])
            if not isinstance(retired, list) or not all(
                isinstance(mid, str) and _MANDATE_ID.fullmatch(mid) for mid in retired
            ):
                raise ValueError("identificadores retirados inválidos")
            for record in data["mandates"].values():
                _check_record(record)
        except (ValueError, RecursionError) as exc:
            raise IsolationError("almacén corrupto: fallo cerrado") from exc
        return data

    def save(self, data: dict[str, Any]) -> None:
        payload = json.dumps(data, sort_keys=True).encode("utf-8")
        if len(payload) > MAX_STORE_BYTES:
            raise IsolationError("almacén demasiado grande")
        dir_fd = open_private_dir(self.path.parent)
        tmp_name = f".{self.path.name}.{secrets.token_hex(8)}.tmp"
        try:
            self._check_target(dir_fd)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            with os.fdopen(os.open(tmp_name, flags, 0o600, dir_fd=dir_fd), "wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, self.path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            os.fsync(dir_fd)
        except BaseException:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
            raise
        finally:
            os.close(dir_fd)


# -------------------------------------------------------------------------- modelo


@dataclass(frozen=True)
class PeerCredentials:
    """Identidad obtenida del kernel vía SO_PEERCRED. Solo `uid` autoriza."""

    pid: int  # 0 si el proceso está en un espacio de PID no visible; es informativo.
    uid: int
    gid: int

    def __post_init__(self) -> None:
        if type(self.pid) is not int or self.pid < 0:
            raise ValueError("pid inválido")
        if type(self.uid) is not int or not 0 <= self.uid < INVALID_UID:
            raise ValueError("uid inválido")
        if type(self.gid) is not int or self.gid < 0:
            raise ValueError("gid inválido")


def _name(value: Any, label: str) -> str:
    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or len(value) > MAX_NAME_CHARS
        or not value.isprintable()
    ):
        raise ValueError(f"{label} inválido")
    return value


@dataclass(frozen=True)
class ResourceScope:
    """Repositorio, ramas exactas (sin comodines) y metadatos que deben coincidir."""

    repo: str
    branches: tuple[str, ...]
    metadata: tuple[tuple[str, str | int], ...] = ()

    def __post_init__(self) -> None:
        _name(self.repo, "repo")
        if not isinstance(self.branches, tuple) or not self.branches:
            raise ValueError("branches debe ser una tupla no vacía")
        for branch in self.branches:
            if any(c in _name(branch, "branch") for c in "*?["):
                raise ValueError("comodines prohibidos en branch")
        object.__setattr__(self, "branches", tuple(sorted(set(self.branches))))

        if not isinstance(self.metadata, tuple):
            raise ValueError("metadata debe ser una tupla de pares")
        normalized: dict[str, str | int] = {}
        for item in self.metadata:
            if not isinstance(item, tuple) or len(item) != 2:
                raise ValueError("par de metadata inválido")
            key, value = item
            _name(key, "clave de metadata")
            if type(value) is int:
                if value <= 0:
                    raise ValueError("entero de metadata debe ser positivo")
            else:
                _name(value, "valor de metadata")
            if key in normalized:
                raise ValueError("clave de metadata duplicada")
            normalized[key] = value
        object.__setattr__(self, "metadata", tuple(sorted(normalized.items())))

    def matches_target(self, target: Any) -> bool:
        return (
            type(target) is ResourceScope
            and target.repo == self.repo
            and set(target.branches) <= set(self.branches)
            and target.metadata == self.metadata
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "repo": self.repo,
            "branches": list(self.branches),
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Any) -> ResourceScope:
        if not isinstance(data, dict) or not data.keys() <= {"repo", "branches", "metadata"}:
            raise ValueError("target inválido")
        branches = data.get("branches")
        metadata = data.get("metadata", {})
        if not isinstance(branches, list) or not isinstance(metadata, dict):
            raise ValueError("target inválido")
        return cls(
            repo=data.get("repo"),  # type: ignore[arg-type]
            branches=tuple(branches),
            metadata=tuple(metadata.items()),
        )


# ------------------------------------------------------------------------- backend


class ActionBackend(Protocol):
    """Ejecuta operaciones ya autorizadas.

    Debe admitir llamadas concurrentes, imponer sus propios plazos de red y enumerar en
    `supported_actions` todo lo que sabe hacer; nada fuera de esa lista es concedible.
    """

    supported_actions: frozenset[str]

    def execute(
        self, mandate_id: str, action: str, scope: ResourceScope, params: dict[str, Any]
    ) -> dict[str, Any]: ...


class SimulatedGitHubBackend:
    """Backend sintético: sin red ni secretos. Toda respuesta lleva `simulated: true`."""

    supported_actions = frozenset({"read_ref", "read_pr", "leer_revision", "proponer_cambio"})

    def __init__(self) -> None:
        # Marcadores ficticios para comprobar que ninguna respuesta los filtra.
        self._fake_private_key = "FAKE-PEM-PRIVATE-KEY-NEVER-EXPOSED"
        self._fake_installation_token = "ghs_FAKE_TOKEN_NEVER_EXPOSED"
        self.invocations: list[dict[str, Any]] = []

    def execute(
        self, mandate_id: str, action: str, scope: ResourceScope, params: dict[str, Any]
    ) -> dict[str, Any]:
        if action not in self.supported_actions:
            raise ValueError("acción no implementada")
        self.invocations.append({"mandate_id": mandate_id, "action": action, "repo": scope.repo})
        result: dict[str, Any] = {
            "action": action,
            "repo": scope.repo,
            "branch": scope.branches[0],
            "status": "ok",
            "simulated": True,
        }
        if action == "proponer_cambio":
            title = params.get("title")
            result["proposal_id"] = f"sim-{mandate_id}-1"
            result["title"] = title.strip()[:120] if type(title) is str else "cambio_simulado"
        return result


def sanitize_result(result: Any) -> dict[str, Any]:
    """Última barrera ante un backend defectuoso; no sustituye a un backend correcto."""
    if not isinstance(result, dict):
        raise ValueError("resultado de backend inválido")
    clean: dict[str, Any] = {}
    for key, value in result.items():
        if type(key) is not str or key.lower() in FORBIDDEN_RESULT_KEYS:
            raise ValueError("clave prohibida en resultado")
        items = value if isinstance(value, list) else [value]
        for item in items:
            if item is not None and type(item) not in (str, int, bool):
                raise ValueError("valor no permitido en resultado")
            if type(item) is str and SECRET.search(item.encode()):
                raise ValueError("posible secreto en resultado")
        clean[key] = list(value) if isinstance(value, list) else value
    return clean


# -------------------------------------------------------------------------- motor


class _PriorityMutex:
    """Exclusión mutua en la que administración adelanta a todos los clientes en espera.

    Con un `Lock` normal, una avalancha de clientes podría retrasar sin cota a `revoke`;
    aquí espera, como máximo, a la sección crítica que ya esté en curso.
    """

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._held = False
        self._admin_waiting = 0

    @contextmanager
    def admin(self) -> Iterator[None]:
        with self._cond:
            self._admin_waiting += 1
            try:
                self._cond.wait_for(lambda: not self._held)
                self._held = True
            finally:
                self._admin_waiting -= 1
        try:
            yield
        finally:
            self._release()

    @contextmanager
    def client(self) -> Iterator[None]:
        with self._cond:
            self._cond.wait_for(lambda: not self._held and not self._admin_waiting)
            self._held = True
        try:
            yield
        finally:
            self._release()

    def _release(self) -> None:
        with self._cond:
            self._held = False
            self._cond.notify_all()


@dataclass(frozen=True, eq=False)
class DispatchTicket:
    """Despacho comprometido antes de cualquier revocación posterior."""

    mandate_id: str
    uid: int


class GuardianPolicyEngine:
    """Evalúa mandatos y ordena cada despacho respecto de las revocaciones.

    `begin_dispatch` decide y anota el despacho en una sola sección crítica; `revoke_*`
    usa la misma exclusión y devuelve cuántos despachos anteriores siguen en curso. Por
    tanto, tras confirmarse una revocación no se compromete ninguno nuevo, y si devuelve 0
    (o baja a 0 después) ya no puede producirse ninguna llamada más al backend.

    El motor supone un único proceso por almacén: `GuardianService` lo impone con `flock`.
    """

    def __init__(
        self,
        store: SafeJsonStore,
        clock: Callable[[], int],
        *,
        grantable_actions: frozenset[str] | None = None,
    ) -> None:
        self._store = store
        self._clock = clock
        self._grantable = grantable_actions
        self._mutex = _PriorityMutex()
        self._in_flight: set[DispatchTicket] = set()
        # Revocaciones de este proceso: rigen aunque falle la escritura en disco.
        self._revoked: set[tuple[str, int | None]] = set()

    # -- administración

    def register_mandate(
        self,
        mandate_id: str,
        scope: ResourceScope,
        not_before: int,
        not_after: int,
        uid_grants: dict[int, set[str] | frozenset[str]],
    ) -> None:
        if (type(mandate_id) is not str or not _MANDATE_ID.fullmatch(mandate_id)
                or SECRET.search(mandate_id.encode())):
            raise ValueError("mandate_id inválido")
        if type(scope) is not ResourceScope or len(json.dumps(scope.to_dict())) > MAX_SCOPE_BYTES:
            raise ValueError("scope inválido")
        if type(not_before) is not int or type(not_after) is not int:
            raise ValueError("ventana temporal inválida")
        if not_before < 0 or not 0 < not_after - not_before <= MAX_WINDOW_SECONDS:
            raise ValueError("plazo de mandato inválido")
        if not isinstance(uid_grants, dict) or not uid_grants:
            raise ValueError("uid_grants debe contener al menos un UID")
        grants: dict[str, list[str]] = {}
        for uid, actions in uid_grants.items():
            if type(uid) is not int or not 0 <= uid < INVALID_UID or uid == OVERFLOW_UID:
                raise ValueError("uid no concedible")
            names = {_name(action, "acción") for action in actions}
            if not names or names & RESERVED_ACTIONS:
                raise ValueError("acciones vacías o reservadas")
            if self._grantable is not None and not names <= self._grantable | {STATUS_ACTION}:
                raise ValueError("acción no implementada por el backend")
            grants[str(uid)] = sorted(names)

        with self._mutex.admin():
            state = self._store.load()
            retired = state.setdefault("retired", [])
            if mandate_id in state["mandates"] or mandate_id in retired:
                # También si está cerrado: un identificador revocado nunca revive.
                raise ValueError("mandato duplicado")
            # Conservar solo los identificadores para impedir reutilización.
            now = self._now()
            busy = {ticket.mandate_id for ticket in self._in_flight}
            expired = {mid for mid, record in state["mandates"].items()
                       if mid not in busy and now is not None and now >= record["not_after"]}
            for mid in sorted(expired):
                del state["mandates"][mid]
                retired.append(mid)
            if len(state["mandates"]) >= MAX_MANDATES:
                raise ValueError("almacén lleno")
            state["mandates"][mandate_id] = {
                "scope": scope.to_dict(),
                "not_before": not_before,
                "not_after": not_after,
                "last_clock": -1,
                "closed": False,
                "uid_grants": grants,
                "revoked_uids": [],
            }
            self._store.save(state)
            self._revoked = {key for key in self._revoked if key[0] not in expired}

    def revoke_mandate(self, mandate_id: str) -> int:
        """Cierra el mandato. Devuelve los despachos previos aún en curso."""
        return self._revoke(mandate_id, None)

    def revoke_uid(self, mandate_id: str, uid: int) -> int:
        """Retira un UID del mandato. Devuelve sus despachos previos aún en curso."""
        if type(uid) is not int or uid < 0:
            raise ValueError("uid inválido")
        return self._revoke(mandate_id, uid)

    def _revoke(self, mandate_id: str, uid: int | None) -> int:
        with self._mutex.admin():
            key = (mandate_id, uid)
            added = key not in self._revoked
            self._revoked.add(key)
            try:
                state = self._store.load()
                record = state["mandates"].get(mandate_id)
                if record is None:
                    if added:
                        self._revoked.discard(key)
                    raise KeyError("mandato inexistente")
                if uid is None:
                    record["closed"] = True
                else:
                    record["uid_grants"].pop(str(uid), None)
                    if uid not in record["revoked_uids"]:
                        record["revoked_uids"].append(uid)
                self._store.save(state)
            except OSError as exc:
                raise RevocationNotPersisted("revocación vigente solo en memoria") from exc
            return sum(
                t.mandate_id == mandate_id and uid in (None, t.uid) for t in self._in_flight
            )

    def admin_status(self, mandate_id: str | None = None) -> dict[str, Any]:
        with self._mutex.admin():
            mandates = self._store.load()["mandates"]
            if mandate_id is None:
                ids = sorted(mandates)
                return {
                    "version": VERSION,
                    "mandates": len(ids),
                    "active": sum(self._state_of(i, mandates[i]) == "vigente" for i in ids),
                    "in_flight": len(self._in_flight),
                    "mandate_ids": ids[:50],
                    "truncated": len(ids) > 50,
                }
            record = mandates.get(mandate_id)
            if record is None:
                raise KeyError("mandato inexistente")
            in_flight: dict[str, int] = {}
            for ticket in self._in_flight:
                if ticket.mandate_id == mandate_id:
                    in_flight[str(ticket.uid)] = in_flight.get(str(ticket.uid), 0) + 1
            return {
                "mandate_id": mandate_id,
                "state": self._state_of(mandate_id, record),
                "scope": record["scope"],
                "not_before": record["not_before"],
                "not_after": record["not_after"],
                "uid_grants": record["uid_grants"],
                "revoked_uids": record["revoked_uids"],
                "in_flight": in_flight,
            }

    # -- clientes

    def evaluate(
        self, peer: PeerCredentials, mandate_id: str, action: str, target: ResourceScope | None
    ) -> tuple[bool, str]:
        """Decisión sin despacho. Para ejecutar, usar siempre `begin_dispatch`."""
        with self._mutex.client():
            decision = self._decide(peer, mandate_id, action, target)
            return decision == "permitida", decision

    def begin_dispatch(
        self, peer: PeerCredentials, mandate_id: str, action: str, target: ResourceScope | None
    ) -> tuple[DispatchTicket | None, str]:
        with self._mutex.client():
            decision = self._decide(peer, mandate_id, action, target)
            if decision != "permitida":
                return None, decision
            ticket = DispatchTicket(mandate_id, peer.uid)
            self._in_flight.add(ticket)
            return ticket, decision

    def finish_dispatch(self, ticket: DispatchTicket) -> bool:
        """Da por terminado el despacho e indica si el permiso sigue vigente."""
        with self._mutex.client():
            self._in_flight.discard(ticket)
            record = self._store.load()["mandates"].get(ticket.mandate_id)
            return (
                record is not None
                and str(ticket.uid) in record["uid_grants"]
                and (ticket.mandate_id, ticket.uid) not in self._revoked
                and self._state_of(ticket.mandate_id, record) == "vigente"
            )

    def mandate_summary(self, mandate_id: str) -> dict[str, Any]:
        """Resumen apto para clientes: no incluye otros UID ni rutas."""
        with self._mutex.client():
            record = self._store.load()["mandates"].get(mandate_id)
            if record is None:
                raise KeyError("mandato inexistente")
            state = self._state_of(mandate_id, record)
            return {
                "mandate_id": mandate_id,
                "repo": record["scope"]["repo"],
                "branches": list(record["scope"]["branches"]),
                "not_before": record["not_before"],
                "not_after": record["not_after"],
                "state": state,
                "closed": state in ("cerrado", "vencido"),
            }

    # -- internos (con la exclusión tomada)

    def _now(self) -> int | None:
        try:
            now = self._clock()
        except (OSError, ValueError, OverflowError):
            return None
        return now if type(now) is int else None

    def _state_of(self, mandate_id: str, record: dict[str, Any]) -> str:
        now = self._now()
        if record["closed"] or (mandate_id, None) in self._revoked:
            return "cerrado"
        if now is None or now < record["last_clock"]:
            return "reloj_incierto"
        if now >= record["not_after"]:
            return "vencido"
        return "vigente" if now >= record["not_before"] else "no_iniciado"

    def _decide(
        self, peer: PeerCredentials, mandate_id: str, action: str, target: ResourceScope | None
    ) -> str:
        if type(peer) is not PeerCredentials:
            return "credenciales_peer_invalidas"
        state = self._store.load()
        record = state["mandates"].get(mandate_id)
        # Un UID ajeno recibe lo mismo exista o no el mandato: no puede enumerarlos.
        if (
            record is None
            or str(peer.uid) not in record["uid_grants"]
            or peer.uid in record["revoked_uids"]
            or (mandate_id, peer.uid) in self._revoked
        ):
            return "uid_no_autorizado_o_revocado"

        current = self._state_of(mandate_id, record)
        if current == "cerrado":
            return current
        if current in ("vencido", "reloj_incierto"):
            record["closed"] = True
            self._store.save(state)
            return current
        now = self._now()
        if now is not None and now > record["last_clock"]:
            # Persistido para detectar un retroceso del reloj incluso tras reiniciar.
            record["last_clock"] = now
            self._store.save(state)
        if current == "no_iniciado":
            return current

        if action not in record["uid_grants"][str(peer.uid)]:
            return "operacion_denegada"
        if target is None and action == STATUS_ACTION:
            return "permitida"
        if not ResourceScope.from_dict(record["scope"]).matches_target(target):
            return "destino_incorrecto"
        return "permitida"
