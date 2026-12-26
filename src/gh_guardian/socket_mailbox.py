"""Buzón del guardián: canal de clientes y canal de administración sobre AF_UNIX.

Son dos sockets en directorios distintos, cada uno con su hilo de aceptación y su cupo de
conexiones: saturar el de clientes no consume nada del de administración.

Trama: 4 bytes de longitud (`!I`) + objeto JSON UTF-8 de hasta 16 KiB. Una petición por
conexión.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import selectors
import socket
import stat
import struct
import threading
import time
from typing import Any, Callable

from .core import (
    SECRET,
    ADMIN_OPS,
    OVERFLOW_UID,
    RESERVED_ACTIONS,
    STATUS_ACTION,
    ActionBackend,
    GuardianPolicyEngine,
    InstanceLock,
    IsolationError,
    PeerCredentials,
    ResourceScope,
    RevocationNotPersisted,
    SafeJsonStore,
    no_duplicate_keys,
    open_owned_dir,
    open_private_dir,
    sanitize_result,
)


MAX_FRAME_BYTES = 16 * 1024
MAX_JSON_DEPTH = 16
MAX_SUN_PATH_BYTES = 107  # sockaddr_un.sun_path: 108 menos el NUL final.
DEFAULT_IO_TIMEOUT = 2.0
DEFAULT_MAX_CONNECTIONS = 32
DEFAULT_MAX_PER_UID = 8
ADMIN_MAX_CONNECTIONS = 8
STATE_NAME = "state.json"
ADMIN_SOCKET_NAME = "admin.sock"
LOCK_NAME = "guardian.lock"

_HEADER = struct.Struct("!I")
_PEERCRED = struct.Struct("iII")
_JSON_STRING = re.compile(rb'"(?:[^"\\]|\\.)*"', re.DOTALL)

Reply = tuple[bool, str, "dict[str, Any] | None"]
PeerProvider = Callable[[socket.socket], PeerCredentials]


class FrameSizeError(ValueError):
    """Trama vacía o superior al límite."""


def get_peer_credentials(conn: socket.socket) -> PeerCredentials:
    """(pid, uid, gid) del otro extremo según el kernel, fijados al conectar o escuchar."""
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _PEERCRED.size)
    return PeerCredentials(*_PEERCRED.unpack(raw))


# -------------------------------------------------------------------------- tramas


def _recv_exact(sock: socket.socket, size: int, deadline: float) -> bytes:
    data = bytearray()
    while len(data) < size:
        rest = deadline - time.monotonic()
        if rest <= 0:
            raise TimeoutError("plazo_total_agotado")
        sock.settimeout(rest)
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError("conexion_truncada")
        data += chunk
    return bytes(data)


def _reject_constant(_name: str) -> Any:
    raise ValueError("constante_json_no_estandar")


def decode_body(body: bytes) -> dict[str, Any]:
    """JSON estricto. Todo rechazo es ValueError, incluida la recursión excesiva.

    El límite de profundidad es propio porque los intérpretes difieren: CPython 3.14
    acepta sin RecursionError cualquier anidamiento que quepa en 16 KiB.
    """
    depth = 0
    for byte in _JSON_STRING.sub(b"", body):
        if byte in b"[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError("json_demasiado_profundo")
        elif byte in b"]}":
            depth -= 1
    try:
        parsed = json.loads(
            body.decode("utf-8"),
            object_pairs_hook=no_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except RecursionError as exc:
        raise ValueError("json_demasiado_profundo") from exc
    if not isinstance(parsed, dict):
        raise ValueError("frame_json_no_es_objeto")
    return parsed


def send_frame(
    sock: socket.socket, payload: dict[str, Any], *, max_frame_bytes: int = MAX_FRAME_BYTES
) -> None:
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if len(encoded) > max_frame_bytes:
        raise FrameSizeError("payload_fuera_de_limite")
    sock.sendall(_HEADER.pack(len(encoded)) + encoded)


def recv_frame(
    sock: socket.socket,
    *,
    total_timeout: float,
    max_frame_bytes: int = MAX_FRAME_BYTES,
) -> dict[str, Any]:
    """Recibe una trama con un único plazo monotónico para cabecera y cuerpo."""
    deadline = time.monotonic() + total_timeout
    (length,) = _HEADER.unpack(_recv_exact(sock, _HEADER.size, deadline))
    if not 0 < length <= max_frame_bytes:
        raise FrameSizeError("payload_fuera_de_limite")
    return decode_body(_recv_exact(sock, length, deadline))


# ------------------------------------------------------------------------ servidor


class _BoundedServer:
    """Un hilo acepta; cada conexión admitida usa un hilo propio dentro de un cupo.

    Sin cupo no hay cola: se responde `saturado` y se cierra.
    """

    def __init__(
        self,
        socket_path: Path,
        dir_fd: int,
        *,
        socket_mode: int,
        handler: Callable[[PeerCredentials, dict[str, Any]], Reply],
        max_connections: int,
        max_per_uid: int,
        io_timeout: float,
        peercred_provider: PeerProvider,
        only_uid: int | None = None,
        audit=None,
    ) -> None:
        self._path = socket_path
        self._dir_fd = dir_fd
        self._mode = socket_mode
        self._handler = handler
        self._max_connections = max_connections
        self._max_per_uid = max_per_uid
        self._io_timeout = io_timeout
        self._peercred = peercred_provider
        self._only_uid = only_uid
        self._audit = audit
        self._active: dict[threading.Thread, tuple[int, socket.socket]] = {}
        self._active_lock = threading.Lock()
        self._stopping = threading.Event()
        self._thread: threading.Thread | None = None
        self._wake_r, self._wake_w = socket.socketpair()
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._inode = -1
        try:
            self._bind()
        except BaseException:
            self._close_sockets()
            raise

    def _lstat(self) -> os.stat_result | None:
        try:
            return os.lstat(self._path.name, dir_fd=self._dir_fd)
        except FileNotFoundError:
            return None

    def _bind(self) -> None:
        # Quien llama posee ya el flock: un socket previo solo puede ser un resto muerto.
        st = self._lstat()
        if st is not None:
            if not stat.S_ISSOCK(st.st_mode) or st.st_uid != os.geteuid():
                raise IsolationError("ruta de socket ocupada por un objeto no permitido")
            os.unlink(self._path.name, dir_fd=self._dir_fd)
        previous = os.umask(0o177)
        try:
            self._listener.bind(str(self._path))
        finally:
            os.umask(previous)
        st = self._lstat()
        if st is None or not stat.S_ISSOCK(st.st_mode):
            raise IsolationError("el directorio del socket cambió durante el enlace")
        self._inode = st.st_ino
        os.chmod(self._path.name, self._mode, dir_fd=self._dir_fd)

    def start(self) -> None:
        self._listener.listen(64)
        self._listener.setblocking(False)
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    @property
    def active_connections(self) -> int:
        with self._active_lock:
            return len(self._active)

    def is_alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def stop(self, grace: float) -> bool:
        """Deja de aceptar y espera a los hilos. False si alguno sigue; puede repetirse."""
        if not self._stopping.is_set():
            self._stopping.set()
            self._wake_w.send(b"x")
            if self._thread is not None:
                self._thread.join()
            st = self._lstat()
            if st is not None and stat.S_ISSOCK(st.st_mode) and st.st_ino == self._inode:
                os.unlink(self._path.name, dir_fd=self._dir_fd)
            self._close_sockets()
        with self._active_lock:
            pending = list(self._active.items())
            for _thread, (_uid, conn) in pending:
                try:
                    conn.shutdown(socket.SHUT_RD)  # Despierta lecturas retenidas.
                except OSError:
                    pass
        deadline = time.monotonic() + grace
        for thread, _ in pending:
            thread.join(max(0.0, deadline - time.monotonic()))
        return not any(thread.is_alive() for thread, _ in pending)

    def _close_sockets(self) -> None:
        for sock in (self._listener, self._wake_r, self._wake_w):
            sock.close()

    def _accept_loop(self) -> None:
        with selectors.DefaultSelector() as selector:
            selector.register(self._listener, selectors.EVENT_READ)
            selector.register(self._wake_r, selectors.EVENT_READ)
            while True:
                selector.select()
                if self._stopping.is_set():
                    return
                try:
                    conn, _ = self._listener.accept()
                except BlockingIOError:
                    continue
                except OSError:
                    # P. ej. EMFILE: ceder y reintentar; nunca abandonar el servicio.
                    self._stopping.wait(0.05)
                    continue
                self._admit(conn)

    def _admit(self, conn: socket.socket) -> None:
        conn.setblocking(False)  # Este hilo no puede quedar retenido por un cliente.
        try:
            peer = self._peercred(conn)
        except (OSError, ValueError, struct.error):
            self._refuse(conn, "credenciales_peer_invalidas")
            return
        if self._only_uid is not None and peer.uid != self._only_uid:
            self._refuse(conn, "admin_uid_no_autorizado", peer.uid)
            return
        worker = threading.Thread(target=self._serve, args=(conn, peer), daemon=True)
        with self._active_lock:
            same_uid = sum(uid == peer.uid for uid, _ in self._active.values())
            admitted = len(self._active) < self._max_connections and same_uid < self._max_per_uid
            if admitted:
                self._active[worker] = (peer.uid, conn)
        if not admitted:
            self._refuse(conn, "saturado", peer.uid)
            return
        try:
            worker.start()
        except RuntimeError:
            with self._active_lock:
                del self._active[worker]
            self._refuse(conn, "saturado", peer.uid)

    def _refuse(self, conn: socket.socket, decision: str, uid=None) -> None:
        with conn:
            if not self._record(uid, {}, decision):
                decision = "auditoria_fallida"
            self._reply(conn, (False, decision, None))

    def _record(self, uid, request, decision):
        if self._audit is None:
            return True
        try:
            self._audit(uid, request, decision, self._only_uid is not None)
            return True
        except Exception:
            return False

    def _serve(self, conn: socket.socket, peer: PeerCredentials) -> None:
        try:
            with conn:
                request = {}
                try:
                    request = recv_frame(conn, total_timeout=self._io_timeout)
                except FrameSizeError:
                    reply: Reply = (False, "payload_demasiado_grande", None)
                except ValueError:
                    reply = (False, "json_invalido", None)
                except (EOFError, OSError):
                    self._record(peer.uid, {}, "trama_incompleta")
                    return
                else:
                    reply = self._guarded(peer, request)
                if not reply[0] or reply[1] in ("concedido", "revocado"):
                    if not self._record(peer.uid, request, reply[1]):
                        reply = (False, "auditoria_final_fallida", None)
                conn.settimeout(self._io_timeout)
                self._reply(conn, reply)
        finally:
            with self._active_lock:
                self._active.pop(threading.current_thread(), None)

    def _guarded(self, peer: PeerCredentials, request: dict[str, Any]) -> Reply:
        try:
            if self._only_uid is not None and request.get("op") == "grant":
                if not self._record(peer.uid, request, "intento"):
                    return False, "auditoria_fallida", None
            return self._handler(peer, request)
        except IsolationError:
            return False, "error_aislamiento", None
        except Exception:
            return False, "error_interno", None

    @staticmethod
    def _reply(conn: socket.socket, reply: Reply) -> None:
        ok, decision, result = reply
        try:
            try:
                send_frame(conn, {"ok": ok, "decision": decision, "result": result})
            except FrameSizeError:
                send_frame(
                    conn, {"ok": False, "decision": "respuesta_demasiado_grande", "result": None}
                )
        except OSError:
            pass


# ----------------------------------------------------------------------- protocolos


def _clean_params(raw: Any) -> dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("params inválido")
    for key, value in raw.items():
        if not key.strip() or (value is not None and type(value) not in (str, int, bool)):
            raise ValueError("params inválido")
    return raw


class _ClientHandler:
    """Única puerta de los agentes. No contiene ninguna ruta hacia operaciones admin."""

    def __init__(self, engine: GuardianPolicyEngine, backend: ActionBackend) -> None:
        self._engine = engine
        self._backend = backend

    def __call__(self, peer: PeerCredentials, request: dict[str, Any]) -> Reply:
        if hasattr(self._backend, "permits_uid") and not self._backend.permits_uid(peer.uid):
            return False, "uid_no_aislado", None
        action = request.get("action")
        if "op" in request or (type(action) is str and action in RESERVED_ACTIONS):
            return False, "operacion_administrativa_prohibida", None
        # La lista cerrada rechaza identidades autodeclaradas (uid, ejecutor, token...).
        mandate_id = request.get("mandate_id")
        if (
            not request.keys() <= {"mandate_id", "action", "target", "params"}
            or type(mandate_id) is not str
            or type(action) is not str
        ):
            return False, "solicitud_invalida", None
        try:
            raw_target = request.get("target")
            target = None if raw_target is None else ResourceScope.from_dict(raw_target)
            params = _clean_params(request.get("params"))
            if (target and hasattr(self._backend, "validate_grant")
                    and len(raw_target["branches"]) != 1):
                raise ValueError
        except ValueError:
            return False, "solicitud_invalida", None

        if action == STATUS_ACTION:
            allowed, decision = self._engine.evaluate(peer, mandate_id, action, target)
            if not allowed:
                return False, decision, None
            return True, decision, sanitize_result(self._engine.mandate_summary(mandate_id))

        ticket, decision = self._engine.begin_dispatch(peer, mandate_id, action, target)
        if ticket is None or target is None:
            return False, decision, None
        if hasattr(self._backend, "dispatch"):
            ok, reason, result = self._backend.dispatch(
                self._engine, ticket, peer, action, target, params)
            return ok, reason, sanitize_result(result) if ok else None
        still_valid = False
        try:
            raw_result = self._backend.execute(mandate_id, action, target, params)
        finally:
            still_valid = self._engine.finish_dispatch(ticket)
        if not still_valid:
            # La operación empezó antes de la revocación; su resultado ya no se entrega.
            return False, "permiso_perdido_en_vuelo", None
        return True, decision, sanitize_result(raw_result)


class _AdminHandler:
    _KEYS = {
        "grant": {"op", "mandate_id", "scope", "not_before", "not_after", "uid_grants"},
        "revoke_mandate": {"op", "mandate_id"},
        "revoke_uid": {"op", "mandate_id", "uid"},
        "status": {"op", "mandate_id"},
    }

    def __init__(
        self, engine: GuardianPolicyEngine, client_connections: Callable[[], int], validator=None
    ) -> None:
        self._engine = engine
        self._client_connections = client_connections
        self._validator = validator

    def __call__(self, peer: PeerCredentials, request: dict[str, Any]) -> Reply:
        op = request.get("op")
        if type(op) is not str or op not in ADMIN_OPS or not request.keys() <= self._KEYS[op]:
            return False, "solicitud_invalida", None
        mandate_id = request.get("mandate_id")
        if type(mandate_id) is not str and not (op == "status" and mandate_id is None):
            return False, "solicitud_invalida", None
        try:
            if op == "grant":
                scope = ResourceScope.from_dict(request.get("scope"))
                grants = _parse_grants(request.get("uid_grants"))
                if self._validator:
                    if len(request["scope"]["branches"]) != 1:
                        raise ValueError("se requiere una rama")
                    self._validator(scope, grants)
                self._engine.register_mandate(
                    mandate_id,
                    scope,
                    request.get("not_before"),  # type: ignore[arg-type]
                    request.get("not_after"),  # type: ignore[arg-type]
                    grants,
                )
                return True, "concedido", {"mandate_id": mandate_id}
            if op == "revoke_mandate":
                in_flight = self._engine.revoke_mandate(mandate_id)
                return True, "revocado", {"mandate_id": mandate_id, "in_flight": in_flight}
            if op == "revoke_uid":
                uid = request.get("uid")
                in_flight = self._engine.revoke_uid(mandate_id, uid)  # type: ignore[arg-type]
                result = {"mandate_id": mandate_id, "uid": uid, "in_flight": in_flight}
                return True, "revocado", result
            status = self._engine.admin_status(mandate_id)
            if mandate_id is None:
                status["client_connections"] = self._client_connections()
            return True, "estado", status
        except KeyError:
            return False, "mandato_inexistente", None
        except RevocationNotPersisted:
            return False, "revocado_solo_en_memoria", None
        except ValueError as exc:
            return False, "solicitud_invalida", {"detail": str(exc)}


def _parse_grants(raw: Any) -> dict[int, frozenset[str]]:
    if not isinstance(raw, dict):
        raise ValueError("uid_grants inválido")
    grants: dict[int, frozenset[str]] = {}
    for key, actions in raw.items():
        if not re.fullmatch(r"0|[1-9][0-9]{0,9}", key) or not isinstance(actions, list):
            raise ValueError("uid_grants inválido")
        if not all(type(action) is str for action in actions):
            raise ValueError("uid_grants inválido")
        grants[int(key)] = frozenset(actions)
    return grants


# ------------------------------------------------------------------------ servicio


def _check_sun_path(path: Path) -> None:
    if len(os.fsencode(path)) > MAX_SUN_PATH_BYTES:
        raise ValueError(f"ruta de socket superior a {MAX_SUN_PATH_BYTES} bytes")


class GuardianService:
    """Guardián completo: bloqueo, almacén, motor y los dos canales.

    `private_dir` (0700) contiene estado, bloqueo y `admin.sock`. `client_socket` va en
    otro directorio, propio del guardián y sin escritura para nadie más: 0700/0600 para
    clientes del mismo UID o, con `group_clients`, 0750/0660 para un grupo de clientes.
    """

    def __init__(
        self,
        private_dir: Path,
        client_socket: Path,
        backend: ActionBackend,
        *,
        clock: Callable[[], int] = lambda: int(time.time()),
        admin_uid: int | None = None,
        group_clients: bool = False,
        create_dirs: bool = False,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
        max_per_uid: int = DEFAULT_MAX_PER_UID,
        io_timeout: float = DEFAULT_IO_TIMEOUT,
        client_peercred: PeerProvider = get_peer_credentials,
    ) -> None:
        if not 0 < max_per_uid < max_connections:
            raise ValueError("se exige 0 < max_per_uid < max_connections")
        if not 0 < io_timeout <= 30:
            raise ValueError("io_timeout fuera de rango")
        self.private_dir = Path(private_dir)
        self.client_socket = Path(client_socket)
        self.admin_socket = self.private_dir / ADMIN_SOCKET_NAME
        self.admin_uid = os.geteuid() if admin_uid is None else admin_uid
        if self.admin_uid == OVERFLOW_UID:
            raise ValueError("admin_uid no válido")
        self._backend = backend
        self._clock = clock
        self._group_clients = group_clients
        self._create_dirs = create_dirs
        self._max_connections = max_connections
        self._max_per_uid = max_per_uid
        self._io_timeout = io_timeout
        self._client_peercred = client_peercred
        self._resources: list[Callable[[], Any]] = []
        self._servers: list[_BoundedServer] = []
        self.engine: GuardianPolicyEngine

    def start(self) -> None:
        if self._resources:
            raise RuntimeError("servicio ya iniciado")
        _check_sun_path(self.admin_socket)
        _check_sun_path(self.client_socket)
        client_dir = self.client_socket.parent
        if client_dir.is_relative_to(self.private_dir) or self.private_dir.is_relative_to(
            client_dir
        ):
            raise IsolationError("los canales de clientes y administración exigen rutas disjuntas")
        try:
            self._open()
        except BaseException:
            for server in self._servers:
                server.stop(0)
            self._release()
            raise

    def _audit_request(self, uid, request, decision, admin):
        audit = getattr(self._backend, "audit", None)
        if audit is None:
            return

        def label(value):
            if (isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_./:-]{1,256}", value)
                    and not SECRET.search(value.encode())):
                return value
            return None

        mid = label(request.get("mandate_id"))
        action = label(request.get("op" if admin else "action"))
        allowed = ADMIN_OPS if admin else self._backend.supported_actions | {STATUS_ACTION}
        scope = request.get("scope" if admin else "target")
        if admin and action in ("revoke_uid", "revoke_mandate") and mid:
            try:
                scope = self.engine.admin_status(mid)["scope"]
            except KeyError:
                scope = None
        scope = scope if isinstance(scope, dict) else {}
        branches = scope.get("branches")
        branch = branches[0] if isinstance(branches, list) and branches else None
        event = dict(phase="decision", time=time.time(), uid=uid, mandate=mid,
                     action=action if action in allowed else None, repo=label(scope.get("repo")),
                     branch=label(branch), result=decision)
        if admin and action == "revoke_uid" and type(request.get("uid")) is int:
            event["target_uid"] = request["uid"]
        if admin and action == "grant" and isinstance(request.get("uid_grants"), dict):
            event["target_uids"] = [int(k) for k in request["uid_grants"]
                                    if re.fullmatch(r"[0-9]{1,10}", k)]
        audit(event)

    def _open(self) -> None:
        if hasattr(self._backend, "validate_service"):
            self._backend.validate_service(self._group_clients)
        # Orden obligatorio: directorio privado, flock y solo entonces almacén y sockets.
        private_fd = open_private_dir(self.private_dir, create=self._create_dirs)
        self._resources.append(lambda: os.close(private_fd))
        self._resources.append(InstanceLock(private_fd, LOCK_NAME).release)

        dir_mode, socket_mode = (0o750, 0o660) if self._group_clients else (0o700, 0o600)
        client_fd = open_owned_dir(
            self.client_socket.parent,
            create_mode=dir_mode if self._create_dirs else None,
            forbidden_bits=0o777 & ~dir_mode,
        )
        self._resources.append(lambda: os.close(client_fd))
        # Evita que un guardián con otro almacén le robe el socket a este.
        client_lock = InstanceLock(client_fd, f".{self.client_socket.name}.lock")
        self._resources.append(client_lock.release)

        store = SafeJsonStore(self.private_dir / STATE_NAME)
        store.load()  # Un almacén corrupto impide arrancar.
        self.engine = GuardianPolicyEngine(
            store, self._clock, grantable_actions=self._backend.supported_actions
        )
        clients = _BoundedServer(
            self.client_socket,
            client_fd,
            socket_mode=socket_mode,
            handler=_ClientHandler(self.engine, self._backend),
            max_connections=self._max_connections,
            max_per_uid=self._max_per_uid,
            io_timeout=self._io_timeout,
            audit=self._audit_request,
            peercred_provider=self._client_peercred,
        )
        self._servers.append(clients)
        admin = _BoundedServer(
            self.admin_socket,
            private_fd,
            socket_mode=0o600,
            handler=_AdminHandler(self.engine, lambda: clients.active_connections,
                                  getattr(self._backend, "validate_grant", None)),
            max_connections=ADMIN_MAX_CONNECTIONS,
            max_per_uid=ADMIN_MAX_CONNECTIONS,
            io_timeout=self._io_timeout,
            audit=self._audit_request,
            peercred_provider=get_peer_credentials,  # Nunca sustituible.
            only_uid=self.admin_uid,
        )
        self._servers.append(admin)
        admin.start()
        clients.start()

    def is_alive(self) -> bool:
        return bool(self._servers) and all(server.is_alive() for server in self._servers)

    def stop(self, grace: float = 10.0) -> bool:
        """Detiene ambos canales. Si un backend no termina, conserva el bloqueo y da False.

        Liberarlo con un despacho en curso permitiría a otra instancia solaparse con él.
        Al terminar el proceso, el kernel lo libera en todo caso.
        """
        if not self._resources:
            return True
        finished = all([server.stop(grace) for server in self._servers])
        if finished:
            self._release()
        return finished

    def _release(self) -> None:
        self._servers.clear()
        while self._resources:
            self._resources.pop()()

    def __enter__(self) -> GuardianService:
        self.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.stop()


# ------------------------------------------------------------------------- cliente


class GuardianMailboxClient:
    """Cliente de cualquiera de los dos canales.

    Con `expected_server_uid` comprueba, antes de enviar nada, que quien escucha es el
    UID del guardián. Entre usuarios distintos debe indicarse siempre.
    """

    def __init__(
        self,
        socket_path: Path,
        *,
        expected_server_uid: int | None = None,
        io_timeout: float = 10.0,
    ) -> None:
        self.socket_path = Path(socket_path)
        self._expected_server_uid = expected_server_uid
        self._io_timeout = io_timeout

    def request(self, payload: dict[str, Any]) -> dict[str, Any]:
        _check_sun_path(self.socket_path)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(self._io_timeout)
            sock.connect(str(self.socket_path))
            if self._expected_server_uid is not None:
                if get_peer_credentials(sock).uid != self._expected_server_uid:
                    raise IsolationError("uid_servidor_inesperado")
            try:
                send_frame(sock, payload)
            except (BrokenPipeError, ConnectionResetError):
                pass  # Un rechazo inmediato (`saturado`) puede estar ya en el búfer.
            return recv_frame(sock, total_timeout=self._io_timeout)
