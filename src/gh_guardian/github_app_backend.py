"""El buzón valida la identidad y entrega un despacho temporal."""
import base64
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
from urllib.parse import urlencode
from uuid import uuid4

from . import VERSION
from .core import SECRET

API = "https://api.github.com"
BRANCH = re.compile(r"refs/heads/cc/[a-z0-9][a-z0-9-]{0,62}", re.ASCII)
REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}", re.ASCII)
SHA = re.compile(r"[0-9a-f]{40}")
PATH = re.compile(r"(?![.-]?$)(?!-|\.git)[A-Za-z0-9_.-]{1,255}", re.I | re.ASCII)
FIELDS = {"read_ref": set(), "push_commit": {"expected_head", "path", "content_b64", "message"},
          "open_pr": {"expected_head", "title", "body"}}
PERMS = {"read_ref": {"contents": "read"}, "push_commit": {"contents": "write"},
         "open_pr": {"contents": "read", "pull_requests": "write"}}
MUTATION = """mutation($input: CreateCommitOnBranchInput!) {
  createCommitOnBranch(input: $input) {
    commit { oid } ref { name repository { nameWithOwner } }
  }
}"""


class GitHubAppError(RuntimeError):
    pass


def require(ok, reason="respuesta_invalida"):
    if not ok:
        raise GitHubAppError(reason)


def validate_scope(scope):
    require(REPO.fullmatch(scope.repo) and ".." not in scope.repo
            and scope.repo.split("/")[1] != "." and len(scope.branches) == 1
            and not SECRET.search(scope.repo.encode()), "destino_invalido")
    ref = scope.branches[0]
    require(BRANCH.fullmatch(ref) and ref.split("/")[-1] not in ("main", "master")
            and dict(scope.metadata) in ({}, {"base": "main"}), "rama_invalida")
    return ref


def validate(action, scope, params):
    ref = validate_scope(scope)
    require(action in FIELDS and type(params) is dict and params.keys() == FIELDS[action]
            and all(type(v) is str for v in params.values()), "parametros_invalidos")
    if action == "read_ref":
        return ref
    require(SHA.fullmatch(params["expected_head"]), "sha_invalido")
    if action == "push_commit":
        path, encoded = params["path"], params["content_b64"]
        require(len(path) <= 1024 and ".." not in path
                and all(PATH.fullmatch(p) for p in path.split("/")), "ruta_invalida")
        require(len(encoded) <= 15020, "tamano_invalido")
        try:
            data = base64.b64decode(encoded, validate=True)
        except ValueError:
            raise GitHubAppError("base64_invalido") from None
        require(len(data) <= 11264 and base64.b64encode(data).decode() == encoded
                and not SECRET.search(data), "contenido_invalido")
        title = params["message"]
    else:
        require(dict(scope.metadata) == {"base": "main"} and len(params["body"].encode()) <= 8192,
                "base_o_cuerpo_invalido")
        title = params["title"]
    require(title.strip() and len(title.encode()) <= 256 and title.isprintable()
            and not any(SECRET.search(v.encode()) for v in params.values()), "texto_invalido")
    return ref


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def sign_rs256_jwt(app_id, private_key_path, *, now=None, timeout=5):
    path = Path(private_key_path)
    require(path.is_absolute() and ".." not in path.parts, "clave_invalida")
    ts = int(time.time() if now is None else now)
    header = b64(b'{"alg":"RS256","typ":"JWT"}')
    claims = b64(json.dumps(dict(iat=ts-60, exp=ts+540, iss=str(app_id))).encode())
    try:
        fd = os.open("/", os.O_PATH)
        try:
            for part in path.parts[1:-1]:
                child = os.open(part, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
            key = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        finally:
            os.close(fd)
        try:
            st = os.fstat(key)
            require(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) in (0o400, 0o600)
                    and st.st_uid == os.geteuid() and st.st_nlink == 1, "clave_invalida")
            proc = subprocess.run(
                ["/usr/bin/openssl", "dgst", "-sha256", "-sign", f"/dev/fd/{key}"],
                pass_fds=(key,), env={}, input=f"{header}.{claims}".encode(),
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, check=True)
            require(proc.stdout, "firma_fallida")
            return f"{header}.{claims}.{b64(proc.stdout)}"
        finally:
            os.close(key)
    except (OSError, subprocess.SubprocessError):
        raise GitHubAppError("firma_fallida") from None


def default_http_json(method, url, headers, body, timeout):
    # El proceso limita también DNS y lecturas parciales sucesivas.
    require(url.startswith(API + "/"))
    payload = json.dumps([method, url[len(API):], headers, body, timeout]).encode()
    proc = subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).with_name("http_worker.py"))],
                          input=payload, env={}, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, check=True, timeout=timeout)
    return json.loads(proc.stdout)


def audit_file(path):
    def append(event):
        line = (json.dumps(event, sort_keys=True) + "\n").encode()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW
                     | os.O_NONBLOCK, 0o600)
        try:
            st = os.fstat(fd)
            require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1
                    and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o600)
            require(os.write(fd, line) == len(line))
            os.fsync(fd)
        finally:
            os.close(fd)
    return append


class GitHubAppScopedWriteBackend:
    supported_actions = frozenset(FIELDS)

    def __init__(self, *, app_id, installation_id, private_key_path, audit,
                 http_json=default_http_json, signer=sign_rs256_jwt,
                 clock=time.time, monotonic=time.monotonic, allow_same_uid=False):
        self.allow_same_uid = allow_same_uid
        require(re.fullmatch("[0-9]+", str(app_id)) and type(installation_id) is int
                and installation_id > 0 and callable(audit), "configuracion_invalida")
        self.app_id, self.installation = str(app_id), installation_id
        self.key, self.audit = Path(private_key_path), audit
        self.http, self.sign = http_json, signer
        self.clock, self.monotonic = clock, monotonic

    def validate_service(self, group_clients):
        if not self.allow_same_uid and (not group_clients or os.geteuid() == 0):
            raise ValueError("github-app requiere usuario dedicado y --group-clients")

    def permits_uid(self, uid):
        return uid != 0 and (self.allow_same_uid or uid != os.geteuid())

    def validate_grant(self, scope, grants):
        if not all(self.permits_uid(uid) for uid in grants):
            raise ValueError("uid_no_aislado")
        try:
            validate_scope(scope)
            if any("open_pr" in actions for actions in grants.values()):
                require(dict(scope.metadata) == {"base": "main"})
        except GitHubAppError:
            raise ValueError("alcance_invalido") from None

    def execute(self, *args):
        raise GitHubAppError("se_requiere_despacho_autenticado")

    def dispatch(self, engine, ticket, peer, action, scope, params):
        """Consume el ticket del buzón incluso al fallar validación o auditoría."""
        event = result = None
        audit_failed = False
        code = "solicitud_invalida"
        try:
            deadline = self.monotonic() + 8
            ref = validate(action, scope, params)
            require(not SECRET.search(ticket.mandate_id.encode()), "mandato_invalido")
            event = dict(id=uuid4().hex, uid=ticket.uid, mandate=ticket.mandate_id,
                         action=action, repo=scope.repo, branch=ref, sha=params.get("expected_head"))
            code = "auditoria_fallida"
            self.audit(dict(event, phase="intento", time=self.clock()))
            code = "error_backend"

            def authorized():
                return engine.evaluate(peer, ticket.mandate_id, action, scope)[0]

            result = self._perform(event, params, authorized, deadline, dict(scope.metadata).get("base"))
            code = "ok"
        except GitHubAppError as exc:
            code = str(exc)
        except Exception:
            pass
        finally:
            try:
                valid = engine.finish_dispatch(ticket)
            except Exception:
                valid = False
            if event is not None and event.get("revoked") is False:
                event["warning"] = "revocacion_no_confirmada"
                code += "_revocacion_no_confirmada"
                if result is not None:
                    result["warning"] = event["warning"]
            if event is not None:
                try:
                    self.audit(dict(event, phase="resultado", time=self.clock(), result=code,
                                    permission="vigente" if valid else "permiso_perdido_en_vuelo"))
                except Exception:
                    audit_failed = True
        if audit_failed:
            return False, "auditoria_final_fallida", None
        if not valid:
            reason = "permiso_perdido_en_vuelo"
            if event and event.get("revoked") is False:
                reason += "_revocacion_no_confirmada"
            return False, reason, None
        if result is not None and event.get("revoked") is not False and self.monotonic() >= deadline:
            return False, "plazo_agotado", None
        return result is not None, code, result

    def _perform(self, event, params, authorized, deadline, base):
        repo, action = event["repo"], event["action"]
        token = None

        def budget(cleanup=False):
            remaining = deadline - self.monotonic() - (0 if cleanup else 1)
            require(remaining > 0, "plazo_agotado")
            return remaining

        def request(method, path, body=None, *, jwt=None, write=False):
            cleanup = method == "DELETE"
            if not cleanup:
                require(authorized(), "permiso_perdido_en_vuelo")
            timeout = budget(cleanup)
            if cleanup and event["delete_attempts"] == 1:
                timeout /= 2
            headers = {"Authorization": "Bearer " + (jwt or token),
                       "User-Agent": "gh-guardian/" + VERSION, "Content-Type": "application/json",
                       "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
            if write:
                event["pending"] = path.split("/")[-1]
            try:
                response = self.http(method, API + path, headers, body, timeout)
                if write:
                    budget()
                return response
            except Exception:
                raise GitHubAppError("transporte_fallido") from None

        try:
            require(authorized(), "permiso_perdido_en_vuelo")
            jwt = self.sign(self.app_id, self.key, now=int(self.clock()), timeout=min(5, budget()))
            perms = PERMS[action]
            status, grant = request("POST", f"/app/installations/{self.installation}/access_tokens",
                                    dict(repositories=[repo.split("/")[1]], permissions=perms.copy()),
                                    jwt=jwt)
            del jwt
            token = grant.pop("token", None)
            require(isinstance(token, str) and re.fullmatch("[A-Za-z0-9_.~-]+", token),
                    "token_invalido")
            rights = grant.get("permissions")
            require(status == 201 and rights in (perms, dict(perms, metadata="read"))
                    and [r["full_name"] for r in grant["repositories"]] == [repo],
                    "alcance_invalido")
            result = self._operation(event, params, request, base)
            budget()
        except Exception as exc:
            if event.get("pending"):
                raise GitHubAppError("resultado_indeterminado") from None
            if isinstance(exc, GitHubAppError):
                raise
            raise GitHubAppError("respuesta_invalida") from None
        finally:
            if isinstance(token, str) and re.fullmatch("[A-Za-z0-9_.~-]+", token):
                event["revoked"] = False
                for attempt in (1, 2):
                    event["delete_attempts"] = attempt
                    try:
                        status, _ = request("DELETE", "/installation/token")
                        if status == 204:
                            event["revoked"] = True
                            break
                    except GitHubAppError:
                        continue
                token = None
        return result

    @staticmethod
    def _operation(event, p, request, base):
        repo, ref, action = event["repo"], event["branch"], event["action"]
        root = "/repos/" + repo
        branch = ref.removeprefix("refs/heads/")
        expected = p.get("expected_head")

        def check_ref(data, name):
            obj = data["object"]
            require(data["ref"] == name and obj["type"] == "commit" and SHA.fullmatch(obj["sha"]))
            return obj["sha"]

        def head(name, optional=False):
            status, data = request("GET", root + "/git/ref/" + name.removeprefix("refs/"))
            if optional and status == 404:
                return None
            require(status == 200)
            return check_ref(data, name)

        if action != "read_ref":
            status, info = request("GET", root)
            default = info["default_branch"]
            require(status == 200 and info["full_name"] == repo and type(default) is str
                    and default and default not in (branch, ref), "rama_protegida")
        sha = head(ref, action == "push_commit")
        result = dict(status="ok", action=action, repo=repo, branch=ref)
        if action == "read_ref":
            event["sha"] = sha
            return dict(result, sha=sha)
        if sha is None:
            require(base == "main", "base_no_concedida")
            sha = head("refs/heads/" + base)
            require(sha == expected, "punta_distinta")
            status, created = request("POST", root + "/git/refs", dict(ref=ref, sha=sha), write=True)
            require(status == 201 and check_ref(created, ref) == sha)
            event.pop("pending")
            event["branch_created"] = True
        require(sha == expected, "punta_distinta")
        if action == "push_commit":
            payload = dict(branch=dict(repositoryNameWithOwner=repo, branchName=branch),
                           expectedHeadOid=expected, message=dict(headline=p["message"]),
                           fileChanges=dict(additions=[dict(path=p["path"], contents=p["content_b64"])]))
            status, data = request("POST", "/graphql", dict(query=MUTATION, variables=dict(input=payload)),
                                   write=True)
            require(status == 200 and "errors" not in data)
            change = data["data"]["createCommitOnBranch"]
            oid = change["commit"]["oid"]
            require(change["ref"]["name"] == branch
                    and change["ref"]["repository"]["nameWithOwner"] == repo
                    and SHA.fullmatch(oid) and oid != expected)
            event["sha"] = oid
            event.pop("pending")
            return dict(result, sha=oid)

        url = root + "/pulls"
        query = urlencode(dict(state="open", head=repo.split("/")[0] + ":" + branch, base=base))
        status, rows = request("GET", url + "?" + query)
        require(status == 200 and type(rows) is list and len(rows) <= 1)
        if rows:
            pr = rows[0]
        else:
            status, pr = request("POST", url, dict(head=branch, base=base, title=p["title"],
                                 body=p["body"], draft=True, maintainer_can_modify=False), write=True)
            require(status == 201 and pr["draft"] is True and pr["maintainer_can_modify"] is False)
        require(pr["state"] == "open" and pr["head"]["ref"] == branch and pr["head"]["sha"] == sha
                and pr["base"]["ref"] == base and type(pr["number"]) is int and pr["number"] > 0
                and all(pr[k]["repo"]["full_name"] == repo for k in ("head", "base")))
        event.pop("pending", None)
        event["pr"] = pr["number"]
        return dict(result, sha=sha, number=pr["number"], reused=bool(rows))
