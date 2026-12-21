# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""OpenSSH-backed remote working folder support (no FUSE/sshfs required).

All operations run through the system ``ssh`` binary with strict option-injection
validation. Private keys pasted by the user and optional key passphrases are stored
encrypted via ``storage.credential_secrets`` and materialized only briefly into a
``0o700``/``0o600`` temp directory that is removed immediately after the command.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import posixpath
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)

SSH_PRIVATE_KEY_KIND = "ssh_private_key"
SSH_KEY_PASSPHRASE_KIND = "ssh_key_passphrase"

AUTH_METHODS = ("key_path", "key_content", "agent", "ssh_config")
HOST_KEY_MODES = ("accept-new", "yes")

DEFAULT_CONNECT_TIMEOUT_S = 10
DEFAULT_OP_TIMEOUT_S = 15
DEFAULT_EXEC_TIMEOUT_S = 120
BRANCH_CACHE_TTL_S = 15.0
MAX_PRIVATE_KEY_BYTES = 64 * 1024
MAX_PASSPHRASE_BYTES = 1024
MAX_REMOTE_PATH_LEN = 4096
MAX_OUTPUT_CHARS = 120_000
MAX_BROWSE_ENTRIES = 500
MAX_LIST_ENTRIES = 500
MAX_SEARCH_RESULTS = 200
MAX_CHANGES = 500
MAX_AGENTS_MD_BYTES = 64 * 1024

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:\-\[\]]{0,254}$")
_USER_RE = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._\-]{0,127}$")
_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,254}$")
_CREATE_NO_WINDOW = 0x08000000

_branch_cache_lock = threading.Lock()
_branch_cache: dict[str, tuple[float, Optional[str]]] = {}


class SshConfigError(ValueError):
    """Invalid SSH configuration or disallowed parameter."""


class SshRemoteError(RuntimeError):
    """Failure running an SSH operation against a remote host."""


def find_ssh_binary() -> Optional[str]:
    return shutil.which("ssh")


def has_ssh_agent() -> bool:
    sock = os.environ.get("SSH_AUTH_SOCK")
    return bool(sock and os.path.exists(sock))


def validate_ssh_config(raw: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize a non-secret SSH folder config dict."""
    if not isinstance(raw, dict):
        raise SshConfigError("SSH configuration must be an object.")

    auth_method = str(raw.get("authMethod") or "key_path").strip()
    if auth_method not in AUTH_METHODS:
        raise SshConfigError(f"Unsupported SSH auth method: {auth_method}")

    host = str(raw.get("host") or "").strip()
    host_alias = str(raw.get("hostAlias") or "").strip() or None
    if auth_method == "ssh_config" and not host and host_alias:
        host = host_alias
    if not host:
        raise SshConfigError("SSH host is required.")
    if host.startswith("-") or _CONTROL_RE.search(host) or any(ch.isspace() for ch in host):
        raise SshConfigError("Invalid SSH host.")
    if auth_method == "ssh_config":
        if not (_ALIAS_RE.match(host) or _HOST_RE.match(host)):
            raise SshConfigError("Invalid SSH config host alias.")
    elif not _HOST_RE.match(host):
        raise SshConfigError("Invalid SSH host or IP address.")

    if host_alias is not None:
        if host_alias.startswith("-") or not (
            _ALIAS_RE.match(host_alias) or _HOST_RE.match(host_alias)
        ):
            raise SshConfigError("Invalid SSH host alias.")

    port_raw = raw.get("port", 22)
    try:
        port = 22 if port_raw in (None, "") else int(port_raw)
    except (TypeError, ValueError) as exc:
        raise SshConfigError("SSH port must be a number between 1 and 65535.") from exc
    if not (1 <= port <= 65535):
        raise SshConfigError("SSH port must be a number between 1 and 65535.")

    username = str(raw.get("username") or "").strip() or None
    if username is not None:
        if username.startswith("-") or not _USER_RE.match(username):
            raise SshConfigError("Invalid SSH username.")
    elif auth_method != "ssh_config":
        raise SshConfigError("SSH username is required.")

    key_path = str(raw.get("keyPath") or "").strip() or None
    if key_path is not None:
        if (
            key_path.startswith("-")
            or _CONTROL_RE.search(key_path)
            or len(key_path) > MAX_REMOTE_PATH_LEN
        ):
            raise SshConfigError("Invalid SSH key file path.")
    if auth_method == "key_path" and not key_path:
        raise SshConfigError("SSH private key file path is required.")

    remote_path = str(raw.get("remotePath") or "").strip()
    if remote_path:
        validate_remote_path(remote_path)

    strict_mode = str(raw.get("strictHostKeyChecking") or "accept-new").strip()
    if strict_mode not in HOST_KEY_MODES:
        raise SshConfigError("Invalid StrictHostKeyChecking mode.")

    return {
        "host": host,
        "port": port,
        "username": username,
        "remotePath": remote_path,
        "authMethod": auth_method,
        "keyPath": key_path if auth_method in ("key_path", "ssh_config") else None,
        "hostAlias": host_alias,
        "strictHostKeyChecking": strict_mode,
    }


def validate_remote_path(path: str) -> str:
    if not isinstance(path, str):
        raise SshConfigError("Remote path must be a string.")
    if not path or len(path) > MAX_REMOTE_PATH_LEN or _CONTROL_RE.search(path):
        raise SshConfigError("Invalid remote folder path.")
    if not (path.startswith("/") or path == "~" or path.startswith("~/")):
        raise SshConfigError("Remote folder path must start with '/' or '~/'.")
    return path


def validate_private_key(key: str) -> str:
    if not isinstance(key, str) or not key.strip():
        raise SshConfigError("SSH private key cannot be empty.")
    encoded = key.encode("utf-8")
    if len(encoded) > MAX_PRIVATE_KEY_BYTES:
        raise SshConfigError("SSH private key is too large.")
    normalized = key.replace("\r\n", "\n").strip() + "\n"
    if "PRIVATE KEY" not in normalized:
        raise SshConfigError("Text does not look like an SSH private key.")
    return normalized


def validate_passphrase(passphrase: str) -> str:
    if not isinstance(passphrase, str) or not passphrase:
        raise SshConfigError("Passphrase cannot be empty.")
    if len(passphrase.encode("utf-8")) > MAX_PASSPHRASE_BYTES:
        raise SshConfigError("Passphrase is too long.")
    if "\n" in passphrase or "\r" in passphrase or "\x00" in passphrase:
        raise SshConfigError("Passphrase contains invalid characters.")
    return passphrase


def format_ssh_uri(cfg: dict[str, Any]) -> str:
    user = f"{cfg['username']}@" if cfg.get("username") else ""
    host = cfg["host"]
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = cfg.get("port") or 22
    port_part = f":{port}" if port != 22 else ""
    remote_path = cfg.get("remotePath") or "/"
    if not remote_path.startswith("/"):
        remote_path = "/" + remote_path
    return f"ssh://{user}{host}{port_part}{remote_path}"


def format_ssh_display(cfg: dict[str, Any]) -> str:
    user = f"{cfg['username']}@" if cfg.get("username") else ""
    host = cfg["host"]
    port = cfg.get("port") or 22
    port_part = f":{port}" if port != 22 else ""
    return f"{user}{host}{port_part}:{cfg.get('remotePath') or ''}"


# ---------------------------------------------------------------------------
# Encrypted secret helpers (reuses storage.credential_secrets)
# ---------------------------------------------------------------------------


def save_project_ssh_secrets(
    project_id: str,
    *,
    private_key: Optional[str] = None,
    passphrase: Optional[str] = None,
    clear_private_key: bool = False,
    clear_passphrase: bool = False,
) -> None:
    from storage.credential_secrets import delete_secret, upsert_secret
    if clear_private_key:
        delete_secret(SSH_PRIVATE_KEY_KIND, project_id)
    elif private_key is not None:
        upsert_secret(SSH_PRIVATE_KEY_KIND, project_id, validate_private_key(private_key))

    if clear_passphrase:
        delete_secret(SSH_KEY_PASSPHRASE_KIND, project_id)
    elif passphrase is not None:
        upsert_secret(SSH_KEY_PASSPHRASE_KIND, project_id, validate_passphrase(passphrase))


def delete_project_ssh_secrets(project_id: str) -> None:
    try:
        from storage.credential_secrets import delete_secret
        delete_secret(SSH_PRIVATE_KEY_KIND, project_id)
        delete_secret(SSH_KEY_PASSPHRASE_KIND, project_id)
    except Exception:
        logger.warning("Failed to delete SSH secrets for project %s", project_id, exc_info = True)
    invalidate_branch_cache(project_id)


def get_project_ssh_secrets(project_id: str) -> tuple[Optional[str], Optional[str]]:
    from storage.credential_secrets import get_secret

    key = get_secret(SSH_PRIVATE_KEY_KIND, project_id)
    passphrase = get_secret(SSH_KEY_PASSPHRASE_KIND, project_id)
    return key, passphrase


def get_project_ssh_secret_flags(project_id: str) -> dict[str, bool]:
    try:
        from storage.credential_secrets import secret_row_exists
        return {
            "hasPrivateKey": secret_row_exists(SSH_PRIVATE_KEY_KIND, project_id),
            "hasPassphrase": secret_row_exists(SSH_KEY_PASSPHRASE_KIND, project_id),
        }
    except Exception:
        return {"hasPrivateKey": False, "hasPassphrase": False}


def invalidate_branch_cache(project_id: str) -> None:
    with _branch_cache_lock:
        _branch_cache.pop(project_id, None)


# ---------------------------------------------------------------------------
# Local ~/.ssh discovery (owner + loopback only; NEVER reads private keys)
# ---------------------------------------------------------------------------


def _parse_ssh_config_text(text: str) -> list[dict[str, Any]]:
    hosts: list[dict[str, Any]] = []
    current_aliases: list[str] = []
    current_props: dict[str, str] = {}
    in_match = False

    def _flush() -> None:
        nonlocal current_aliases, current_props
        if not current_aliases:
            return
        hostname = current_props.get("hostname")
        user = current_props.get("user")
        port_str = current_props.get("port")
        identity = current_props.get("identityfile")
        port = 22
        if port_str:
            try:
                parsed = int(port_str)
                if 1 <= parsed <= 65535:
                    port = parsed
            except ValueError:
                port = 22
        for alias in current_aliases:
            if not alias or any(ch in alias for ch in "*?!") or alias.startswith("-"):
                continue
            if not (_ALIAS_RE.match(alias) or _HOST_RE.match(alias)):
                continue
            hosts.append(
                {
                    "alias": alias,
                    "host": hostname or alias,
                    "username": user or None,
                    "port": port,
                    "keyPath": identity or None,
                }
            )
        current_aliases = []
        current_props = {}

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # Strip inline comments outside quotes lightly
        parts = re.split(r"[\s=]+", line, maxsplit = 1)
        if len(parts) != 2:
            continue
        key, value = parts[0].lower(), parts[1].strip()
        if value.startswith('"') and value.endswith('"') and len(value) >= 2:
            value = value[1:-1]
        if key == "match":
            _flush()
            in_match = True
            continue
        if key == "host":
            _flush()
            in_match = False
            current_aliases = value.split()
            current_props = {}
            continue
        if in_match or not current_aliases:
            continue
        if key in ("hostname", "user", "port", "identityfile"):
            current_props.setdefault(key, value)
    _flush()

    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    for entry in hosts:
        if entry["alias"] in seen:
            continue
        seen.add(entry["alias"])
        unique.append(entry)
    return unique


def _discover_ssh_key_paths(ssh_dir: Path) -> list[str]:
    if not ssh_dir.is_dir():
        return []
    found: list[str] = []
    skip_names = {"config", "known_hosts", "known_hosts.old", "authorized_keys", "environment"}
    try:
        entries = sorted(os.scandir(ssh_dir), key = lambda e: e.name)
    except OSError:
        return []
    for entry in entries:
        name = entry.name
        if name in skip_names or name.startswith(".") or name.endswith(".pub"):
            continue
        try:
            if not entry.is_file(follow_symlinks = True):
                continue
        except OSError:
            continue
        if name.startswith("id_") or name.endswith(".pem") or name.endswith(".key"):
            home = os.path.expanduser("~")
            full = entry.path
            if home and full.startswith(home + os.sep):
                display = "~/" + full[len(home) + 1 :].replace("\\", "/")
            else:
                display = full
            found.append(display)
    return found[:30]


def discover_local_ssh_config(ssh_dir: Optional[Path] = None) -> dict[str, Any]:
    """Discover local ~/.ssh/config host aliases and key FILE PATHS (never key contents)."""
    target_dir = ssh_dir or (Path.home() / ".ssh")
    hosts: list[dict[str, Any]] = []
    config_path = target_dir / "config"
    try:
        if config_path.is_file() and stat.S_ISREG(os.stat(config_path).st_mode):
            if os.path.getsize(config_path) <= 256 * 1024:
                text = config_path.read_text(encoding = "utf-8", errors = "replace")
                hosts = _parse_ssh_config_text(text)
    except OSError:
        logger.debug("Could not read local ssh config at %s", config_path, exc_info = True)
    key_paths = _discover_ssh_key_paths(target_dir)
    return {
        "hasSshBinary": find_ssh_binary() is not None,
        "hasSshAgent": has_ssh_agent(),
        "hosts": hosts,
        "keyPaths": key_paths,
    }


# ---------------------------------------------------------------------------
# OpenSSH invocation helper
# ---------------------------------------------------------------------------


def _control_socket_path(cfg: dict[str, Any], project_id: Optional[str]) -> Optional[str]:
    """Return a short Unix socket path for OpenSSH ControlMaster, or None on Windows/long tmp."""
    if os.name == "nt":
        return None
    tmp = tempfile.gettempdir()
    key = f"{project_id or ''}|{cfg.get('authMethod')}|{cfg.get('username')}|{cfg.get('host')}|{cfg.get('port')}"
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]
    sock = os.path.join(tmp, f"ussh-{digest}.sock")
    # Unix domain socket limit on macOS is 104 bytes.
    if len(sock.encode("utf-8")) > 95:
        return None
    return sock


def _resolve_local_key_path(key_path: str) -> str:
    expanded = os.path.expanduser(key_path)
    if not os.path.isfile(expanded):
        raise SshConfigError(f"SSH key file not found on server: {key_path}")
    return expanded


def _build_askpass_script(tmpdir: str) -> str:
    script_path = os.path.join(tmpdir, "askpass.sh")
    fd = os.open(script_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o700)
    with os.fdopen(fd, "w", encoding = "utf-8") as fh:
        fh.write('#!/bin/sh\nprintf "%s\\n" "$UNSLOTH_SSH_PASSPHRASE"\n')
    return script_path


def _clean_ssh_stderr(stderr: str) -> str:
    lines = [line.strip() for line in (stderr or "").splitlines() if line.strip()]
    if not lines:
        return "SSH connection failed."
    msg = " ".join(lines[-3:])
    return msg[:500]


def _run_ssh(
    cfg: dict[str, Any],
    remote_command: str,
    *,
    stdin_bytes: Optional[bytes] = None,
    private_key: Optional[str] = None,
    passphrase: Optional[str] = None,
    project_id: Optional[str] = None,
    timeout: float = DEFAULT_OP_TIMEOUT_S,
    cancel_event = None,
    output_callback: Optional[Callable[[str], None]] = None,
    use_control_master: bool = True,
) -> tuple[int, str, str, bool]:
    """Run ``remote_command`` on the SSH host. Returns (returncode, stdout, stderr, timed_out)."""
    ssh_bin = find_ssh_binary()
    if not ssh_bin:
        raise SshRemoteError("OpenSSH client ('ssh') is not installed on this server.")

    auth_method = cfg["authMethod"]
    tmpdir = None
    try:
        argv: list[str] = [
            ssh_bin,
            "-T",
            "-o",
            f"ConnectTimeout={DEFAULT_CONNECT_TIMEOUT_S}",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=2",
            "-o",
            "LogLevel=ERROR",
            "-o",
            f"StrictHostKeyChecking={cfg.get('strictHostKeyChecking') or 'accept-new'}",
        ]

        env = os.environ.copy()
        if passphrase:
            if os.name == "nt":
                raise SshRemoteError("Encrypted SSH key passphrases require SSH agent on Windows.")
            tmpdir = tempfile.mkdtemp(prefix = "ussh-")
            os.chmod(tmpdir, 0o700)
            askpass = _build_askpass_script(tmpdir)
            env["SSH_ASKPASS"] = askpass
            env["SSH_ASKPASS_REQUIRE"] = "force"
            env["DISPLAY"] = env.get("DISPLAY") or "127.0.0.1:0"
            env["UNSLOTH_SSH_PASSPHRASE"] = passphrase
            argv += ["-o", "BatchMode=no", "-o", "PasswordAuthentication=no"]
        else:
            argv += ["-o", "BatchMode=yes"]

        if use_control_master and auth_method != "key_content":
            sock = _control_socket_path(cfg, project_id)
            if sock:
                argv += [
                    "-o",
                    "ControlMaster=auto",
                    "-o",
                    "ControlPersist=120",
                    "-o",
                    f"ControlPath={sock}",
                ]

        if auth_method == "key_content":
            if not private_key:
                raise SshConfigError("SSH private key is missing. Please re-enter the key.")
            if tmpdir is None:
                tmpdir = tempfile.mkdtemp(prefix = "ussh-")
                os.chmod(tmpdir, 0o700)
            key_file = os.path.join(tmpdir, "id_key")
            fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding = "utf-8", newline = "\n") as fh:
                fh.write(private_key)
            argv += ["-i", key_file, "-o", "IdentitiesOnly=yes"]
        elif auth_method == "key_path":
            if not cfg.get("keyPath"):
                raise SshConfigError("SSH private key file path is required.")
            argv += ["-i", _resolve_local_key_path(cfg["keyPath"]), "-o", "IdentitiesOnly=yes"]
        elif auth_method == "ssh_config" and cfg.get("keyPath"):
            expanded = os.path.expanduser(cfg["keyPath"])
            if os.path.isfile(expanded):
                argv += ["-i", expanded]

        # When using ssh_config alias directly, let ssh_config control Port/User unless overridden.
        if auth_method != "ssh_config" or not cfg.get("hostAlias"):
            argv += ["-p", str(cfg.get("port") or 22)]
            target = f"{cfg['username']}@{cfg['host']}" if cfg.get("username") else cfg["host"]
        else:
            if cfg.get("port") and cfg["port"] != 22:
                argv += ["-p", str(cfg["port"])]
            target = (
                f"{cfg['username']}@{cfg['hostAlias']}" if cfg.get("username") else cfg["hostAlias"]
            )

        argv += ["--", target, remote_command]

        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "env": env,
            "shell": False,
        }
        if os.name == "nt":
            popen_kwargs["creationflags"] = _CREATE_NO_WINDOW

        proc = subprocess.Popen(argv, **popen_kwargs)
        if stdin_bytes is not None and proc.stdin is not None:

            def _write_stdin() -> None:
                try:
                    proc.stdin.write(stdin_bytes)
                    proc.stdin.flush()
                except OSError:
                    pass
                finally:
                    try:
                        proc.stdin.close()
                    except OSError:
                        pass

            writer = threading.Thread(target = _write_stdin, daemon = True)
            writer.start()

        stdout_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []
        stdout_len = 0

        def _read_stream(stream, buf: list[bytes], stream_callback: bool) -> None:
            nonlocal stdout_len
            try:
                while True:
                    chunk = stream.read(4096)
                    if not chunk:
                        break
                    if stream_callback:
                        if stdout_len < MAX_OUTPUT_CHARS * 2:
                            buf.append(chunk)
                            stdout_len += len(chunk)
                        if output_callback is not None:
                            try:
                                output_callback(chunk.decode("utf-8", errors = "replace"))
                            except Exception:
                                pass
                    else:
                        if sum(len(c) for c in buf) < 64 * 1024:
                            buf.append(chunk)
            except OSError:
                pass
            finally:
                try:
                    stream.close()
                except OSError:
                    pass

        t_out = threading.Thread(
            target = _read_stream, args = (proc.stdout, stdout_chunks, True), daemon = True
        )
        t_err = threading.Thread(
            target = _read_stream, args = (proc.stderr, stderr_chunks, False), daemon = True
        )
        t_out.start()
        t_err.start()

        deadline = time.monotonic() + max(1.0, float(timeout))
        timed_out = False
        while proc.poll() is None:
            if cancel_event is not None and cancel_event.is_set():
                proc.terminate()
                try:
                    proc.wait(timeout = 2.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                break
            if time.monotonic() > deadline:
                timed_out = True
                proc.terminate()
                try:
                    proc.wait(timeout = 2.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                break
            time.sleep(0.05)

        t_out.join(timeout = 1.0)
        t_err.join(timeout = 1.0)

        stdout = b"".join(stdout_chunks).decode("utf-8", errors = "replace")
        stderr = b"".join(stderr_chunks).decode("utf-8", errors = "replace")
        return proc.returncode if proc.returncode is not None else -1, stdout, stderr, timed_out
    finally:
        if tmpdir:
            shutil.rmtree(tmpdir, ignore_errors = True)


def _run_remote_python_json(
    cfg: dict[str, Any],
    script: str,
    payload: dict[str, Any],
    *,
    private_key: Optional[str] = None,
    passphrase: Optional[str] = None,
    project_id: Optional[str] = None,
    timeout: float = DEFAULT_OP_TIMEOUT_S,
) -> dict[str, Any]:
    """Run a self-contained Python helper on the remote host with JSON payload via stdin."""
    wrapper = "import json, sys\n_PAYLOAD = json.loads(sys.stdin.read() or '{}')\n" + script
    remote_cmd = f"command -v python3 >/dev/null 2>&1 && python3 -c {shlex.quote(wrapper)} || (echo '__UNSLOTH_NO_PY3__' >&2; exit 127)"
    rc, stdout, stderr, timed_out = _run_ssh(
        cfg,
        remote_cmd,
        stdin_bytes = json.dumps(payload).encode("utf-8"),
        private_key = private_key,
        passphrase = passphrase,
        project_id = project_id,
        timeout = timeout,
    )
    if timed_out:
        raise SshRemoteError("SSH request timed out.")
    if rc == 127 and "__UNSLOTH_NO_PY3__" in stderr:
        raise SshRemoteError("python3 is not available on the remote host.")
    if rc != 0:
        raise SshRemoteError(_clean_ssh_stderr(stderr or stdout))
    text = stdout.strip()
    if not text:
        raise SshRemoteError("Empty response from remote host.")
    try:
        return json.loads(text.splitlines()[-1])
    except json.JSONDecodeError as exc:
        raise SshRemoteError(f"Unexpected response from remote host: {text[:200]}") from exc


# ---------------------------------------------------------------------------
# Connection test & remote directory browser
# ---------------------------------------------------------------------------

_TEST_SCRIPT = r"""
import os, platform, shutil, subprocess
home = os.path.expanduser("~")
requested = _PAYLOAD.get("remotePath") or ""
target = os.path.expanduser(requested) if requested else home
exists = os.path.exists(target)
is_dir = os.path.isdir(target)
resolved = os.path.realpath(target) if exists else target
writable = os.access(resolved, os.W_OK) if is_dir else False
is_git = False
branch = None
if is_dir and os.path.lexists(os.path.join(resolved, ".git")):
    git_dir = os.path.join(resolved, ".git")
    if os.path.isfile(git_dir):
        try:
            with open(git_dir, "r", encoding="utf-8", errors="replace") as f:
                line = f.read(512).strip()
            if line.startswith("gitdir:"):
                git_dir = os.path.normpath(os.path.join(resolved, line[7:].strip()))
        except OSError:
            git_dir = None
    if git_dir:
        head_file = os.path.join(git_dir, "HEAD")
        if os.path.isfile(head_file):
            is_git = True
            try:
                with open(head_file, "r", encoding="utf-8", errors="replace") as f:
                    head = f.read(512).strip()
                if head.startswith("ref: refs/heads/"):
                    branch = head[len("ref: refs/heads/"):].splitlines()[0].strip()[:120] or None
                elif len(head) >= 7:
                    branch = head[:7]
            except OSError:
                pass
print(json.dumps({
    "ok": bool(is_dir),
    "resolvedPath": resolved,
    "homeDir": home,
    "exists": exists,
    "isDir": is_dir,
    "writable": writable,
    "isGitRepo": is_git,
    "gitBranch": branch,
    "osName": platform.system(),
    "hasPython3": True,
    "hasGit": shutil.which("git") is not None,
}))
"""


def test_connection(
    cfg: dict[str, Any],
    *,
    private_key: Optional[str] = None,
    passphrase: Optional[str] = None,
    project_id: Optional[str] = None,
) -> dict[str, Any]:
    validated = validate_ssh_config(cfg)
    if project_id and (private_key is None or passphrase is None):
        saved_key, saved_pass = get_project_ssh_secrets(project_id)
        if private_key is None:
            private_key = saved_key
        if passphrase is None:
            passphrase = saved_pass
    try:
        info = _run_remote_python_json(
            validated,
            _TEST_SCRIPT,
            {"remotePath": validated.get("remotePath") or ""},
            private_key = private_key,
            passphrase = passphrase,
            project_id = project_id,
            timeout = DEFAULT_OP_TIMEOUT_S,
        )
    except (SshConfigError, SshRemoteError) as exc:
        return {"ok": False, "error": str(exc)}
    if not info.get("ok"):
        path_display = validated.get("remotePath") or info.get("resolvedPath") or ""
        info["error"] = (
            f"Remote path is not a directory: {path_display}"
            if info.get("exists")
            else f"Remote folder does not exist: {path_display}"
        )
    return info


_BROWSE_SCRIPT = r"""
import os, stat
home = os.path.expanduser("~")
requested = (_PAYLOAD.get("path") or "").strip()
show_hidden = bool(_PAYLOAD.get("showHidden"))
max_entries = int(_PAYLOAD.get("maxEntries") or 500)
target = os.path.expanduser(requested) if requested else home
if not os.path.isdir(target):
    print(json.dumps({"error": f"Folder not found: {requested or target}", "home": home}))
else:
    real = os.path.realpath(target)
    parent = os.path.dirname(real) if real != os.path.dirname(real) else None
    entries = []
    truncated = False
    try:
        with os.scandir(real) as it:
            for entry in it:
                name = entry.name
                hidden = name.startswith(".")
                if hidden and not show_hidden:
                    continue
                try:
                    if not entry.is_dir(follow_symlinks=True):
                        continue
                except OSError:
                    continue
                entries.append({"name": name, "kind": "dir", "hidden": hidden})
    except OSError as exc:
        print(json.dumps({"error": str(exc), "home": home}))
    else:
        entries.sort(key=lambda e: (e["name"].casefold(), e["name"]))
        if len(entries) > max_entries:
            entries = entries[:max_entries]
            truncated = True
        print(json.dumps({
            "path": real,
            "parent": parent,
            "home": home,
            "entries": entries,
            "truncated": truncated,
        }))
"""


def browse_remote_directory(
    cfg: dict[str, Any],
    *,
    path: Optional[str] = None,
    show_hidden: bool = False,
    private_key: Optional[str] = None,
    passphrase: Optional[str] = None,
    project_id: Optional[str] = None,
) -> dict[str, Any]:
    validated = validate_ssh_config({**cfg, "remotePath": ""})
    if project_id and (private_key is None or passphrase is None):
        saved_key, saved_pass = get_project_ssh_secrets(project_id)
        if private_key is None:
            private_key = saved_key
        if passphrase is None:
            passphrase = saved_pass
    req_path = (path or "").strip()
    if req_path:
        validate_remote_path(req_path)
    data = _run_remote_python_json(
        validated,
        _BROWSE_SCRIPT,
        {"path": req_path, "showHidden": bool(show_hidden), "maxEntries": MAX_BROWSE_ENTRIES},
        private_key = private_key,
        passphrase = passphrase,
        project_id = project_id,
        timeout = DEFAULT_OP_TIMEOUT_S,
    )
    if data.get("error"):
        raise SshRemoteError(str(data["error"]))
    return data


# ---------------------------------------------------------------------------
# Project file panel operations (list / search / git changes / git branch)
# ---------------------------------------------------------------------------

_LIST_SCRIPT = r"""
import os, re, stat
root = os.path.realpath(os.path.expanduser(_PAYLOAD["root"]))
rel = (_PAYLOAD.get("path") or "").strip("/")
show_hidden = bool(_PAYLOAD.get("showHidden"))
max_entries = int(_PAYLOAD.get("maxEntries") or 500)
sensitive = set(_PAYLOAD.get("sensitive") or [])
def is_bad(name):
    return name in sensitive or name.lower() in sensitive or bool(re.search(r"[\x00-\x1f\x7f]", name))
parts = [p for p in rel.split("/") if p and p != "."] if rel else []
for p in parts:
    if p == ".." or p.lower() == ".git" or is_bad(p):
        print(json.dumps({"error": "invalid_path"}))
        raise SystemExit(0)
target = os.path.realpath(os.path.join(root, *parts)) if parts else root
def within(base, cand):
    return cand == base or cand.startswith(base.rstrip("/") + "/")
if not within(root, target) or not os.path.isdir(target):
    print(json.dumps({"error": "not_found"}))
    raise SystemExit(0)
entries = []
truncated = False
visited = 0
with os.scandir(target) as it:
    for entry in it:
        visited += 1
        if visited > 20000:
            truncated = True
            break
        name = entry.name
        hidden = name.startswith(".")
        if name == ".git" or (hidden and not show_hidden) or is_bad(name):
            continue
        try:
            if entry.is_symlink():
                real = os.path.realpath(entry.path)
                if not within(root, real):
                    continue
                st = os.stat(real)
            else:
                st = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode):
            entries.append({"name": name, "kind": "dir", "hidden": hidden})
        elif stat.S_ISREG(st.st_mode):
            entries.append({"name": name, "kind": "file", "size": st.st_size, "hidden": hidden})
entries.sort(key=lambda e: (e["kind"] != "dir", e["name"].casefold(), e["name"]))
if len(entries) > max_entries:
    entries = entries[:max_entries]
    truncated = True
print(json.dumps({"path": "/".join(parts), "entries": entries, "truncated": truncated}))
"""

_SENSITIVE_NAMES = sorted(
    {
        ".ssh",
        ".aws",
        ".kube",
        ".gnupg",
        ".env",
        ".git-credentials",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "credentials",
        "id_rsa",
        "id_ed25519",
    }
)


def list_remote_directory(
    cfg: dict[str, Any],
    project_id: str,
    rel_path: str = "",
    *,
    show_hidden: bool = False,
) -> dict[str, Any]:
    from core.project_files import ProjectPathError

    private_key, passphrase = get_project_ssh_secrets(project_id)
    data = _run_remote_python_json(
        cfg,
        _LIST_SCRIPT,
        {
            "root": cfg["remotePath"],
            "path": rel_path or "",
            "showHidden": bool(show_hidden),
            "maxEntries": MAX_LIST_ENTRIES,
            "sensitive": _SENSITIVE_NAMES,
        },
        private_key = private_key,
        passphrase = passphrase,
        project_id = project_id,
        timeout = DEFAULT_OP_TIMEOUT_S,
    )
    if data.get("error"):
        raise ProjectPathError(rel_path)
    return data


_SEARCH_SCRIPT = r"""
import heapq, os, re, time
from collections import deque
root = os.path.realpath(os.path.expanduser(_PAYLOAD["root"]))
terms = [t for t in (_PAYLOAD.get("query") or "").lower().replace("\\", "/").split() if t]
limit = max(1, min(int(_PAYLOAD.get("limit") or 50), 200))
sensitive = set(_PAYLOAD.get("sensitive") or [])
skip_dirs = {"node_modules", "__pycache__"}
if not terms or not os.path.isdir(root):
    print(json.dumps({"results": [], "truncated": False}))
    raise SystemExit(0)
def is_bad(name):
    return name in sensitive or name.lower() in sensitive or bool(re.search(r"[\x00-\x1f\x7f]", name))
def is_subseq(n, h):
    it = iter(h)
    return all(c in it for c in n)
def rank_one(rel_l, q):
    name = rel_l.rsplit("/", 1)[-1]
    subj = rel_l if "/" in q else name
    if subj == q: return 0
    if subj.startswith(q): return 1
    if "/" not in q and q in name: return 2
    if q in rel_l: return 3
    if is_subseq(q, rel_l): return 4
    return None
def rank_terms(rel_l):
    if len(terms) == 1:
        return rank_one(rel_l, terms[0])
    whole = rank_one(rel_l, " ".join(terms))
    if whole is not None and whole <= 3:
        return whole
    worst = 0
    for t in terms:
        r = rank_one(rel_l, t)
        if r is None or r > 3:
            return None
        if r > worst: worst = r
    return worst
def within(base, cand):
    return cand == base or cand.startswith(base.rstrip("/") + "/")
deadline = time.monotonic() + 2.5
pending = deque([("", root)])
dirs_seen = 0
entries_seen = 0
files_seen = 0
truncated = False
scored = []
while pending and not truncated:
    if dirs_seen >= 5000 or time.monotonic() > deadline:
        truncated = True
        break
    rel_dir, abs_dir = pending.popleft()
    dirs_seen += 1
    try:
        it = os.scandir(abs_dir)
    except OSError:
        continue
    with it:
        for entry in it:
            entries_seen += 1
            if entries_seen > 100000 or time.monotonic() > deadline:
                truncated = True
                break
            name = entry.name
            if name.startswith(".") or is_bad(name):
                continue
            rel = f"{rel_dir}/{name}" if rel_dir else name
            try:
                if entry.is_symlink():
                    real = os.path.realpath(entry.path)
                    if not within(root, real) or not os.path.isfile(real):
                        continue
                elif entry.is_dir(follow_symlinks=False):
                    if name in skip_dirs or os.path.isfile(os.path.join(abs_dir, name, "pyvenv.cfg")):
                        continue
                    if dirs_seen + len(pending) < 5000:
                        pending.append((rel, entry.path))
                    else:
                        truncated = True
                    continue
                elif not entry.is_file(follow_symlinks=False):
                    continue
            except OSError:
                continue
            files_seen += 1
            if files_seen > 50000:
                truncated = True
                break
            r = rank_terms(rel.lower())
            if r is not None:
                scored.append((r, len(rel), rel.casefold(), rel, name))
best = heapq.nsmallest(limit, scored)
print(json.dumps({"results": [{"path": rel, "name": name} for _, _, _, rel, name in best], "truncated": truncated}))
"""


def search_remote_files(
    cfg: dict[str, Any],
    project_id: str,
    query: str = "",
    limit: int = 50,
) -> dict[str, Any]:
    if not (query or "").strip():
        return {"results": [], "truncated": False}
    private_key, passphrase = get_project_ssh_secrets(project_id)
    return _run_remote_python_json(
        cfg,
        _SEARCH_SCRIPT,
        {
            "root": cfg["remotePath"],
            "query": query,
            "limit": max(1, min(int(limit), MAX_SEARCH_RESULTS)),
            "sensitive": _SENSITIVE_NAMES,
        },
        private_key = private_key,
        passphrase = passphrase,
        project_id = project_id,
        timeout = DEFAULT_OP_TIMEOUT_S,
    )


_GIT_CHANGES_SCRIPT = r"""
import os, shutil, subprocess
root = os.path.realpath(os.path.expanduser(_PAYLOAD["root"]))
max_changes = int(_PAYLOAD.get("maxChanges") or 500)
sensitive = set(_PAYLOAD.get("sensitive") or [])
none = {"repo": False, "branch": None, "changes": [], "truncated": False}
if not os.path.isdir(root) or not os.path.lexists(os.path.join(root, ".git")):
    print(json.dumps(none))
    raise SystemExit(0)
git = shutil.which("git")
if not git:
    print(json.dumps(none))
    raise SystemExit(0)
env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG") if k in os.environ}
env["GIT_OPTIONAL_LOCKS"] = "0"
env["GIT_TERMINAL_PROMPT"] = "0"
env["GIT_CEILING_DIRECTORIES"] = os.path.dirname(root)
try:
    proc = subprocess.run(
        [git, "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
         "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=dirty"],
        cwd=root, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5.0, check=False,
    )
    if proc.returncode != 0:
        print(json.dumps(none))
        raise SystemExit(0)
except Exception:
    print(json.dumps(none))
    raise SystemExit(0)
def status_of(xy):
    if xy == "??": return "untracked"
    if xy == "!!": return None
    if "U" in xy or xy in ("DD", "AA"): return "conflicted"
    if "R" in xy: return "renamed"
    if "D" in xy: return "deleted"
    if "A" in xy or "C" in xy: return "added"
    return "modified"
fields = proc.stdout.split(b"\0")
changes = []
i = 0
while i < len(fields):
    f = fields[i]
    i += 1
    if len(f) < 4:
        continue
    xy = f[:2].decode("ascii", "replace")
    p = f[3:].decode("utf-8", "replace")
    if "R" in xy or "C" in xy:
        i += 1
    st = status_of(xy)
    if st is not None and not any(part in sensitive for part in p.split("/")):
        changes.append({"path": p, "status": st})
branch = None
git_dir = os.path.join(root, ".git")
if os.path.isfile(git_dir):
    try:
        with open(git_dir, "r", encoding="utf-8", errors="replace") as fh:
            line = fh.read(512).strip()
        if line.startswith("gitdir:"):
            git_dir = os.path.normpath(os.path.join(root, line[7:].strip()))
    except OSError:
        git_dir = None
if git_dir and os.path.isfile(os.path.join(git_dir, "HEAD")):
    try:
        with open(os.path.join(git_dir, "HEAD"), "r", encoding="utf-8", errors="replace") as fh:
            head = fh.read(512).strip()
        if head.startswith("ref: refs/heads/"):
            branch = head[len("ref: refs/heads/"):].splitlines()[0].strip()[:120] or None
        elif len(head) >= 7:
            branch = head[:7]
    except OSError:
        pass
print(json.dumps({
    "repo": True,
    "branch": branch,
    "changes": changes[:max_changes],
    "truncated": len(changes) > max_changes,
}))
"""


def git_remote_changes(cfg: dict[str, Any], project_id: str) -> dict[str, Any]:
    try:
        private_key, passphrase = get_project_ssh_secrets(project_id)
        data = _run_remote_python_json(
            cfg,
            _GIT_CHANGES_SCRIPT,
            {
                "root": cfg["remotePath"],
                "maxChanges": MAX_CHANGES,
                "sensitive": _SENSITIVE_NAMES,
            },
            private_key = private_key,
            passphrase = passphrase,
            project_id = project_id,
            timeout = DEFAULT_OP_TIMEOUT_S,
        )
        with _branch_cache_lock:
            _branch_cache[project_id] = (time.monotonic(), data.get("branch"))
        return data
    except (SshConfigError, SshRemoteError):
        return {"repo": False, "branch": None, "changes": [], "truncated": False}


def cached_remote_git_branch(project_id: str) -> Optional[str]:
    with _branch_cache_lock:
        entry = _branch_cache.get(project_id)
    if not entry:
        return None
    ts, branch = entry
    if time.monotonic() - ts > 300:
        return None
    return branch


def set_cached_remote_git_branch(project_id: str, branch: Optional[str]) -> None:
    with _branch_cache_lock:
        _branch_cache[project_id] = (time.monotonic(), branch)


# ---------------------------------------------------------------------------
# Remote AI tool execution (terminal / python / edit_file / AGENTS.md)
# ---------------------------------------------------------------------------


def _format_exec_result(
    stdout: str,
    stderr: str,
    rc: int,
    timed_out: bool,
    timeout: float,
    cancel_event = None,
) -> str:
    combined = stdout
    if stderr:
        combined = f"{stdout}\n{stderr}" if stdout else stderr
    if len(combined) > MAX_OUTPUT_CHARS:
        combined = combined[:MAX_OUTPUT_CHARS] + "\n... [output truncated]"
    if cancel_event is not None and cancel_event.is_set():
        return "Execution cancelled." + (f"\n{combined}" if combined.strip() else "")
    if timed_out:
        header = f"Execution timed out after {int(timeout)}s."
        return f"{header}\n{combined}" if combined.strip() else header
    if rc != 0:
        if combined.strip():
            return f"{combined.rstrip()}\n[exit code: {rc}]"
        return f"[exit code: {rc}]"
    return combined if combined.strip() else "(no output)"


def run_remote_terminal(
    cfg: dict[str, Any],
    project_id: str,
    command: str,
    *,
    timeout: float = DEFAULT_EXEC_TIMEOUT_S,
    cancel_event = None,
    output_callback: Optional[Callable[[str], None]] = None,
) -> str:
    if not (command or "").strip():
        return "Error: command is empty."
    private_key, passphrase = get_project_ssh_secrets(project_id)
    remote_path = cfg["remotePath"]
    wrapped = f"cd -- {shlex.quote(remote_path)} && ({command})"
    if remote_path.startswith("~/"):
        wrapped = f'cd -- "$HOME"/{shlex.quote(remote_path[2:])} && ({command})'
    elif remote_path == "~":
        wrapped = f'cd -- "$HOME" && ({command})'
    try:
        rc, stdout, stderr, timed_out = _run_ssh(
            cfg,
            wrapped,
            private_key = private_key,
            passphrase = passphrase,
            project_id = project_id,
            timeout = timeout or DEFAULT_EXEC_TIMEOUT_S,
            cancel_event = cancel_event,
            output_callback = output_callback,
        )
    except (SshConfigError, SshRemoteError) as exc:
        return f"SSH execution error: {exc}"
    return _format_exec_result(
        stdout, stderr, rc, timed_out, timeout or DEFAULT_EXEC_TIMEOUT_S, cancel_event
    )


def run_remote_python(
    cfg: dict[str, Any],
    project_id: str,
    code: str,
    *,
    timeout: float = DEFAULT_EXEC_TIMEOUT_S,
    cancel_event = None,
    output_callback: Optional[Callable[[str], None]] = None,
) -> str:
    private_key, passphrase = get_project_ssh_secrets(project_id)
    remote_path = cfg["remotePath"]
    cd_cmd = f"cd -- {shlex.quote(remote_path)}"
    if remote_path.startswith("~/"):
        cd_cmd = f'cd -- "$HOME"/{shlex.quote(remote_path[2:])}'
    elif remote_path == "~":
        cd_cmd = 'cd -- "$HOME"'
    wrapped = f"{cd_cmd} && python3 -u -"
    try:
        rc, stdout, stderr, timed_out = _run_ssh(
            cfg,
            wrapped,
            stdin_bytes = (code or "").encode("utf-8"),
            private_key = private_key,
            passphrase = passphrase,
            project_id = project_id,
            timeout = timeout or DEFAULT_EXEC_TIMEOUT_S,
            cancel_event = cancel_event,
            output_callback = output_callback,
        )
    except (SshConfigError, SshRemoteError) as exc:
        return f"SSH execution error: {exc}"
    return _format_exec_result(
        stdout, stderr, rc, timed_out, timeout or DEFAULT_EXEC_TIMEOUT_S, cancel_event
    )


_EDIT_FILE_SCRIPT = r"""
import os
root = os.path.realpath(os.path.expanduser(_PAYLOAD["root"]))
raw_path = str(_PAYLOAD.get("path") or "").strip()
edits = _PAYLOAD.get("edits") or []
def within(base, cand):
    return cand == base or cand.startswith(base.rstrip("/") + "/")
if not raw_path:
    print(json.dumps({"result": "Error: 'path' is required."}))
    raise SystemExit(0)
if not edits:
    print(json.dumps({"result": "Error: 'edits' must contain at least one edit."}))
    raise SystemExit(0)
joined = raw_path if os.path.isabs(raw_path) else os.path.join(root, raw_path)
parent_real = os.path.realpath(os.path.dirname(joined))
target = os.path.join(parent_real, os.path.basename(joined))
if os.path.exists(target):
    target = os.path.realpath(target)
if not within(root, target):
    print(json.dumps({"result": f"Error: path '{raw_path}' is outside the remote working folder."}))
    raise SystemExit(0)
name = os.path.basename(target)
first_old = edits[0].get("old_string", "")
first_new = edits[0].get("new_string", "")
if first_old == "":
    if len(edits) > 1:
        print(json.dumps({"result": "Error: an empty 'old_string' creates the file and cannot be combined with other edits."}))
        raise SystemExit(0)
    if os.path.exists(target):
        print(json.dumps({"result": f"Error: '{raw_path}' already exists; provide 'old_string' to edit it."}))
        raise SystemExit(0)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(first_new)
    print(json.dumps({"result": f"Created {raw_path} ({len(first_new)} chars)."}))
    raise SystemExit(0)
if not os.path.isfile(target):
    print(json.dumps({"result": f"Error: file '{raw_path}' not found."}))
    raise SystemExit(0)
with open(target, "rb") as fh:
    raw = fh.read()
if b"\x00" in raw:
    print(json.dumps({"result": f"Error: '{raw_path}' appears to be a binary file."}))
    raise SystemExit(0)
text = raw.decode("utf-8", errors="replace")
eol = "\r\n" if "\r\n" in text else "\n"
work = text.replace("\r\n", "\n")
applied = 0
for idx, ed in enumerate(edits, 1):
    old = ed.get("old_string", "")
    new = ed.get("new_string", "")
    rep_all = bool(ed.get("replace_all", False))
    if not old:
        print(json.dumps({"result": f"Error: edit {idx} has an empty 'old_string'."}))
        raise SystemExit(0)
    if old == new:
        print(json.dumps({"result": f"Error: edit {idx} has identical 'old_string' and 'new_string'."}))
        raise SystemExit(0)
    old_n = old.replace("\r\n", "\n")
    new_n = new.replace("\r\n", "\n")
    count = work.count(old_n)
    if count == 0:
        print(json.dumps({"result": f"Error: edit {idx} did not match any text in '{raw_path}'."}))
        raise SystemExit(0)
    if count > 1 and not rep_all:
        print(json.dumps({"result": f"Error: edit {idx} matched {count} times in '{raw_path}'. Provide more context or set replace_all=true."}))
        raise SystemExit(0)
    if rep_all:
        work = work.replace(old_n, new_n)
        applied += count
    else:
        work = work.replace(old_n, new_n, 1)
        applied += 1
final_text = work.replace("\n", eol) if eol == "\r\n" else work
with open(target, "w", encoding="utf-8", newline="") as fh:
    fh.write(final_text)
print(json.dumps({"result": f"Edited {raw_path} ({applied} replacement(s))."}))
"""


def edit_remote_file(cfg: dict[str, Any], project_id: str, arguments: dict[str, Any]) -> str:
    raw_path = str((arguments or {}).get("path") or "").strip()
    parts = [part for part in raw_path.replace("\\", "/").split("/") if part]
    try:
        from utils.paths.sensitive import is_sensitive_path_component
        blocked = any(is_sensitive_path_component(part) for part in parts)
    except Exception:
        blocked = any(
            part in _SENSITIVE_NAMES or part.lower() in _SENSITIVE_NAMES for part in parts
        )
    if blocked:
        return "Error: access to sensitive credential path is blocked."
    raw_edits = (arguments or {}).get("edits")
    edits: list[dict[str, Any]] = []
    if isinstance(raw_edits, list):
        for item in raw_edits:
            if not isinstance(item, dict):
                return "Error: each edit must be an object."
            edits.append(
                {
                    "old_string": str(item.get("old_string", "")),
                    "new_string": str(item.get("new_string", "")),
                    "replace_all": bool(item.get("replace_all", False)),
                }
            )
    elif "old_string" in (arguments or {}) or "new_string" in (arguments or {}):
        edits.append(
            {
                "old_string": str(arguments.get("old_string", "")),
                "new_string": str(arguments.get("new_string", "")),
                "replace_all": bool(arguments.get("replace_all", False)),
            }
        )
    else:
        return "Error: 'edits' is required."

    private_key, passphrase = get_project_ssh_secrets(project_id)
    try:
        data = _run_remote_python_json(
            cfg,
            _EDIT_FILE_SCRIPT,
            {"root": cfg["remotePath"], "path": raw_path, "edits": edits},
            private_key = private_key,
            passphrase = passphrase,
            project_id = project_id,
            timeout = DEFAULT_OP_TIMEOUT_S,
        )
    except (SshConfigError, SshRemoteError) as exc:
        return f"SSH edit error: {exc}"
    return str(data.get("result") or "Error: remote edit failed.")


def read_remote_agents_md(
    cfg: dict[str, Any],
    project_id: str,
    limit: int = MAX_AGENTS_MD_BYTES,
) -> Optional[tuple[str, str]]:
    """Best-effort read of AGENTS.md or CLAUDE.md inside remote working folder."""
    script = r"""
import os
root = os.path.realpath(os.path.expanduser(_PAYLOAD["root"]))
limit = int(_PAYLOAD.get("limit") or 65536)
for name in ("AGENTS.md", "CLAUDE.md"):
    p = os.path.join(root, name)
    if os.path.isfile(p) and not os.path.islink(p):
        try:
            with open(p, "rb") as fh:
                data = fh.read(limit)
            print(json.dumps({"name": name, "text": data.decode("utf-8", errors="ignore")}))
            raise SystemExit(0)
        except OSError:
            pass
print(json.dumps({"name": None, "text": None}))
"""
    try:
        private_key, passphrase = get_project_ssh_secrets(project_id)
        data = _run_remote_python_json(
            cfg,
            script,
            {"root": cfg["remotePath"], "limit": limit},
            private_key = private_key,
            passphrase = passphrase,
            project_id = project_id,
            timeout = 5.0,
        )
    except (SshConfigError, SshRemoteError):
        return None
    if data.get("name") and data.get("text"):
        return str(data["name"]), str(data["text"])
    return None
