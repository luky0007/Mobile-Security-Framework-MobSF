# -*- coding: utf_8 -*-
"""Run external analysis tools with a uniform, non-raising contract.

``run_tool()`` is the single process wrapper for unpack/decompile tools.
It reports *how the process ended*, never whether the result is a
business success; tool-specific policies (accepted exit codes, output
checks, scan-status messages) stay with the callers.

Invariants:

* ``args`` must be a ``list``; anything else raises ``TypeError``.
  The command is executed without a shell (``shell`` is never set).
* Never raises for ``subprocess.TimeoutExpired``, ``FileNotFoundError``,
  ``PermissionError`` or ``OSError``; these yield ``ok=False`` and a
  non-empty ``ToolResult.error`` (``'timeout'`` or the ``OSError``
  class name, e.g. ``'FileNotFoundError'`` when the tool could not be
  started).
* stdout is discarded (``DEVNULL``).
* stderr goes to an anonymous temporary file, not a pipe, so memory use
  does not depend on how much the tool writes. Only the last
  ``STDERR_TAIL_BYTES`` bytes are read back, decoded as UTF-8 with
  ``errors='replace'``; this also applies after a timeout.
* The tool runs in its own process group (POSIX session / Windows
  process group). On timeout the whole process tree is killed (launcher
  scripts such as ``jadx``/``jadx.bat`` start ``java`` as a child), then
  the wrapper waits at most ``KILL_WAIT_SECONDS`` for the tool to exit.
* When the result is not ok, a warning is logged with the tool name,
  the return code, the error and the last ``LOG_STDERR_CHARS``
  characters of ``stderr_tail`` passed through ``sanitize_log_text``
  (control characters and line breaks become spaces; the end of stderr
  usually holds the actual error); raw stderr never reaches the log.
* Does not call ``append_scan_status``; callers that know the scan
  ``checksum`` report status themselves.
"""
import logging
import os
import platform
import signal
import subprocess
import tempfile
from dataclasses import dataclass

from mobsf.MobSF.security import (
    sanitize_for_logging,
    sanitize_log_text,
)

logger = logging.getLogger(__name__)

STDERR_TAIL_BYTES = 4096
LOG_STDERR_CHARS = 500
KILL_WAIT_SECONDS = 10
TIMEOUT_ERROR = 'timeout'
_IS_WINDOWS = platform.system() == 'Windows'
_CREATE_NEW_PROCESS_GROUP = getattr(
    subprocess, 'CREATE_NEW_PROCESS_GROUP', 0x00000200)


@dataclass(frozen=True)
class ToolResult:
    """Structured outcome of a tool process.

    returncode is None when the tool timed out or could not be started.
    ok is True only when returncode is in the caller's ok_codes.
    error is '' on a normal exit, 'timeout' on timeout, or the OSError
    class name when the tool could not be started.
    """

    name: str
    returncode: int | None
    timed_out: bool
    stderr_tail: str
    ok: bool
    error: str = ''


def _read_tail(stderr_file) -> str:
    """Return the last STDERR_TAIL_BYTES of stderr_file as text."""
    stderr_file.seek(0, os.SEEK_END)
    size = stderr_file.tell()
    stderr_file.seek(max(0, size - STDERR_TAIL_BYTES))
    data = stderr_file.read(STDERR_TAIL_BYTES)
    return data.decode('utf-8', errors='replace')


def _group_kwargs():
    """Popen kwargs that put the tool in its own process group."""
    if _IS_WINDOWS:
        return {'creationflags': _CREATE_NEW_PROCESS_GROUP}
    return {'start_new_session': True}


def _kill_tree(proc):
    """Kill the tool and its child processes; never raises."""
    if _IS_WINDOWS:
        try:
            subprocess.run(
                ['taskkill', '/T', '/F', '/PID', str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=KILL_WAIT_SECONDS,
                check=False)
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        try:
            # start_new_session=True: the process group id is proc.pid.
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=KILL_WAIT_SECONDS)
    except subprocess.TimeoutExpired:
        logger.warning('Process %s did not exit after kill', proc.pid)


def _run(args, timeout, env, cwd, stderr_file):
    """Start the tool and wait; return (returncode, error)."""
    try:
        proc = subprocess.Popen(
            args,
            stdout=subprocess.DEVNULL,
            stderr=stderr_file,
            env=env,
            cwd=cwd,
            **_group_kwargs())
    except OSError as exp:
        # Covers FileNotFoundError and PermissionError.
        return None, type(exp).__name__
    try:
        return proc.wait(timeout=timeout), ''
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        return None, TIMEOUT_ERROR


def run_tool(name, args, *, timeout, ok_codes=(0,), env=None, cwd=None):
    """Run a tool without a shell and return a ToolResult.

    See the module docstring for the full contract. ``timeout`` is
    mandatory; ``env`` and ``cwd`` are passed to ``subprocess.Popen``.
    """
    if not isinstance(args, list):
        raise TypeError('run_tool args must be a list')
    returncode = None
    error = ''
    stderr_tail = ''
    try:
        with tempfile.TemporaryFile() as stderr_file:
            returncode, error = _run(args, timeout, env, cwd, stderr_file)
            stderr_tail = _read_tail(stderr_file)
    except OSError as exp:
        # The temporary stderr file could not be created or read; only
        # the former means the tool did not run.
        if returncode is None and not error:
            error = type(exp).__name__
    timed_out = error == TIMEOUT_ERROR
    ok = returncode is not None and returncode in ok_codes
    if not ok:
        logger.warning(
            'Tool %s failed (returncode=%s%s): %s',
            sanitize_for_logging(name),
            returncode,
            f', {error}' if error else '',
            sanitize_log_text(
                stderr_tail[-LOG_STDERR_CHARS:],
                max_length=LOG_STDERR_CHARS))
    return ToolResult(
        name=name,
        returncode=returncode,
        timed_out=timed_out,
        stderr_tail=stderr_tail,
        ok=ok,
        error=error)
