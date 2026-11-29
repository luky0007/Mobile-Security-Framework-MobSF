"""Contract tests for the run_tool() process wrapper."""
import os
import platform
import signal
import subprocess
import sys
import time
import tracemalloc
import unittest
from unittest import mock

from django.test import SimpleTestCase

from mobsf.MobSF.security import sanitize_log_text
from mobsf.StaticAnalyzer.views.android import tool_runner
from mobsf.StaticAnalyzer.views.android.tool_runner import (
    LOG_STDERR_CHARS,
    STDERR_TAIL_BYTES,
    ToolResult,
    run_tool,
)

IS_WINDOWS = platform.system() == 'Windows'


class FakeProc:
    """Minimal Popen stand-in driven by a list of wait() outcomes."""

    pid = 4242

    def __init__(self, waits):
        self.waits = list(waits)
        self.killed = False

    def wait(self, timeout=None):
        outcome = self.waits.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    def kill(self):
        self.killed = True


class RunToolContractTests(SimpleTestCase):

    def run_with(self, returncode=0, stderr=b'', waits=None,
                 popen_error=None, **kwargs):
        """Run run_tool with a mocked Popen that writes stderr."""
        proc = FakeProc(waits if waits is not None else [returncode])

        def popen(args, **popen_kwargs):
            if popen_error is not None:
                raise popen_error
            popen_kwargs['stderr'].write(stderr)
            return proc
        with mock.patch.object(
                tool_runner.subprocess, 'Popen',
                side_effect=popen) as popen_mock, \
                mock.patch.object(tool_runner, '_kill_tree') as kill_tree:
            result = run_tool('jadx', ['jadx', '-d', 'out'],
                              timeout=kwargs.pop('timeout', 30), **kwargs)
        self.kill_tree = kill_tree
        return result, popen_mock

    def test_returncode_zero_is_ok(self):
        result, _ = self.run_with(0)
        self.assertIsInstance(result, ToolResult)
        self.assertTrue(result.ok)
        self.assertEqual(result.returncode, 0)
        self.assertFalse(result.timed_out)
        self.assertEqual(result.error, '')
        self.assertEqual(result.name, 'jadx')

    def test_returncode_outside_ok_codes_is_not_ok(self):
        result, _ = self.run_with(1, b'boom')
        self.assertFalse(result.ok)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr_tail, 'boom')
        self.assertEqual(result.error, '')

    def test_custom_ok_codes(self):
        result, _ = self.run_with(3, ok_codes=(0, 3))
        self.assertTrue(result.ok)
        self.assertEqual(result.returncode, 3)

    def test_timeout(self):
        exp = subprocess.TimeoutExpired(cmd=['jadx'], timeout=30)
        result, _ = self.run_with(stderr=b'partial', waits=[exp])
        self.assertTrue(result.timed_out)
        self.assertIsNone(result.returncode)
        self.assertFalse(result.ok)
        self.assertEqual(result.error, 'timeout')
        self.assertEqual(result.stderr_tail, 'partial')
        self.kill_tree.assert_called_once()

    def test_timeout_without_stderr(self):
        exp = subprocess.TimeoutExpired(cmd=['jadx'], timeout=30)
        result, _ = self.run_with(waits=[exp])
        self.assertTrue(result.timed_out)
        self.assertEqual(result.stderr_tail, '')

    def test_os_errors_do_not_raise(self):
        for exc in (FileNotFoundError, PermissionError, OSError):
            with self.subTest(exc=exc.__name__):
                result, _ = self.run_with(popen_error=exc('nope'))
                self.assertFalse(result.ok)
                self.assertFalse(result.timed_out)
                self.assertIsNone(result.returncode)
                self.assertEqual(result.error, exc.__name__)

    def test_long_stderr_is_truncated_to_tail(self):
        stderr = b'a' * (STDERR_TAIL_BYTES * 3) + b'END'
        result, _ = self.run_with(1, stderr)
        self.assertEqual(len(result.stderr_tail), STDERR_TAIL_BYTES)
        self.assertTrue(result.stderr_tail.endswith('END'))

    def test_invalid_utf8_stderr_is_replaced(self):
        result, _ = self.run_with(1, b'\xff\xfeok')
        self.assertIn('ok', result.stderr_tail)
        self.assertIn('�', result.stderr_tail)

    def test_stderr_line_breaks_not_logged_raw(self):
        stderr = ('line1\nINFO second entry\r\nline3\x00\x1b[31m'
                  '\x85x y z').encode('utf-8')
        with self.assertLogs(tool_runner.logger, level='WARNING') as logs:
            self.run_with(2, stderr)
        self.assertEqual(len(logs.records), 1)
        message = logs.records[0].getMessage()
        for char in ('\n', '\r', '\x00', '\x1b', '\x85',
                     ' ', ' '):
            self.assertNotIn(char, message)
        self.assertIn('jadx', message)
        self.assertIn('2', message)

    def test_log_keeps_stderr_readable(self):
        stderr = b'Exception in thread "main" java.io.IOException: a/b'
        with self.assertLogs(tool_runner.logger, level='WARNING') as logs:
            self.run_with(1, stderr)
        self.assertIn(
            'Exception in thread "main" java.io.IOException: a/b',
            logs.records[0].getMessage())

    def test_log_names_start_error(self):
        with self.assertLogs(tool_runner.logger, level='WARNING') as logs:
            self.run_with(popen_error=FileNotFoundError('nope'))
        self.assertIn('FileNotFoundError', logs.records[0].getMessage())

    def test_log_keeps_end_of_long_stderr(self):
        stderr = (b'HEADMARKER' + b'x' * (LOG_STDERR_CHARS * 2)
                  + b'TAILMARKER')
        with self.assertLogs(tool_runner.logger, level='WARNING') as logs:
            self.run_with(1, stderr)
        message = logs.records[0].getMessage()
        self.assertIn('TAILMARKER', message)
        self.assertNotIn('HEADMARKER', message)

    def test_ok_result_does_not_log_warning(self):
        with mock.patch.object(tool_runner.logger, 'warning') as warning:
            self.run_with(0, b'noise')
        warning.assert_not_called()

    def test_passes_env_cwd_and_discards_stdout(self):
        env = {'PATH': '/usr/bin'}
        _, popen = self.run_with(0, env=env, cwd='/tmp/x')
        popen.assert_called_once()
        args, kwargs = popen.call_args
        self.assertEqual(args[0], ['jadx', '-d', 'out'])
        self.assertEqual(kwargs['env'], env)
        self.assertEqual(kwargs['cwd'], '/tmp/x')
        self.assertEqual(kwargs['stdout'], subprocess.DEVNULL)
        # stderr goes to a file, never to an in-memory pipe.
        self.assertNotEqual(kwargs['stderr'], subprocess.PIPE)
        self.assertTrue(hasattr(kwargs['stderr'], 'fileno'))

    def test_wait_uses_timeout(self):
        proc = FakeProc([0])
        with mock.patch.object(
                tool_runner.subprocess, 'Popen', return_value=proc), \
                mock.patch.object(proc, 'wait', return_value=0) as wait:
            run_tool('jadx', ['jadx'], timeout=12)
        wait.assert_called_once_with(timeout=12)

    def test_shell_never_set(self):
        _, popen = self.run_with(0)
        self.assertNotIn('shell', popen.call_args.kwargs)

    def test_posix_starts_new_session(self):
        with mock.patch.object(tool_runner, '_IS_WINDOWS', False):
            _, popen = self.run_with(0)
        self.assertTrue(popen.call_args.kwargs['start_new_session'])
        self.assertNotIn('creationflags', popen.call_args.kwargs)

    def test_windows_new_process_group(self):
        with mock.patch.object(tool_runner, '_IS_WINDOWS', True):
            _, popen = self.run_with(0)
        self.assertEqual(popen.call_args.kwargs['creationflags'],
                         tool_runner._CREATE_NEW_PROCESS_GROUP)
        self.assertNotIn('start_new_session', popen.call_args.kwargs)

    def test_args_must_be_a_list(self):
        with mock.patch.object(tool_runner.subprocess, 'Popen') as popen:
            with self.assertRaises(TypeError):
                run_tool('jadx', 'jadx -d out', timeout=5)
        popen.assert_not_called()

    def test_does_not_append_scan_status(self):
        self.assertFalse(hasattr(tool_runner, 'append_scan_status'))


class KillTreeTests(SimpleTestCase):

    @unittest.skipIf(IS_WINDOWS, 'POSIX signals')
    def test_posix_kills_process_group(self):
        proc = FakeProc([0])
        with mock.patch.object(tool_runner, '_IS_WINDOWS', False), \
                mock.patch.object(tool_runner.os, 'killpg') as killpg:
            tool_runner._kill_tree(proc)
        killpg.assert_called_once_with(proc.pid, signal.SIGKILL)
        self.assertTrue(proc.killed)

    def test_windows_uses_taskkill_tree(self):
        proc = FakeProc([0])
        with mock.patch.object(tool_runner, '_IS_WINDOWS', True), \
                mock.patch.object(tool_runner.subprocess, 'run') as run:
            tool_runner._kill_tree(proc)
        args, kwargs = run.call_args
        self.assertEqual(
            args[0], ['taskkill', '/T', '/F', '/PID', str(proc.pid)])
        self.assertNotIn('shell', kwargs)
        self.assertIn('timeout', kwargs)
        self.assertTrue(proc.killed)

    @unittest.skipIf(IS_WINDOWS, 'POSIX signals')
    def test_posix_kill_errors_and_slow_exit_do_not_raise(self):
        proc = FakeProc([subprocess.TimeoutExpired(cmd=['x'], timeout=1)])
        proc.kill = mock.Mock(side_effect=ProcessLookupError())
        with mock.patch.object(tool_runner, '_IS_WINDOWS', False), \
                mock.patch.object(tool_runner.os, 'killpg',
                                  side_effect=PermissionError()):
            tool_runner._kill_tree(proc)

    def test_windows_kill_errors_do_not_raise(self):
        with mock.patch.object(tool_runner, '_IS_WINDOWS', True), \
                mock.patch.object(tool_runner.subprocess, 'run',
                                  side_effect=FileNotFoundError()):
            tool_runner._kill_tree(FakeProc([0]))


class SanitizeLogTextTests(SimpleTestCase):

    def test_replaces_only_control_characters(self):
        self.assertEqual(
            sanitize_log_text('a b/c: "d"\r\ne\x00f\x7fg\x85h i j'),
            'a b/c: "d"  e f g h i j')

    def test_bounds_length(self):
        self.assertEqual(len(sanitize_log_text('a' * 900)), 500)
        self.assertEqual(len(sanitize_log_text('a' * 900, max_length=7)), 7)


class RunToolRealProcessTests(SimpleTestCase):
    """run_tool against real child processes (no mocks)."""

    def test_large_stderr_keeps_bounded_tail(self):
        code = (
            'import sys\n'
            'chunk = b"W: entry\\n" * 131072\n'
            'for _ in range(24):\n'
            '    sys.stderr.buffer.write(chunk)\n'
            'sys.stderr.buffer.write(b"END")\n')
        tracemalloc.start()
        try:
            result = run_tool(
                'noisy', [sys.executable, '-c', code], timeout=60)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(result.stderr_tail), STDERR_TAIL_BYTES)
        self.assertTrue(result.stderr_tail.endswith('END'))
        # About 24 MB were written to stderr; memory must not follow it.
        self.assertLess(peak, 2 * 1024 * 1024)

    @unittest.skipIf(IS_WINDOWS, 'POSIX process groups')
    def test_timeout_kills_child_processes(self):
        code = (
            'import subprocess, sys, time\n'
            'child = subprocess.Popen(\n'
            '    [sys.executable, "-c", "import time; time.sleep(60)"])\n'
            'sys.stderr.write(f"CHILD={child.pid}\\n")\n'
            'sys.stderr.flush()\n'
            'time.sleep(60)\n')
        start = time.monotonic()
        result = run_tool(
            'launcher', [sys.executable, '-c', code], timeout=2)
        elapsed = time.monotonic() - start
        self.assertTrue(result.timed_out)
        self.assertIsNone(result.returncode)
        self.assertLess(elapsed, 2 + 5)
        self.assertIn('CHILD=', result.stderr_tail)
        child_pid = int(
            result.stderr_tail.split('CHILD=')[1].split()[0])
        self.addCleanup(self._kill_quietly, child_pid)
        self.assertFalse(self._still_alive_after(child_pid, 3),
                         'child process survived the timeout')
        self.assertEqual(result.error, 'timeout')

    def test_missing_binary_reports_error(self):
        missing = os.path.join(
            os.path.dirname(__file__), 'no_such_dir', 'no_such_tool')
        result = run_tool('jadx', [missing], timeout=5)
        self.assertFalse(result.ok)
        self.assertFalse(result.timed_out)
        self.assertIsNone(result.returncode)
        self.assertEqual(result.error, 'FileNotFoundError')

    @staticmethod
    def _alive(pid):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True

    def _still_alive_after(self, pid, seconds):
        """Poll until pid is gone; return True if it is still alive."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if not self._alive(pid):
                return False
            time.sleep(0.05)
        return self._alive(pid)

    @staticmethod
    def _kill_quietly(pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
