"""Call-policy tests for JADX, apktool, baksmali and bundletool."""
import inspect
import os
import platform
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase, override_settings

from mobsf.StaticAnalyzer.views.android import converter, jar_aar, xapk
from mobsf.StaticAnalyzer.views.android.tool_runner import ToolResult


def result(name, returncode=0, timed_out=False, ok=None, error=''):
    if timed_out:
        error = 'timeout'
    if ok is None:
        ok = returncode == 0 and not error
    return ToolResult(
        name=name,
        returncode=None if error else returncode,
        timed_out=timed_out,
        stderr_tail='',
        ok=ok,
        error=error)


class ToolCallTestBase(SimpleTestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.app_dir = self.tmp / 'app'
        self.app_dir.mkdir()

    def status_messages(self, status):
        return [c.args[1] for c in status.call_args_list]


class JadxPolicyTests(ToolCallTestBase):

    def setUp(self):
        super().setUp()
        self.jadx = self.tmp / 'jadx'
        self.jadx.write_text('#!/bin/sh\n')
        self.jadx.chmod(0o755)
        self.apk = self.app_dir / 'app.apk'
        self.apk.write_bytes(b'PK')
        (self.app_dir / 'classes.dex').write_bytes(b'dex')
        (self.app_dir / 'classes2.dex').write_bytes(b'dex')
        override = override_settings(JADX_BINARY=str(self.jadx))
        override.enable()
        self.addCleanup(override.disable)

    def run_jadx(self, side_effect, app_path=None):
        with mock.patch.object(
                converter, 'run_tool', side_effect=side_effect) as run, \
                mock.patch.object(converter, 'append_scan_status') as status:
            converter.apk_2_java(
                'md5', str(app_path or self.apk),
                str(self.app_dir) + '/', str(self.tmp))
        return run, status

    def test_exit_code_3_is_success_without_second_run(self):
        run, _ = self.run_jadx([result('jadx', 3, ok=True)])
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.kwargs['ok_codes'], (0, 3))
        self.assertEqual(run.call_args.args[0], 'jadx')

    def test_failure_without_java_falls_back_to_dex(self):
        targets_seen = []

        def side_effect(name, args, **kwargs):
            # apk_2_java reuses one args list; record the target per call.
            targets_seen.append(Path(args[-1]).name)
            return result('jadx', 1)
        run, status = self.run_jadx(side_effect)
        self.assertEqual(run.call_count, 3)
        targets = sorted(targets_seen[1:])
        self.assertEqual(targets, ['classes.dex', 'classes2.dex'])
        self.assertIn('Some DEX files failed to decompile',
                      self.status_messages(status))

    def test_failure_with_java_output_is_success(self):
        def side_effect(name, args, **kwargs):
            out = Path(args[args.index('-ds') + 1]) / 'a'
            out.mkdir(parents=True)
            (out / 'A.java').write_text('class A {}')
            return result('jadx', 1)
        run, status = self.run_jadx(side_effect)
        self.assertEqual(run.call_count, 1)
        self.assertNotIn(
            'Decompiling with JADX failed, attempting on all DEX files',
            self.status_messages(status))

    def test_timeout_reports_status(self):
        run, status = self.run_jadx(
            [result('jadx', timed_out=True)])
        self.assertEqual(run.call_count, 1)
        self.assertIn('Decompiling with JADX timed out',
                      self.status_messages(status))

    def test_timeout_in_dex_loop_stops_remaining_dex(self):
        results = iter([result('jadx', 1),
                        result('jadx', timed_out=True),
                        result('jadx', 0)])
        run, status = self.run_jadx(lambda *a, **k: next(results))
        self.assertEqual(run.call_count, 2)
        messages = self.status_messages(status)
        self.assertIn('Decompiling with JADX timed out', messages)
        self.assertNotIn('Some DEX files failed to decompile', messages)

    def test_dex_input_does_not_fall_back(self):
        dex = self.app_dir / 'classes.dex'
        run, status = self.run_jadx([result('jadx', 1)], app_path=dex)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.args[1][-1], str(dex))
        messages = self.status_messages(status)
        self.assertIn('Decompiling with JADX failed for classes.dex',
                      messages)
        self.assertNotIn(
            'Decompiling with JADX failed, attempting on all DEX files',
            messages)

    def test_start_error_reports_once_without_dex_fallback(self):
        run, status = self.run_jadx(
            [result('jadx', error='FileNotFoundError')])
        self.assertEqual(run.call_count, 1)
        messages = self.status_messages(status)
        self.assertIn('Decompiling with JADX failed', messages)
        self.assertEqual(
            [m for m in messages if 'failed' in m],
            ['Decompiling with JADX failed'])
        details = [c.args[2] for c in status.call_args_list
                   if len(c.args) > 2]
        self.assertTrue(any('FileNotFoundError' in d for d in details))

    @unittest.skipIf(platform.system() == 'Windows',
                     'POSIX permission bits')
    def test_chmod_adds_exec_bits(self):
        self.jadx.chmod(0o644)
        self.run_jadx([result('jadx', 0)])
        self.assertEqual(stat.S_IMODE(os.stat(self.jadx).st_mode), 0o755)

    def test_chmod_failure_is_not_fatal(self):
        self.jadx.chmod(0o644)
        with mock.patch.object(converter.os, 'chmod',
                               side_effect=PermissionError('no')):
            run, status = self.run_jadx([result('jadx', 0)])
        self.assertEqual(run.call_count, 1)
        self.assertNotIn('Decompiling with JADX failed',
                         self.status_messages(status))


class ApktoolPolicyTests(ToolCallTestBase):

    def test_arguments(self):
        with mock.patch.object(
                converter, 'run_tool',
                return_value=result('apktool', 0)) as run:
            converter.run_apktool(
                self.app_dir / 'a.apk', self.app_dir, self.tmp)
        run.assert_called_once()
        name, args = run.call_args.args
        self.assertEqual(name, 'apktool')
        self.assertIn('--match-original', args)
        idx = args.index('--output')
        self.assertEqual(args[idx + 1], str(self.app_dir / 'apktool_out'))
        self.assertIn('timeout', run.call_args.kwargs)

    def test_failure_does_not_raise(self):
        with mock.patch.object(
                converter, 'run_tool',
                return_value=result('apktool', 1)):
            converter.run_apktool(
                self.app_dir / 'a.apk', self.app_dir, self.tmp)

    def test_timeout_does_not_raise(self):
        with mock.patch.object(
                converter, 'run_tool',
                return_value=result('apktool', timed_out=True)) as run:
            self.assertIsNone(converter.run_apktool(
                self.app_dir / 'a.apk', self.app_dir, self.tmp))
        run.assert_called_once()


@override_settings(DEX2SMALI_ENABLED='1', BACKSMALI_BINARY='')
class BaksmaliPolicyTests(ToolCallTestBase):

    def setUp(self):
        super().setUp()
        for name in ('classes.dex', 'classes2.dex'):
            (self.app_dir / name).write_bytes(b'dex')
        stale = self.app_dir / 'smali_source' / 'a'
        stale.mkdir(parents=True)
        (stale / 'B.smali').write_text('previous run')

    def run_smali(self, side_effect):
        seen = []

        def wrapped(name, args, **kwargs):
            seen.append((self.app_dir / 'smali_source').exists())
            return side_effect(name, args, **kwargs)
        with mock.patch.object(
                converter, 'settings_enabled', return_value=True), \
                mock.patch.object(
                    converter, 'run_tool', side_effect=wrapped) as run, \
                mock.patch.object(converter, 'append_scan_status') as status:
            converter.dex_2_smali(
                'md5', str(self.app_dir) + '/', str(self.tmp))
        return run, status, seen

    def test_one_synchronous_call_per_dex(self):
        run, _, _ = self.run_smali(lambda *a, **k: result('baksmali', 0))
        self.assertEqual(run.call_count, 2)
        dexes = sorted(Path(c.args[1][c.args[1].index('d') + 1]).name
                       for c in run.call_args_list)
        self.assertEqual(dexes, ['classes.dex', 'classes2.dex'])
        for call in run.call_args_list:
            self.assertEqual(call.args[0], 'baksmali')
            self.assertIn('timeout', call.kwargs)

    def test_timeout_of_first_does_not_block_second(self):
        results = iter([result('baksmali', timed_out=True),
                        result('baksmali', 0)])
        run, status, _ = self.run_smali(lambda *a, **k: next(results))
        self.assertEqual(run.call_count, 2)
        timed_out = [m for m in self.status_messages(status)
                     if 'timed out' in m]
        self.assertEqual(len(timed_out), 1)

    def test_smali_source_cleaned_before_first_call(self):
        _, _, seen = self.run_smali(lambda *a, **k: result('baksmali', 0))
        self.assertFalse(seen[0])
        self.assertFalse(
            (self.app_dir / 'smali_source' / 'a' / 'B.smali').exists())


class BundletoolPolicyTests(ToolCallTestBase):

    def setUp(self):
        super().setUp()
        (self.app_dir / 'md5.aab').write_bytes(b'PK')
        self.app_dic = {
            'md5': 'md5',
            'app_dir': self.app_dir,
            'tools_dir': self.tmp,
        }

    def run_aab(self, run_result, unzip_names):
        apks = self.app_dir / 'md5.apks'

        def fake_run(name, args, **kwargs):
            apks.write_bytes(b'PK')
            return run_result

        def fake_unzip(checksum, src, dst):
            for name in unzip_names:
                (Path(dst) / name).write_bytes(b'PK')
            return unzip_names
        with mock.patch.object(
                xapk, 'run_tool', side_effect=fake_run) as run, \
                mock.patch.object(xapk, 'append_scan_status') as status, \
                mock.patch.object(
                    xapk, 'unzip', side_effect=fake_unzip) as unzip:
            ret = xapk.handle_aab(self.app_dic)
        return ret, run, status, unzip

    def test_success_converts_to_apk(self):
        ret, run, status, _ = self.run_aab(
            result('bundletool', 0), ['toc.pb', 'universal.apk'])
        self.assertTrue(ret)
        run.assert_called_once()
        self.assertTrue((self.app_dir / 'md5.apk').exists())
        self.assertFalse((self.app_dir / 'md5.apks').exists())
        self.assertFalse(any(
            'failed' in m.lower() for m in self.status_messages(status)))

    def test_failure_reports_and_still_looks_for_apk(self):
        ret, _, status, unzip = self.run_aab(result('bundletool', 1), [])
        self.assertIsNone(ret)
        unzip.assert_called_once()
        messages = self.status_messages(status)
        self.assertIn('bundletool failed to convert AAB to APK', messages)
        self.assertIn('Failed to convert AAB to APK', messages)

    def test_timeout_returns_none_and_reports(self):
        app_dic = self.app_dic
        with mock.patch.object(
                xapk, 'run_tool',
                return_value=result('bundletool', timed_out=True)) as run, \
                mock.patch.object(xapk, 'append_scan_status') as status, \
                mock.patch.object(xapk, 'unzip') as unzip:
            self.assertIsNone(xapk.handle_aab(app_dic))
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0], 'bundletool')
        self.assertEqual(run.call_args.kwargs['timeout'], 300)
        unzip.assert_not_called()
        self.assertIn('Converting AAB to APK timed out',
                      self.status_messages(status))


class JarAarCallSignatureTests(SimpleTestCase):

    def test_jar_aar_uses_shared_converters(self):
        self.assertIs(jar_aar.apk_2_java, converter.apk_2_java)
        self.assertIs(jar_aar.dex_2_smali, converter.dex_2_smali)

    def test_jar_aar_call_shapes_bind(self):
        # jar_aar.common_analysis calls both with positional arguments.
        inspect.signature(converter.apk_2_java).bind(
            'md5', 'app_path', 'app_dir', 'tools_dir')
        inspect.signature(converter.dex_2_smali).bind(
            'md5', 'app_dir', 'tools_dir')
