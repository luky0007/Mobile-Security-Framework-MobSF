# -*- coding: utf_8 -*-
"""Module holding the functions for converting."""

import glob
import logging
import os
import platform
import shutil
import stat
from pathlib import Path
from tempfile import gettempdir

from django.conf import settings

from mobsf.MobSF.security import sanitize_for_logging
from mobsf.MobSF.tools_download import JADX_VERSION
from mobsf.MobSF.utils import (
    append_scan_status,
    filename_from_path,
    is_file_exists,
    java_command,
    java_launcher_env,
    settings_enabled,
)
from mobsf.StaticAnalyzer.views.android.tool_runner import run_tool


logger = logging.getLogger(__name__)


def get_dex_files(app_dir):
    """Get all Dex Files for analysis."""
    glob_pattern = app_dir + '*.dex'
    return glob.glob(glob_pattern)


def _timeout_detail(result):
    """Short scan-status detail for a timed out tool."""
    return f'{result.name} timed out after {settings.JADX_TIMEOUT}s'


def _failure_detail(result):
    """Short scan-status detail for a failed tool."""
    return f'{result.name} returncode={result.returncode}'


def _report_jadx_timeout(checksum, result):
    msg = 'Decompiling with JADX timed out'
    logger.warning(msg)
    append_scan_status(checksum, msg, _timeout_detail(result))


def _ensure_executable(path):
    """Add execute bits to path; failures are logged, not fatal."""
    if os.access(path, os.X_OK):
        return
    try:
        mode = os.stat(path).st_mode
        os.chmod(path, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        logger.warning('Unable to set execute permission on %s',
                       sanitize_for_logging(Path(path).name))


def dex_2_smali(checksum, app_dir, tools_dir):
    """Run dex2smali."""
    try:
        if not settings_enabled('DEX2SMALI_ENABLED'):
            return
        msg = 'Converting DEX to Smali'
        logger.info(msg)
        append_scan_status(checksum, msg)
        # Clean output directory so smali from a previous run is not mixed in
        shutil.rmtree(os.path.join(app_dir, 'smali_source'), ignore_errors=True)
        if (len(settings.BACKSMALI_BINARY) > 0
                and is_file_exists(settings.BACKSMALI_BINARY)):
            bs_path = settings.BACKSMALI_BINARY
        else:
            bs_path = os.path.join(tools_dir, 'baksmali-3.0.8-dev-fat.jar')
        output = os.path.join(app_dir, 'smali_source/')
        for dex_path in get_dex_files(app_dir):
            dex_name = filename_from_path(dex_path)
            logger.info('Converting %s to Smali Code',
                        sanitize_for_logging(dex_name))
            smali = [
                *java_command(),
                '-jar',
                bs_path,
                'd',
                dex_path,
                '-o',
                output,
            ]
            # Synchronous: smali must be complete before code analysis.
            result = run_tool(
                'baksmali', smali, timeout=settings.JADX_TIMEOUT)
            if result.timed_out:
                append_scan_status(
                    checksum,
                    f'Converting {dex_name} to Smali timed out',
                    _timeout_detail(result))
            elif not result.ok:
                append_scan_status(
                    checksum,
                    f'Converting {dex_name} to Smali failed',
                    _failure_detail(result))
    except Exception as exp:
        msg = 'Failed to convert DEX to Smali'
        logger.exception(msg)
        append_scan_status(checksum, msg, repr(exp))


def apk_2_java(checksum, app_path, app_dir, dwd_tools_dir):
    """Run JADX to decompile APK or all DEX files to Java source code."""
    try:
        jadx_base_path = (
            Path(dwd_tools_dir) / 'jadx' / f'jadx-{JADX_VERSION}' / 'bin'
        )
        output_dir = Path(app_dir) / 'java_source'

        msg = 'Decompiling APK to Java with JADX'
        logger.info(msg)
        append_scan_status(checksum, msg)

        # Clean output directory if it exists
        if output_dir.exists():
            shutil.rmtree(output_dir, ignore_errors=True)

        # Determine JADX executable path
        if (len(settings.JADX_BINARY) > 0
                and is_file_exists(settings.JADX_BINARY)):
            jadx = Path(settings.JADX_BINARY)
        elif platform.system() == 'Windows':
            jadx = jadx_base_path / 'jadx.bat'
        else:
            jadx = jadx_base_path / 'jadx'

        # Ensure JADX has execute permissions
        _ensure_executable(str(jadx))

        def run_jadx(arguments):
            """Run JADX; exit code 3 means finished with method errors."""
            return run_tool(
                'jadx',
                arguments,
                ok_codes=(0, 3),
                env=java_launcher_env('JADX_OPTS'),
                timeout=settings.JADX_TIMEOUT)

        def has_java_output(directory):
            return directory.is_dir() and any(directory.rglob('*.java'))

        # First attempt to decompile APK/DEX
        args = [
            str(jadx), '-ds', str(output_dir),
            '-q', '-r', '--show-bad-code', app_path]
        result = run_jadx(args)
        if result.timed_out:
            _report_jadx_timeout(checksum, result)
            return
        if result.error:
            # JADX could not be started; retrying per DEX cannot help.
            msg = 'Decompiling with JADX failed'
            logger.error(msg)
            append_scan_status(
                checksum, msg, f'{result.name} could not start: {result.error}')
            return
        if result.ok or has_java_output(output_dir):
            return  # Success
        if str(app_path).lower().endswith('.dex'):
            msg = f'Decompiling with JADX failed for {Path(app_path).name}'
            logger.error(msg)
            append_scan_status(checksum, msg)
            return

        # If APK decompilation produced no output, attempt top-level DEX files
        msg = 'Decompiling with JADX failed, attempting on all DEX files'
        logger.warning(msg)
        append_scan_status(checksum, msg)

        dex_files = Path(app_path).parent.glob('*.dex')
        decompile_failed = False

        for dex_file in dex_files:
            msg = f'Decompiling {dex_file.name} with JADX'
            logger.info(msg)
            append_scan_status(checksum, msg)

            # Update argument to point to the current DEX file
            args[-1] = str(dex_file)
            result_dex = run_jadx(args)
            if result_dex.timed_out:
                _report_jadx_timeout(checksum, result_dex)
                return

            if not result_dex.ok and not has_java_output(output_dir):
                decompile_failed = True
                msg = f'Decompiling with JADX failed for {dex_file.name}'
                logger.error(msg)
                append_scan_status(checksum, msg)

        if decompile_failed:
            msg = 'Some DEX files failed to decompile'
            logger.error(msg)
            append_scan_status(checksum, msg)

    except Exception as exp:
        msg = 'Decompiling with JADX failed'
        logger.exception(msg)
        append_scan_status(checksum, msg, repr(exp))


def run_apktool(app_path, app_dir, tools_dir):
    """Get readable AndroidManifest.xml from APK."""
    try:
        if (len(settings.APKTOOL_BINARY) > 0
                and Path(settings.APKTOOL_BINARY).exists()):
            apktool_path = Path(settings.APKTOOL_BINARY)
        else:
            apktool_path = tools_dir / 'apktool_3.0.3.jar'

        # Prepare output directory and manifest file paths
        output_dir = app_dir / 'apktool_out'
        # Run apktool to extract AndroidManifest.xml
        args = [*java_command(),
                '-Djdk.util.zip.disableZip64ExtraFieldValidation=true',
                '-jar',
                str(apktool_path),
                'd',
                '--match-original',
                '--frame-path',
                gettempdir(),
                '--force',
                '--no-src',
                str(app_path),
                '--output',
                str(output_dir)]
        logger.info('Converting AXML to XML with apktool')
        # Success is judged by the caller (manifest existence); run_tool
        # logs the return code and stderr on failure.
        run_tool('apktool', args, timeout=settings.JADX_TIMEOUT)
    except Exception:
        logger.warning('apktool failed to extract AndroidManifest.xml')
