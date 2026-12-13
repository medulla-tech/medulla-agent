# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

import sys
import os
from packaging.version import Version
import logging
import shutil
from lib import utils
from lib.agentconffile import (
    conffilename,
    medullaPath,
    directoryconffile,
    pulseTempDir,
    conffilenametmp,
    rotation_file,
)
import hashlib

APPVERSION = "1.3"
SHA1SUM = "0FC135B131D0BB47C9A0AAF02490701303B76D3B"
APPNAME = "Medulla PAExec"
REGKEY = "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\%s" % APPNAME

logger = logging.getLogger()

plugin = {"VERSION": "1.60", "NAME": "updatepaexec", "TYPE": "machine", "OS": ["win"]}  # fmt: skip


@utils.set_logging_level
def action(xmppobject, action, sessionid, data, message, dataerreur):

    if not sys.platform.startswith("win"):
        return
    # From 1.60 the agent opens its windows without PAExec (lib/winsession.py).
    # Plugins and agent code are not updated at the same time: as long as the
    # agent code on this machine has no winsession, it still needs PAExec.
    if agent_without_paexec():
        try:
            remove_paexec()
        except Exception:
            logger.exception("%s cleanup failed", APPNAME)
        return
    try:
        check_if_binary_ok()
        # Update if version is lower
        installed_version = checkversion()
        if Version(installed_version) < Version(APPVERSION):
            updateapp(xmppobject, installed_version)
    except Exception:
        logger.exception("%s update failed", APPNAME)


def agent_without_paexec():
    """True when the agent code of this machine no longer uses PAExec."""
    return os.path.isfile(os.path.join(os.path.dirname(os.path.abspath(utils.__file__)), "winsession.py"))


def remove_paexec():
    """Remove paexec.exe and its uninstall keys, no longer used."""
    import winreg

    exe = os.path.join(medullaPath(), "bin", "paexec.exe")
    if os.path.isfile(exe):
        try:
            os.remove(exe)
            logger.info("%s removed, no longer used", exe)
        except OSError as e:
            logger.warning("cannot remove %s: %s" % (exe, e))
    for name in (APPNAME, "PAExec"):
        key = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\%s" % name
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, key, view, 0)
                logger.info("registry key %s removed" % name)
            except FileNotFoundError:
                pass


def check_if_binary_ok():
    if sys.platform.startswith("win"):
        regedit = False
        binary = False
        reinstall = False

        # We check if we have the Regedit entry
        cmd_reg = 'reg query "%s" /s | Find "DisplayVersion"' % REGKEY
        result_reg = utils.simplecommand(cmd_reg)
        if result_reg["code"] == 0:
            regedit = True

        # We check if the binary is available
        pulsedir_path = os.path.join(medullaPath(), "bin")
        filename = "paexec.exe"

        if os.path.isfile(os.path.join(pulsedir_path, filename)):
            sha1_hash = hashlib.sha1()
            with open(os.path.join(pulsedir_path, filename), "rb") as f:
                for byte_block in iter(lambda: f.read(4096), b""):
                    sha1_hash.update(byte_block)
            if sha1_hash.hexdigest().upper() == SHA1SUM:
                binary = True

        if regedit is False or binary is False:
            reinstall = True

        if reinstall:
            cmd = 'REG ADD "%s" /v "DisplayVersion" /t REG_SZ  /d "0.0" /f' % REGKEY
            result = utils.simplecommand(cmd)
            if result["code"] != 0:
                logger.error(
                    "%s registry version could not be reset: %s",
                    APPNAME,
                    result["result"],
                )


def checkversion():
    if sys.platform.startswith("win"):
        cmd = 'reg query "%s" /s | Find "DisplayVersion"' % REGKEY
        result = utils.simplecommand(cmd)
        if result["code"] == 0:
            version = result["result"][0].strip().split()[-1]
        else:
            # Not installed. We will force installation by returning
            # version 0.0
            version = "0.0"

        cmd = f'reg query "{REGKEY}" /v "DisplayIcon"'
        result = utils.simplecommand(cmd)

        if result["code"] != 0:
            cmd = (
                f'REG ADD "{REGKEY}" '
                f'/v "DisplayIcon" /t REG_SZ /d "{os.path.join(medullaPath(), "bin", "install.ico")}" /f'
            )
            utils.simplecommand(cmd)
    return version


def updateversion(version):
    if sys.platform.startswith("win"):
        cmd = 'REG ADD "%s" /v "DisplayVersion" /t REG_SZ  /d "%s" /f' % (
            REGKEY,
            APPVERSION,
        )

        result = utils.simplecommand(cmd)
        if result["code"] == 0:
            logger.info("%s updated to version %s", APPNAME, APPVERSION)

        if version == "0.0":
            cmdDisplay = 'REG ADD "%s" /v "DisplayName" /t REG_SZ  /d "%s" /f' % (
                REGKEY,
                APPNAME,
            )
            utils.simplecommand(cmdDisplay)
            cmd = 'REG ADD "%s" /v "Publisher" /t REG_SZ  /d "Medulla" /f' % REGKEY
            utils.simplecommand(cmd)


def updateapp(xmppobject, installed_version):
    logger.info(
        "Updating %s from version %s to version %s",
        APPNAME,
        installed_version,
        APPVERSION,
    )
    if sys.platform.startswith("win"):
        pulsedir_path = os.path.join(medullaPath(), "bin")

        filename = "paexec_1_29.exe"
        dl_url = "%s/downloads/win/downloads/%s" % (
            xmppobject.config.update_server,
            filename,
        )
        logger.debug("Downloading %s from %s", APPNAME, dl_url)
        result, txtmsg = utils.downloadfile(
            dl_url, os.path.join(pulsedir_path, "paexec.exe")
        ).downloadurl()
        if result:
            # Download success
            try:
                updateversion(installed_version)
            except IOError as errorcopy:
                logger.error("Copy of the %s file failed: %s", APPNAME, errorcopy)
        else:
            # Download error
            logger.error("%s download failed: %s", APPNAME, txtmsg)
