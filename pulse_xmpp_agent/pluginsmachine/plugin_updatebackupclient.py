# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2022-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

import sys
from lib import utils
from packaging.version import Version
import logging
import tempfile
import os
import socket

URBACKUP_VERSION = "2.5.25"

logger = logging.getLogger()

plugin = {"VERSION": "1.8", "NAME": "updatebackupclient", "TYPE": "machine", "OS": ["win"]}  # fmt: skip


@utils.set_logging_level
def action(xmppobject, action, sessionid, data, message, dataerreur):

    if not sys.platform.startswith("win"):
        return
    try:
        # Do not proceed if backup_enabled is not set to 1
        if hasattr(xmppobject.config, "backup_enabled"):
            if bool(int(xmppobject.config.backup_enabled)):
                # Update if version is lower
                installed_version = checkurbackupversion()
                if Version(installed_version) < Version(URBACKUP_VERSION):
                    updatebackupclient(xmppobject)
                    backupclientsettings(xmppobject)
    except Exception:
        logger.exception("UrBackup client update failed")


def checkurbackupversion():
    if sys.platform.startswith("win"):
        cmd = 'reg query hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\UrBackup /s | Find "DisplayVersion"'
        result = utils.simplecommand(cmd)
        if result["code"] == 0:
            urbackupversion = result["result"][0].strip().split()[-1]
        else:
            # urbackup is not installed. We will force installation by returning
            # version 0.1
            urbackupversion = "0.1"
    return urbackupversion


def updatebackupclient(xmppobject):
    logger.info("Updating UrBackup client to version %s", URBACKUP_VERSION)

    windows_tempdir = os.path.join("c:\\", "Windows", "Temp")
    install_tempdir = tempfile.mkdtemp(dir=windows_tempdir)

    if sys.platform.startswith("win"):
        filename = "UrBackup_Client_%s.exe" % URBACKUP_VERSION
        dl_url = "%s/downloads/win/downloads/%s" % (
            xmppobject.config.update_server,
            filename,
        )
        logger.debug("Downloading UrBackup client installer %s", dl_url)
        result, txtmsg = utils.downloadfile(
            dl_url, os.path.join(install_tempdir, filename)
        ).downloadurl()
        if result:
            # Download success
            current_dir = os.getcwd()
            os.chdir(install_tempdir)
            install_options = "/S"

            # Run installer
            cmd = "%s %s" % (filename, install_options)
            cmd_result = utils.simplecommand(cmd)
            if cmd_result["code"] == 0:
                logger.info("UrBackup client %s installed", URBACKUP_VERSION)
            else:
                logger.error(
                    "UrBackup client installation with %s failed: %s",
                    filename,
                    cmd_result["result"],
                )
        else:
            # Download error
            logger.error("UrBackup client installer download failed: %s", txtmsg)


def backupclientsettings(xmppobject):
    hostname = socket.gethostname()
    urbackup_dir = os.path.join("c:\\", "progra~1", "UrBackup")

    if sys.platform.startswith("win"):
        filename = os.path.join("%s" % urbackup_dir, "UrBackupClient_cmd.exe")
        if os.path.exists(filename):
            os.chdir(urbackup_dir)
            cmd = (
                '"%s" set-settings -k  internet_mode_enabled -v true --server-url "%s" --name "%s" --authkey "%s" -k internet_image_backups -v false -k internet_full_file_backups -v true'
                % (
                    filename,
                    xmppobject.config.backup_server,
                    hostname,
                    xmppobject.config.authkey,
                )
            )
            logger.debug(
                "Applying UrBackup client settings for server %s",
                xmppobject.config.backup_server,
            )
            cmd_result = utils.simplecommand(cmd)
            if cmd_result["code"] == 0:
                logger.info("UrBackup client settings applied for %s", hostname)
            else:
                logger.error(
                    "Applying UrBackup client settings failed: %s",
                    cmd_result["result"],
                )
        else:
            logger.error(
                "UrBackup client settings not applied: %s does not exist", filename
            )
