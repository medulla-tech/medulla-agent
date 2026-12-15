# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

import sys
from lib import utils
from packaging.version import Version
import logging
import platform
import tempfile
import os
import re
import shutil
import time

GLPIAGENTVERSION = "1.22"
logger = logging.getLogger()

plugin = {"VERSION": "1.12", "NAME": "updateglpiagent", "TYPE": "machine"}  # fmt: skip


@utils.set_logging_level
def action(xmppobject, action, sessionid, data, message, dataerreur):
    try:
        installed_version = checkGlpiAgentVersion()
        if installed_version is None:
            logger.debug(
                "GLPI Agent version cannot be read on %s, update skipped",
                sys.platform,
            )
            return
        if check_if_binary_ok() and Version(installed_version) >= Version(
            GLPIAGENTVERSION
        ):
            logger.debug(
                "GLPI Agent %s already installed, nothing to do", installed_version
            )
        elif sys.platform.startswith("win"):
            # Update if the binary is missing or the version is lower
            updateGlpiAgent(xmppobject)
        elif installed_version == "0.0":
            logger.warning(
                "GLPI Agent is not installed, its installation is not handled on this system"
            )
        else:
            logger.warning(
                "GLPI Agent %s is older than the expected %s, its update is not handled on this system",
                installed_version,
                GLPIAGENTVERSION,
            )
    except Exception:
        logger.exception("GLPI Agent version check or update failed")
        pass


def glpiAgentBinary():
    """
    Path of glpi-agent on Linux and macOS, None when it is not installed.
    Same locations as the inventory plugin.
    """
    if sys.platform.startswith("darwin"):
        known_locations = ["/Applications/GLPI-Agent/bin/glpi-agent"]
    else:
        found = shutil.which("glpi-agent")
        if found:
            return found
        known_locations = [
            "/usr/bin/glpi-agent",
            "/usr/local/bin/glpi-agent",
            "/bin/glpi-agent",
            "/snap/bin/glpi-agent",
        ]
    for path in known_locations:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def parseGlpiAgentVersion(lines):
    """Numeric version from the output of glpi-agent --version, None when it is not there."""
    for line in lines:
        found = re.search(r"GLPI Agent \((\d+(?:\.\d+)*)", line)
        if found:
            return found.group(1)
    return None


def checkGlpiAgentVersion():
    """
    Installed GLPI Agent version, "0.0" when it is not installed, None when it cannot be read.
    The uninstall key changes with every GLPI Agent version: the entry is found by its name.
    """
    if not sys.platform.startswith("win"):
        binary = glpiAgentBinary()
        if binary is None:
            return "0.0"
        return parseGlpiAgentVersion(
            utils.simplecommand('"%s" --version' % binary)["result"]
        )
    import winreg

    uninstall = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"
    versions = []
    for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
        try:
            root = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, uninstall, 0, winreg.KEY_READ | view
            )
        except OSError:
            continue
        with root:
            for index in range(winreg.QueryInfoKey(root)[0]):
                try:
                    with winreg.OpenKey(root, winreg.EnumKey(root, index)) as entry:
                        name = winreg.QueryValueEx(entry, "DisplayName")[0]
                        if str(name).startswith("GLPI Agent"):
                            versions.append(
                                str(winreg.QueryValueEx(entry, "DisplayVersion")[0])
                            )
                except OSError:
                    continue
    if not versions:
        return "0.0"
    return max(versions, key=Version)


def check_if_binary_ok():
    """False when GLPI Agent is registered as installed but its inventory binary is missing."""
    if sys.platform.startswith("win"):
        glpiAgentdir_path = os.path.join("c:\\", "progra~1", "GLPI-Agent")
        glpiAgent_bin_path = os.path.join(glpiAgentdir_path, "glpi-agent.bat")

        if not os.path.isfile(glpiAgent_bin_path):
            logger.warning(
                "GLPI Agent binary %s is missing, forcing its reinstallation",
                glpiAgent_bin_path,
            )
            return False
    return True

def callInventoryPlugin(xmppobject, sessionid):
    """
    Calls the inventory plugin to perform an inventory action.

    Args:
        xmppobject: The XMPP object representing the connection.
        sessionid: The session ID for the inventory action.
    """
    msg = {"from": xmppobject.boundjid.bare, "to": xmppobject.boundjid.bare, "type": "chat"}
    dataerreur = {"action": "resultinventory", "data": {}}
    dataerreur["data"]["msg"] = "ERROR : inventory"
    dataerreur["sessionid"] = sessionid
    dataerreur["ret"] = 255
    dataerreur["base64"] = False
    utils.call_plugin(
        "inventory",
        xmppobject,
        "inventory",
        sessionid,
        {"forced": "forced"},
        msg,
        dataerreur,
    )
    xmppobject.xmpplog(
        f"Sent Inventory from agent {xmppobject.boundjid.bare}",
        type="noset",
        sessionname=sessionid,
        priority=0,
        action="xmpplog",
        who=xmppobject.boundjid.bare,
        how="Planned",
        why="",
        module="Inventory | Inventory reception | Planned",
        fromuser="",
        touser="",
    )

def updateGlpiAgent(xmppobject):
    if sys.platform.startswith("win"):
        logger.info("Updating GLPI Agent to version %s", GLPIAGENTVERSION)

        if platform.architecture()[0] != "64bit":
            logger.error("GLPI Agent %s has no 32-bit Windows installer", GLPIAGENTVERSION)
            return

        windows_tempdir = os.path.join("c:\\", "Windows", "Temp")
        install_tempdir = tempfile.mkdtemp(dir=windows_tempdir)

        filename = "GLPI-Agent-%s-x64.msi" % GLPIAGENTVERSION
        dl_url = "%s/downloads/win/downloads/%s" % (
            xmppobject.config.update_server,
            filename,
        )
        logger.debug("Downloading GLPI Agent installer %s", dl_url)
        result, txtmsg = utils.downloadfile(
            dl_url, os.path.join(install_tempdir, filename)
        ).downloadurl()
        if result:
            # Download success
            current_dir = os.getcwd()
            os.chdir(install_tempdir)
            # Run installer
            cmd = "msiexec /i %s /quiet" % filename

            count = 0
            while True:
                cmd_result = utils.simplecommand(cmd)
                if cmd_result["code"] == 0:
                    logger.info("GLPI Agent %s installed", GLPIAGENTVERSION)
                    break
                else:
                    logger.warning(
                        "GLPI Agent installation with %s failed, retrying in 60 seconds: %s",
                        filename,
                        cmd_result["result"],
                    )
                count += 1
                if count > 10:
                    logger.error(
                        "GLPI Agent installation with %s abandoned after %s attempts",
                        filename,
                        count,
                    )
                    break
                time.sleep(60)
            if cmd_result["code"] == 0:
                # Call inventory plugin after successful installation
                sessionid = utils.getRandomName(6, "inventory")
                callInventoryPlugin(xmppobject, sessionid)
        else:
            # Download error
            logger.error("GLPI Agent installer download failed: %s", txtmsg)
