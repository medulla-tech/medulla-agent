# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2020-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

import sys
import os
import re
from packaging.version import Version
import logging
from lib import utils
from lib.agentconffile import (
    medullaPath,
)

RDPVERSION = "0.3"

logger = logging.getLogger()
plugin = {"VERSION": "1.9", "NAME": "updaterdp", "TYPE": "machine", "OS": ["win", "linux"]}  # fmt: skip


@utils.set_logging_level
def action(xmppobject, action, sessionid, data, message, dataerreur):

    if sys.platform.startswith("linux"):
        updatexrdp()
        return
    if not sys.platform.startswith("win"):
        return
    try:
        # Update if version is lower
        installed_version = checkrdpversion()
        if Version(installed_version) < Version(RDPVERSION):
            updaterdp(xmppobject, installed_version)
        # Ensure Publisher exists (was never set due to previous bug)
        cmd = 'reg query "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla RDP" /v "Publisher"'
        result = utils.simplecommand(cmd)
        if result["code"] != 0:
            utils.simplecommand(
                'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla RDP" '
                '/v "Publisher" /t REG_SZ /d "Medulla" /f'
            )
            logger.debug("Publisher added to the Medulla RDP registry key")
        # Delete firewall rule if exists (in case it was created by a previous version of the plugin)
        utils.simplecommand(
            'netsh advfirewall firewall delete rule name="Remote Desktop for Medulla RDP"'
        )
    except Exception:
        logger.exception("Medulla RDP configuration update failed")


def updatexrdp():
    """Sets on installed Linux machines the xrdp settings the installer now applies."""
    xrdpconf = "/etc/xrdp/xrdp.ini"
    if not os.path.isfile(xrdpconf):
        return
    try:
        xrdpchanged = setinivalue(xrdpconf, "Globals", "security_layer", ["negotiate"])
        if xrdpchanged:
            logger.info("xrdp security layer set to negotiate")
        # A session left disconnected would otherwise stay open and lock the local login
        sesmanconf = "/etc/xrdp/sesman.ini"
        killchanged = setinivalue(
            sesmanconf, "Sessions", "KillDisconnected", ["true", "1", "yes"]
        )
        limitchanged = setinivalue(
            sesmanconf, "Sessions", "DisconnectedTimeLimit", ["300"]
        )
        sesmanchanged = killchanged or limitchanged
        if sesmanchanged:
            logger.info("xrdp disconnected sessions set to be closed after 5 minutes")
        # TLS needs xrdp to read its key, owned by the ssl-cert group on Debian
        xrdpgroups = utils.simplecommand("id -nG xrdp")
        if (
            utils.simplecommand("getent group ssl-cert")["code"] == 0
            and xrdpgroups["code"] == 0
            and "ssl-cert" not in " ".join(xrdpgroups["result"]).split()
        ):
            if utils.simplecommand("usermod -a -G ssl-cert xrdp")["code"] == 0:
                logger.info("xrdp user added to the ssl-cert group")
                xrdpchanged = True
        # Restarting these services closes the open RDP sessions: only done after a change
        if sesmanchanged:
            utils.simplecommand("systemctl try-restart xrdp-sesman")
            logger.info("xrdp-sesman restarted to apply its new configuration")
        if xrdpchanged:
            utils.simplecommand("systemctl try-restart xrdp")
            logger.info("xrdp restarted to apply its new configuration")
    except Exception:
        logger.exception("xrdp configuration update failed")


def setinivalue(inifile, section, key, values):
    """Sets key to values[0] in a section of an ini file unless it already holds one of values.

    Only the line of the key is rewritten: the file keeps its comments.
    Returns True if the file was modified.
    """
    if not os.path.isfile(inifile):
        return False
    with open(inifile, encoding="utf-8") as conffile:
        lines = conffile.readlines()
    changed = False
    current = ""
    sectionline = None
    found = False
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            current = stripped[1:-1].strip().lower()
            if current == section.lower() and sectionline is None:
                sectionline = index
        elif current == section.lower() and re.match(
            r"%s\s*=" % re.escape(key), stripped, re.IGNORECASE
        ):
            found = True
            if stripped.split("=", 1)[1].strip().lower() not in values:
                lines[index] = "%s=%s\n" % (key, values[0])
                changed = True
    if not found and sectionline is not None:
        lines.insert(sectionline + 1, "%s=%s\n" % (key, values[0]))
        changed = True
    if changed:
        with open(inifile, "w", encoding="utf-8") as conffile:
            conffile.writelines(lines)
    return changed


def checkrdpversion():
    if sys.platform.startswith("win"):
        cmd = 'reg query "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla RDP" /s | Find "DisplayVersion"'
        result = utils.simplecommand(cmd)
        if result["code"] == 0:
            rdpversion = result["result"][0].strip().split()[-1]
        else:
            # The rdp configuration is not installed. We will force installation by returning
            # version 0.0
            rdpversion = "0.0"

        cmd = 'reg query "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla RDP" /v "DisplayIcon"'
        result = utils.simplecommand(cmd)

        if result["code"] != 0:
            cmd = (
                f'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla RDP" '
                f'/v "DisplayIcon" /t REG_SZ /d "{os.path.join(medullaPath(), "bin", "install.ico")}" /f'
            )
            utils.simplecommand(cmd)
    return rdpversion


def updaterdpversion(version):
    if sys.platform.startswith("win"):
        cmd = (
            'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla RDP" '
            '/v "DisplayVersion" /t REG_SZ  /d "%s" /f' % RDPVERSION
        )
        result = utils.simplecommand(cmd)

        cmdDisplay = (
            'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla RDP" '
            '/v "DisplayName" /t REG_SZ  /d "Medulla RDP" /f'
        )
        utils.simplecommand(cmdDisplay)

        cmdEditor = (
            'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla RDP" '
            '/v "Publisher" /t REG_SZ  /d "Medulla" /f'
        )
        utils.simplecommand(cmdEditor)
        if result["code"] == 0:
            logger.info("Medulla RDP configuration updated to version %s", RDPVERSION)


def updaterdp(xmppobject, installed_version):
    logger.info("Updating the Medulla RDP configuration")
    if sys.platform.startswith("win"):
        cmd = (
            'REG ADD "hklm\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server" '
            '/v "fDenyTSConnections" /t REG_DWORD  /d "0x00000000" /f'
        )

        utils.simplecommand(cmd)

        cmd = (
            'REG ADD "hklm\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server" '
            '/v "fSingleSessionPerUser" /t REG_DWORD  /d "0x00000000" /f'
        )
        utils.simplecommand(cmd)

        cmd = (
            'REG ADD "hklm\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp" '
            '/v "UserAuthentication" /t REG_DWORD  /d "0x00000000" /f'
        )
        utils.simplecommand(cmd)

        cmd = (
            'REG ADD "hklm\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp" '
            '/v "SecurityLayer" /t REG_DWORD  /d "0x00000000" /f'
        )
        utils.simplecommand(cmd)

        updaterdpversion(RDPVERSION)
