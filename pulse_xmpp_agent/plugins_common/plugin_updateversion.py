# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

import sys
import os
import logging
from lib import utils

logger = logging.getLogger()

DEBUGPULSEPLUGIN = 25
plugin = {"VERSION": "1.2", "NAME": "updateversion", "TYPE": "all"}  # fmt: skip


@utils.set_logging_level
def action(objectxmpp, action, sessionid, data, message, dataerreur):
    if objectxmpp.config.agenttype in ["machine"]:
        if sys.platform.startswith("win"):
            # injection version clef de registre
            pathversion = os.path.join(objectxmpp.pathagent, "agentversion")
            if os.path.isfile(pathversion):
                version = (
                    utils.file_get_contents(pathversion)
                    .replace("\n", "")
                    .replace("\r", "")
                    .strip()
                )
                if len(version) < 20:
                    logger.debug(
                        "Writing agent version %s to the Windows registry (Medulla Agent uninstall key, DisplayVersion)",
                        version,
                    )
                    import winreg

                    key = winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE,
                        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Medulla Agent\\",
                        0,
                        winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY,
                    )
                    winreg.SetValueEx(
                        key, "DisplayVersion", 0, winreg.REG_SZ, version
                    )
                    winreg.CloseKey(key)
