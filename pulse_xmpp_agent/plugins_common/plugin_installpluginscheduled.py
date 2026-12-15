# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from lib.utils import set_logging_level

import logging

logger = logging.getLogger()
DEBUGPULSEPLUGIN = 25
plugin = {"VERSION": "1.3", "NAME": "installpluginscheduled", "TYPE": "all"}  # fmt: skip


@set_logging_level
def action(objetxmpp, action, sessionid, data, message, dataerreur):
    if action == "installpluginscheduled":
        if len(data) != 0:
            namefile = os.path.join(
                objetxmpp.config.pathpluginsscheduled, data["pluginname"]
            )
            try:
                # UTF-8 whatever the system code page (cp1252 on Windows)
                with open(namefile, "w", encoding="utf-8") as fileplugin:
                    fileplugin.write(str(data["datafile"]))
            except BaseException:
                logger.exception("Scheduled plugin %s could not be written", namefile)
                return
