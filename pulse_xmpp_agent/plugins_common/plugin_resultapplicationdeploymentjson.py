# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

import logging
from lib.utils import set_logging_level

logger = logging.getLogger()
DEBUGPULSEPLUGIN = 25
plugin = {"VERSION": "1.307", "NAME": "resultapplicationdeploymentjson", "TYPE": "all"}  # fmt: skip


@set_logging_level
def action(objectxmpp, action, sessionid, data, message, dataerreur):
    if objectxmpp.session.isexist(sessionid):
        logger.debug(
            "Deployment session %s closed on request of %s", sessionid, message["from"]
        )
        objectxmpp.session.clearnoevent(sessionid)
