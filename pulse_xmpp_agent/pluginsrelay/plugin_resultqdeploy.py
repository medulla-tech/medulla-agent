# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2020-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

import logging
import traceback

logger = logging.getLogger()

DEBUGPULSEPLUGIN = 25
plugin = {"VERSION": "1.1", "NAME": "resultqdeploy", "TYPE": "relayserver"}  # fmt: skip


def action(objectxmpp, action, sessionid, data, message, dataerreur):
    # plugin recuperation des slots sur error
    strjidagent = str(objectxmpp.boundjid.bare)
    try:
        objectxmpp.mutex.acquire(1)
        try:
            try:
                del objectxmpp.concurrentquickdeployments[sessionid]
            except KeyError:
                logger.debug(
                    "Quick deployment %s ended in error but held no slot", sessionid
                )
            objectxmpp.xmpplog(
                "Acknowledging deployment message\nFreeing quick deployment resource %s on error\n"
                "Resource status: %s/%s"
                % (
                    sessionid,
                    len(objectxmpp.concurrentquickdeployments),
                    objectxmpp.config.nbconcurrentquickdeployments,
                ),
                type="deploy",
                sessionname=sessionid,
                priority=-1,
                action="xmpplog",
                who=strjidagent,
                module="Deployment | Qdeploy | Notify",
                date=None,
                fromuser="",
            )
        except KeyError:
            logger.exception(
                "Failed to free the slot of quick deployment %s", sessionid
            )
            pass
    finally:
        objectxmpp.mutex.release()
