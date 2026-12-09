# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

from lib import utils
import json
import traceback
import sys
import os
import logging

logger = logging.getLogger()

plugin = {"VERSION": "2.2", "NAME": "asynchromeremoteshell", "TYPE": "all"}  # fmt: skip


@utils.set_logging_level
def action(objectxmpp, action, sessionid, data, message, dataerreur):
    result = {
        "action": f"result{action}",
        "sessionid": sessionid,
        "data": {},
        "ret": 0,
        "base64": False,
    }
    try:
        logger.info(
            "Running a remote shell command requested by %s, session %s",
            message["from"],
            sessionid,
        )
        obj = utils.simplecommand(data["command"])

        result["ret"] = 0
        result["data"]["code"] = obj["code"]
        try:
            result["data"]["result"] = [
                x.decode("utf-8", "ignore").strip(os.linesep) for x in obj["result"]
            ]
        except Exception as e:
            logger.warning(
                "Remote shell output is not valid UTF-8, decoding it as latin-1: %s", e
            )
            result["data"]["result"] = [
                x.decode("latin-1").strip(os.linesep) for x in obj["result"]
            ]
        objectxmpp.send_message(
            mto=message["from"], mbody=json.dumps(result, indent=4), mtype="chat"
        )
    except Exception:
        logger.exception("Remote shell command failed")
        dataerreur["ret"] = -255
        dataerreur["data"]["msg"] = "Erreur commande\n %s" % data["cmd"]
        objectxmpp.send_message(
            mto=message["from"], mbody=json.dumps(dataerreur), mtype="chat"
        )
