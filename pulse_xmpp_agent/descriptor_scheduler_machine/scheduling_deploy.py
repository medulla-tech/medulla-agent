# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

"""
this plugin charge tous les deploy scheduler, et envoi une demand d'execution a master
"""
import json
import logging
import sys
import traceback

logger = logging.getLogger()

plugin = {"VERSION": "1.4", "NAME": "scheduling_deploy", "TYPE": "machine", "SCHEDULED": True}  # fmt: skip

# nb  -1 infinie
SCHEDULE = {"schedule": "*/15 * * * *", "nb": -1}


def schedule_main(objectxmpp):
    try:
        data = objectxmpp.Deploybasesched.get_all()

        for key, value in data.items():
            try:
                if value is not None and value.strip() != "":
                    obj = json.loads(value)
                    obj["data"]["fromaction"] = obj["action"]
                    obj["action"] = "machineexecutionscheduler"
                    obj["data"].pop("descriptor", None)
                    obj["data"].pop("packagefile", None)
                    objectxmpp.send_message(
                        mto=obj["data"]["jidmaster"],
                        mbody=json.dumps(obj),
                        mtype="chat",
                    )
                else:
                    logger.error(
                        "Deferred deployment %s has no stored data, it cannot be resumed",
                        key,
                    )
            except Exception:
                logger.exception(
                    "Failed to ask the master to resume deferred deployment %s", key
                )

    except Exception:
        logger.exception("Failed to read the deferred deployments of this machine")
    finally:
        objectxmpp.Deploybasesched.close()
