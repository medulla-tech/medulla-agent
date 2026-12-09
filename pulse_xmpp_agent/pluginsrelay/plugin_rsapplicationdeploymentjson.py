# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import os
from lib import managepackage
from lib.utils import file_get_contents
import logging

logger = logging.getLogger()
plugin = { "VERSION": "2.6", "NAME": "rsapplicationdeploymentjson", "TYPE": "relayserver" }  # fmt: skip


def action(objectxmpp, action, sessionid, data, message, dataerreur):
    datasend = {
        "action": action,
        "sessionid": sessionid,
        "data": {},
        "ret": 0,
        "base64": False,
    }

    logger.debug(
        "Deployment %s asks the descriptor of dependency %s",
        sessionid,
        data["deploy"],
    )
    try:
        descriptor = managepackage.managepackage.getdescriptorpackageuuid(
            data["deploy"]
        )
    except Exception:
        logger.exception(
            "Failed to load the descriptor of dependency %s for deployment %s",
            data["deploy"],
            sessionid,
        )
        descriptor = None
    if descriptor is not None:
        datasend["action"] = "applicationdeploymentjson"
        datasend["data"] = {"descriptor": descriptor}
        datasend["data"]["path"] = os.path.join(
            managepackage.managepackage.packagedir(), data["deploy"]
        )
        datasend["data"]["packagefile"] = os.listdir(datasend["data"]["path"])
        datasend["data"]["Dtypequery"] = "TQ"
        datasend["data"]["Devent"] = "DEPLOYMENT START"
        datasend["data"]["name"] = (
            managepackage.managepackage.getnamepackagefromuuidpackage(data["deploy"])
        )

        if (
            "localisation_server" in datasend["data"]["descriptor"]["info"]
            and datasend["data"]["descriptor"]["info"]["localisation_server"] != ""
        ):
            localisation_server = datasend["data"]["descriptor"]["info"][
                "localisation_server"
            ]
        elif (
            "previous_localisation_server" in datasend["data"]["descriptor"]["info"]
            and datasend["data"]["descriptor"]["info"]["previous_localisation_server"]
            != ""
        ):
            localisation_server = datasend["data"]["descriptor"]["info"][
                "previous_localisation_server"
            ]

        hashFolder = os.path.join(
            "/var", "lib", "pulse2", "packages", "hash", localisation_server
        )

        if hasattr(objectxmpp.config, "cdn_hashing_algo"):
            hashing_algo = objectxmpp.config.cdn_hashing_algo
        else:
            hashing_algo = "SHA256"

        if os.path.exists(os.path.join(hashFolder, data["deploy"] + ".hash")):
            datasend["data"]["hash"] = {
                "global": file_get_contents(
                    os.path.join(hashFolder, data["deploy"] + ".hash")
                ),
                "type": hashing_algo,
            }

        objectxmpp.send_message(
            mto=message["from"], mbody=json.dumps(datasend), mtype="chat"
        )
    else:
        logger.error(
            "Dependency %s of deployment %s is missing on this relay",
            data["deploy"],
            sessionid,
        )
        datasend["action"] = "applicationdeploymentjson"
        datasend["data"] = {"descriptor": "error package missing"}
        datasend["data"]["deploy"] = data["deploy"]
        datasend["ret"] = 45
        objectxmpp.send_message(
            mto=message["from"], mbody=json.dumps(datasend), mtype="chat"
        )
