# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later
# file : pulse_xmpp_agent/pluginsmachine/plugin_qdeploy.py

import base64
import json
import sys
import os
from lib import managepackage, grafcetdeploy, utils
import logging
import traceback

if sys.platform.startswith("linux") or sys.platform.startswith("darwin"):
    import grp
    import pwd
elif sys.platform.startswith("win"):
    import win32net

import tempfile

plugin = {"VERSION": "2.2", "NAME": "qdeploy", "VERSIONAGENT": "2.0.0", "TYPE": "machine"}  # fmt: skip

logger = logging.getLogger()
DEBUGPULSEPLUGIN = 25
"""
Plugin for deploying a package
"""


@utils.set_logging_level
def action(objectxmpp, action, sessionid, data, message, dataerreur):
    strjidagent = str(objectxmpp.boundjid.bare)
    if objectxmpp.config.agenttype in ["machine"]:
        # transfert terminer libere slot
        restitution_slot_QD = {
            "action": "slot_quickdeploy_count",
            "data": {"subaction": "restitution", "sessionid": sessionid},
            "sessionid": sessionid,
            "ret": 0,
        }
        objectxmpp.send_message(
            mto=message["from"], mbody=json.dumps(restitution_slot_QD), mtype="chat"
        )
        # install le package
        # creation du repertoire pour mettre le package.
        if "namepackage" in data:
            namefolder = data["namepackage"]
        elif "descriptor" in data and "path" in data["descriptor"]:
            namefolder = os.path.basename(data["descriptor"]["path"])
        elif (
            "descriptor" in data
            and "info" in data["descriptor"]
            and "packageUuid" in data["descriptor"]["info"]
        ):
            namefolder = data["descriptor"]["info"]["packageUuid"]
        elif "path" in data:
            namefolder = os.path.basename(data["path"])
        else:
            logger.error(
                "Quick deployment %s dropped: package folder name missing in the message",
                sessionid,
            )
            # to do send message de fin de deployement sur error
            return
        # creation session
        datasend = {
            "action": "applicationdeploymentjson",
            "sessionid": sessionid,
            "data": data["descriptor"],
            "ret": 0,
            "base64": False,
        }
        # Keep command-level parameters coming from msc.commands.parameters
        # so grafcet can consume them through template placeholders.
        # Compatibility: some flows still provide this field as "parameters".
        if "command_parameters" in data:
            datasend["data"]["command_parameters"] = data["command_parameters"]
        elif "parameters" in data:
            datasend["data"]["command_parameters"] = data["parameters"]
        packagedir = os.path.join(managepackage.managepackage.packagedir(), namefolder)
        # "filebase64":
        filetmp = os.path.join(tempfile.gettempdir(), "%s.gz" % namefolder)
        # ecrit file gz
        logger.debug(
            "Quick deployment %s received package %s, %s base64 characters, extracted to %s",
            sessionid,
            namefolder,
            len(data.get("filebase64", "")),
            packagedir,
        )
        objectxmpp.xmpplog(
            '<span class="log_ok">Transfer complete</span>',
            type="deploy",
            sessionname=sessionid,
            priority=-1,
            action="xmpplog",
            who=strjidagent,
            module="Deployment| Notify | Transfer",
            date=None,
            fromuser=datasend["data"]["advanced"]["login"],
        )
        with open(filetmp, "wb") as f:
            f.write(base64.b64decode(data["filebase64"]))
        if utils.extract_file(
            filetmp,
            to_directory=managepackage.managepackage.packagedir(),
            compresstype="gz",
        ):
            objectxmpp.xmpplog(
                "Package extraction successful",
                type="deploy",
                sessionname=sessionid,
                priority=-1,
                action="xmpplog",
                who=strjidagent,
                module="Deployment| Notify | Transfer",
                date=None,
                fromuser=datasend["data"]["advanced"]["login"],
            )
        else:
            logger.error(
                "Quick deployment %s aborted: archive %s of package %s could not be extracted",
                sessionid,
                filetmp,
                namefolder,
            )
            objectxmpp.xmpplog(
                '<span class="log_err">Package execution cancelled: extraction error</span>',
                type="deploy",
                sessionname=sessionid,
                priority=-1,
                action="xmpplog",
                who=strjidagent,
                module="Deployment| Notify | Transfer",
                date=None,
                fromuser=datasend["data"]["advanced"]["login"],
            )
            objectxmpp.xmpplog(
                "DEPLOYMENT TERMINATE",
                type="deploy",
                sessionname=sessionid,
                priority=-1,
                action="xmpplog",
                who=strjidagent,
                module="Deployment| Notify | ABORT",
                date=None,
                fromuser=datasend["data"]["advanced"]["login"],
            )
            return
        if os.path.exists(filetmp):
            os.remove(filetmp)

        datasend["data"]["pathpackageonmachine"] = os.path.join(
            managepackage.managepackage.packagedir(), namefolder
        )
        # on prepare sequence en fonction de l'os.
        if not cleandescriptor(datasend["data"]):
            logger.error(
                "Quick deployment %s aborted: package %s has no sequence for system %s",
                sessionid,
                namefolder,
                sys.platform,
            )
            objectxmpp.xmpplog(
                '<span class="log_err">Descriptor error: This package is not intended for the OS of the machine. %s</span>'
                % sys.platform,
                type="deploy",
                sessionname=sessionid,
                priority=-1,
                action="xmpplog",
                who=strjidagent,
                module="Deployment| Notify | BadOS",
                date=None,
                fromuser=datasend["data"]["advanced"]["login"],
            )
            objectxmpp.xmpplog(
                "DEPLOYMENT TERMINATE",
                type="deploy",
                sessionname=sessionid,
                priority=-1,
                action="xmpplog",
                who=strjidagent,
                module="Deployment | Notify | BadOS",
                date=None,
                fromuser=datasend["data"]["advanced"]["login"],
            )
            return
        objectxmpp.session.createsessiondatainfo(
            sessionid, datasession=datasend["data"], timevalid=180
        )
        if "advanced" not in datasend["data"]:
            datasend["data"]["advanced"] = {}
            datasend["data"]["advanced"]["exec"] = True
        if (
            datasend["data"]["advanced"]["exec"] is True
            or "advanced" not in datasend["data"]
        ):
            # deploy directly
            datasend["data"]["advanced"]["scheduling"] = False
            try:
                initialisesequence(datasend, objectxmpp, sessionid)
            except Exception as e:
                logger.exception(
                    "Quick deployment %s of package %s failed to start",
                    sessionid,
                    package_label(datasend["data"]),
                )
                objectxmpp.xmpplog(
                    '<span class="log_err">Error initializing grafcet %s</span>'
                    % str(e),
                    type="deploy",
                    sessionname=sessionid,
                    priority=-1,
                    action="xmpplog",
                    who=strjidagent,
                    module="Deployment | Notify",
                    date=None,
                    fromuser=datasend["data"]["advanced"]["login"],
                )
                objectxmpp.xmpplog(
                    "DEPLOYMENT TERMINATE",
                    type="deploy",
                    sessionname=sessionid,
                    priority=-1,
                    action="xmpplog",
                    who=strjidagent,
                    module="Deployment | Notify",
                    date=None,
                    fromuser=datasend["data"]["advanced"]["login"],
                )
                return
        else:
            # schedule deployment
            objectxmpp.xmpplog(
                "Package deployment paused : %s" % datasend["data"]["name"],
                type="deploy",
                sessionname=sessionid,
                priority=-1,
                action="xmpplog",
                who=strjidagent,
                how="",
                why="",
                module="Deployment | Notify",
                date=None,
                fromuser=datasend["data"]["advanced"]["login"],
                touser="",
            )
            datasend["data"]["advanced"]["scheduling"] = True
            objectxmpp.Deploybasesched.set_sesionscheduler(
                sessionid, json.dumps(datasend)
            )


def cleandescriptor(datasend):
    if sys.platform.startswith("linux"):
        try:
            del datasend["descriptor"]["win"]
        except KeyError:
            pass
        try:
            del datasend["descriptor"]["mac"]
        except KeyError:
            pass
        try:
            datasend["descriptor"]["sequence"] = datasend["descriptor"]["linux"][
                "sequence"
            ]
            del datasend["descriptor"]["linux"]
        except BaseException:
            return False

    elif sys.platform.startswith("win"):
        try:
            del datasend["descriptor"]["linux"]
        except KeyError:
            pass
        try:
            del datasend["descriptor"]["mac"]
        except KeyError:
            pass
        try:
            datasend["descriptor"]["sequence"] = datasend["descriptor"]["win"][
                "sequence"
            ]
            del datasend["descriptor"]["win"]
        except BaseException:
            return False
    elif sys.platform.startswith("darwin"):
        try:
            del datasend["descriptor"]["linux"]
        except KeyError:
            pass
        try:
            del datasend["descriptor"]["win"]
        except KeyError:
            pass
        try:
            datasend["descriptor"]["sequence"] = datasend["descriptor"]["mac"][
                "sequence"
            ]
            del datasend["descriptor"]["mac"]
        except BaseException:
            return False
    datasend["typeos"] = sys.platform
    return True


def package_label(data):
    try:
        label = data["descriptor"]["info"]["name"]
    except (KeyError, TypeError):
        label = ""
    return label or data.get("name", "")


def initialisesequence(datasend, objectxmpp, sessionid):
    strjidagent = str(objectxmpp.boundjid.bare)
    datasend["data"]["stepcurrent"] = 0  # step initial
    if not objectxmpp.session.isexist(sessionid):
        objectxmpp.session.createsessiondatainfo(
            sessionid, datasession=datasend["data"], timevalid=180
        )
    logger.info(
        "Deployment of package %s (%s) started, session %s",
        package_label(datasend["data"]),
        datasend["data"]["name"],
        sessionid,
    )
    objectxmpp.xmpplog(
        "Starting package execution : %s" % datasend["data"]["name"],
        type="deploy",
        sessionname=sessionid,
        priority=-1,
        action="xmpplog",
        who=strjidagent,
        module="Deployment| Notify | Execution | Scheduled",
        date=None,
        fromuser=datasend["data"]["advanced"]["login"],
    )

    if (
        "data" in datasend
        and "descriptor" in datasend["data"]
        and "path" in datasend["data"]
        and "info" in datasend["data"]["descriptor"]
        and "launcher" in datasend["data"]["descriptor"]["info"]
    ):
        try:
            id_package = os.path.basename(datasend["data"]["path"])
            if id_package != "":
                name = datasend["data"]["name"]
                commandlauncher = base64.b64decode(
                    datasend["data"]["descriptor"]["info"]["launcher"]
                )
                objectxmpp.infolauncherkiook.set_cmd_launch(id_package, commandlauncher)
                # addition correspondance name et idpackage.
                if name != "":
                    objectxmpp.infolauncherkiook.set_ref_package_for_name(
                        name, id_package
                    )
                    objectxmpp.xmpplog(
                        "Launcher command for kiosk [%s] - [%s] -> [%s]"
                        % (commandlauncher, name, id_package),
                        type="deploy",
                        sessionname=datasend["sessionid"],
                        priority=-1,
                        action="xmpplog",
                        who=strjidagent,
                        module="Deployment | Kiosk",
                        date=None,
                        fromuser=str(datasend["data"]["advanced"]["login"]),
                    )
                else:
                    logger.warning(
                        "Kiosk launcher of package %s not linked to a name: package name empty, session %s",
                        id_package,
                        sessionid,
                    )
            else:
                logger.warning(
                    "Kiosk launcher of package %s not registered: package path empty, session %s",
                    datasend["data"]["name"],
                    sessionid,
                )
        except BaseException:
            logger.exception(
                "Failed to register the kiosk launcher of deployment %s", sessionid
            )
    grafcetdeploy.grafcet(objectxmpp, datasend)
