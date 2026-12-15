# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

"""
 This plugin start all plugin list in init file startupdate.ini
 This plugin launch inventory is asked
"""

from lib import utils
import logging
import os
from lib.agentconffile import directoryconffile
import configparser
import re
import sys

logger = logging.getLogger()
DEBUGPULSEPLUGIN = 25
plugin = {"VERSION": "1.6", "NAME": "startupdate", "TYPE": "machine"}  # fmt: skip


def read_conf_plugin_startupdate(objectxmpp):
    objectxmpp.liststartpluginstartupdate = []
    objectxmpp.startupdateinventory = False
    objectxmpp.startupdateinventoryforced = False
    configfilename = os.path.join(directoryconffile(), "startupdate.ini")
    if os.path.isfile(configfilename):
        # lit la configuration
        Config = configparser.ConfigParser()
        Config.read(configfilename)
        if Config.has_option("plugins", "liststartplugin"):
            liststartplugin = Config.get("plugins", "liststartplugin")
            objectxmpp.liststartpluginstartupdate = [
                x
                for x in re.split(
                    r"[;,\[\(\]\)\{\}\:\=\+\*\\\?\/\#\+\.\&\-\@\$\|\s]\s*",
                    liststartplugin,
                )
                if x.strip() != ""
            ]
        else:
            createlistpluginupdate(objectxmpp)
        if Config.has_option("plugins", "inventory"):
            objectxmpp.startupdateinventory = Config.getboolean("plugins", "inventory")
        if Config.has_option("plugins", "inventoryforced"):
            objectxmpp.startupdateinventoryforced = Config.getboolean(
                "plugins", "inventoryforced"
            )

        if (
            len(objectxmpp.liststartpluginstartupdate) == 1
            and objectxmpp.liststartpluginstartupdate[0] == "all"
        ):
            createlistpluginupdate(objectxmpp)
        elif (
            "updatesettings" not in objectxmpp.liststartpluginstartupdate
            and os.path.isfile(
                os.path.join(
                    os.path.dirname(os.path.realpath(__file__)),
                    "plugin_updatesettings.py",
                )
            )
        ):
            # Run updatesettings if not explicitly defined in liststartplugin
            objectxmpp.liststartpluginstartupdate.append("updatesettings")
        # Remove excluded plugins
        if Config.has_option("plugins", "listexcludedplugins"):
            listexcludedplugins = Config.get("plugins", "listexcludedplugins")
            objectxmpp.listexcludedpluginsstartupdate = [
                x
                for x in re.split(
                    r"[;,\[\(\]\)\{\}\:\=\+\*\\\?\/\#\+\.\&\-\@\$\|\s]\s*",
                    listexcludedplugins,
                )
                if x.strip() != ""
            ]
            # An excluded plugin may no longer exist: updatefusion stays in old configurations
            objectxmpp.liststartpluginstartupdate = [
                x
                for x in objectxmpp.liststartpluginstartupdate
                if x not in objectxmpp.listexcludedpluginsstartupdate
            ]
    else:
        createlistpluginupdate(objectxmpp)
    # Filtered last: an excluded plugin must still be in the list when it is removed
    objectxmpp.liststartpluginstartupdate = [
        x
        for x in objectxmpp.liststartpluginstartupdate
        # The start plugin already runs its own list
        if x not in getattr(objectxmpp, "liststartplugin", [])
        and runs_on_this_system(x)
    ]


def runs_on_this_system(nameplugin):
    """False when the plugin descriptor lists systems ("OS") and this one is not among them."""
    pluginfile = os.path.join(
        os.path.dirname(os.path.realpath(__file__)), "plugin_%s.py" % nameplugin
    )
    if not os.path.isfile(pluginfile):
        return True
    systems = getattr(utils.loadModule(pluginfile), "plugin", {}).get("OS")
    return not systems or sys.platform.startswith(tuple(systems))


def createlistpluginupdate(objectxmpp):
    plugin_path = os.path.dirname(os.path.realpath(__file__))
    objectxmpp.liststartpluginstartupdate = [
        x[7:-3]
        for x in os.listdir(plugin_path)
        if x.startswith("plugin_update") and not x.endswith(".pyc")
    ]
    objectxmpp.liststartpluginstartupdate.remove("updateagent")


@utils.set_logging_level
def action(objectxmpp, action, sessionid, data, message, dataerreur):
    objectxmpp.inventoryBool = False
    compteurcallplugin = getattr(objectxmpp, "num_call%s" % action)
    if compteurcallplugin == 0:
        read_conf_plugin_startupdate(objectxmpp)
    update = {
        "action": "",
        "sessionid": sessionid,
        "ret": 0,
        "base64": False,
        "data": {},
    }
    dataerreur = update.copy()
    msg = {
        "from": objectxmpp.boundjid.bare,
        "to": objectxmpp.boundjid.bare,
        "type": "chat",
    }
    for nameplugin in objectxmpp.liststartpluginstartupdate:
        update["action"] = nameplugin
        dataerreur["action"] = "result" + update["action"]
        dataerreur["data"] = {"msg": "error plugin: " + update["action"]}
        utils.call_plugin(
            update["action"],
            objectxmpp,
            update["action"],
            update["sessionid"],
            update["data"],
            msg,
            dataerreur,
        )
    # ## appelle
    if objectxmpp.startupdateinventory:
        # call inventory from machine.
        pam = {"forced": "noforced", "sessionid": sessionid}
        if objectxmpp.startupdateinventoryforced:
            pam["forced"] = "forced"
        logger.debug("Inventory requested at startup (%s)", pam["forced"])
        objectxmpp.handleinventory(**pam)
