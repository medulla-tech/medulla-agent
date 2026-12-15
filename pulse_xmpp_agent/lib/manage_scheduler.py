#!/usr/bin/env python3
# -*- coding: utf-8; -*-
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

import sys
import os
import os.path

import traceback
import logging
import time
from datetime import datetime
import croniter
import json
from random import randint


# from lib.utils import

logger = logging.getLogger()


class manage_scheduler:
    # Heartbeat time, kept across session restarts
    lastbeat = time.time()

    """
    This class manages events and it executes the scheduler plugins that are contained in
     The / descriptor_scheduler_relay or descriptor_scheduler_machine
     Scheduled plugins are files prefixed by scheduling_

     These files must have a function schedule_main
     Def schedule_main (objectxmpp):
         Contained function

     These files also need to have a dict with its crontab descriptor.
     # Nb -1 infinite
     SCHEDULE = {"schedule": "* / 1 * * * *", "nb": -1}
     Nb makes it possible to limit the operation a n times.
    """

    def __init__(self, objectxmpp):
        try:
            self.objectxmpp = objectxmpp
            objectxmpp.config.listcrontabforpluginscheduled = (
                objectxmpp.config.listcrontabforpluginscheduled.replace(os.linesep, "")
                .replace("'", '"')
                .strip('"')
            )
            try:
                objcromtabconf = json.loads(
                    objectxmpp.config.listcrontabforpluginscheduled
                )
            except Exception as e:
                logging.getLogger().error(
                    "Invalid JSON in parameter listcrontabforpluginscheduled of the manage_scheduler configuration: %s",
                    e,
                )
        except AttributeError as e:
            logging.getLogger().debug(
                "No listcrontabforpluginscheduled parameter, scheduled plugins keep their own schedule"
            )
            objcromtabconf = {}

        self.taches = []

        self.now = datetime.now()

        # addition path to sys
        if self.objectxmpp.config.agenttype in ["relayserver"]:
            descriptor_scheduler = os.path.join(
                os.path.dirname(os.path.realpath(__file__)),
                "..",
                "descriptor_scheduler_relay",
            )
        elif self.objectxmpp.config.agenttype in ["machine"]:
            descriptor_scheduler = os.path.join(
                os.path.dirname(os.path.realpath(__file__)),
                "..",
                "descriptor_scheduler_machine",
            )
        self.directoryschedule = os.path.abspath(descriptor_scheduler)
        # print "directory to descriptor scheduler (%s :
        # %s)"%(self.objectxmpp.config.agenttype, self.directoryschedule )
        sys.path.append(self.directoryschedule)

        # creation repertoire si non exist
        if not os.path.exists(self.directoryschedule):
            os.makedirs(self.directoryschedule, 0o700)
        namefile = os.path.join(self.directoryschedule, "__init__.py")
        if not os.path.exists(namefile):
            with open(namefile, "w") as fichier:
                fichier.write("###WARNING : never delete this file")
        excluded = getattr(self.objectxmpp.config, "excludedscheduledplugins", [])
        if not getattr(self.objectxmpp.config, "scheduling_plugin_action", True):
            logging.getLogger().info(
                "All scheduled plugins are disabled by configuration, none will run"
            )
        for x in os.listdir(self.directoryschedule):
            if x.endswith(".pyc") or not x.startswith("scheduling"):
                continue
            # recupere SCHEDULERDATA
            name = x[11:-3]
            try:
                datascheduler = self.litschedule(name)
                datascheduler["nameplugin"] = name
                datascheduler["schedule"] = self.replacecrontabdescriptor(
                    datascheduler["schedule"]
                )
                for i in objcromtabconf:
                    if i["nameplugin"] == name:
                        i["schedule"] = self.replacecrontabdescriptor(i["schedule"])
                        datascheduler = i
                        if (
                            "persistence" in datascheduler
                            and datascheduler["persistence"]
                        ):
                            # recupere crontab si existe.
                            namefilecrontabpresistence = os.path.join(
                                self.directoryschedule,
                                f'{i["nameplugin"]}.crontab',
                            )
                            if not os.path.exists(namefilecrontabpresistence):
                                fichier = open(namefilecrontabpresistence, "w")
                                fichier.write(i["schedule"])
                            else:
                                fichier = open(namefilecrontabpresistence, "r")
                                datascheduler["schedule"] = fichier.read()
                            fichier.close()
                if name in excluded:
                    logging.getLogger().info(
                        "Scheduled plugin %s is excluded by configuration, it will not run",
                        name,
                    )
                else:
                    logging.getLogger().debug(
                        "Scheduled plugin %s loaded, schedule %s",
                        datascheduler["nameplugin"],
                        datascheduler["schedule"],
                    )
                self.add_event(name, datascheduler)
            except Exception as e:
                logging.getLogger().exception(
                    "Failed to load scheduled plugin %s", name
                )

    def replacecrontabdescriptor(self, descrip):
        rep = []
        start = [pos for pos, char in enumerate(descrip) if char == "$"]
        end = [pos + 1 for pos, char in enumerate(descrip) if char == "]"]
        if len(start) == len(end):
            # the descriptors
            mergeinfolist = list(zip(start, end))
            for x, y in mergeinfolist:
                replacedata = {}
                # print descrip[int(x+2):int(y-1)]
                l = descrip[int(x + 2) : int(y - 1)].split(",")
                if len(l) == 2 and int(l[0]) < int(l[1]):
                    searchvalue = randint(int(l[0]), int(l[1]))
                    replacedata = {
                        "descriptor": descrip[int(x) : int(y)],
                        "value": searchvalue,
                    }
                    rep.append(replacedata)
                else:
                    return ""
        for t in rep:
            descrip = descrip.replace(t["descriptor"], str(t["value"]), 1)
        return descrip

    def add_event(self, name, datascheduler):
        tabcron = datascheduler["schedule"]
        cron = croniter.croniter(tabcron, self.now)
        nextd = cron.get_next(datetime)
        nbcount = datascheduler["nb"] if "nb" in datascheduler else -1
        obj = {
            "name": name,
            "exectime": time.mktime(nextd.timetuple()),
            "tabcron": tabcron,
            "timestart": str(self.now),
            "nbcount": nbcount,
            "count": 0,
        }
        self.taches.append(obj)

    def process_on_event(self):
        self.heartbeat()
        now = datetime.now()
        secondeunix = time.mktime(now.timetuple())
        deleted = []
        for t in self.taches:
            if (secondeunix - t["exectime"]) > 0:
                # Replace exectime
                t["count"] = t["count"] + 1
                if "nbcount" in t and t["nbcount"] != -1 and t["count"] > t["nbcount"]:
                    deleted.append(t)
                    logging.getLogger().debug(
                        "Scheduled plugin %s removed after %s runs",
                        t["name"],
                        t["nbcount"],
                    )
                    continue
                cron = croniter.croniter(t["tabcron"], now)
                nextd = cron.get_next(datetime)
                t["exectime"] = time.mktime(nextd.timetuple())
                self.call_scheduling_main(t["name"], self.objectxmpp)
        for y in deleted:
            self.taches.remove(y)

    def heartbeat(self):
        """Same line every 5 minutes on every machine, whatever else the log says."""
        if time.time() - manage_scheduler.lastbeat < 300:
            return
        manage_scheduler.lastbeat = time.time()
        if self.objectxmpp.is_connected():
            logger.info(
                "Agent alive and connected to relay %s",
                ":".join(str(x) for x in self.objectxmpp.server_address),
            )
        else:
            logger.warning("Agent alive but not connected to a relay")

    def call_scheduling_main(self, name, *args, **kwargs):
        if self.objectxmpp.config.scheduling_plugin_action:
            if name not in self.objectxmpp.config.excludedscheduledplugins:
                try:
                    count = getattr(self.objectxmpp, f"num_call_scheduling_{name}")
                    count = count + 1
                except AttributeError:
                    count = 0
                setattr(self.objectxmpp, f"num_call_scheduling_{name}", count)
                mod = __import__(f"scheduling_{name}")
                mod.schedule_main(*args, **kwargs)

    def call_scheduling_mainspe(self, name, *args, **kwargs):
        mod = __import__(f"scheduling_{name}")

        return mod.schedule_main

    def litschedule(self, name):
        mod = __import__(f"scheduling_{name}")
        return mod.SCHEDULE
