#!/usr/bin/env python3
# -*- coding: utf-8; -*-
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later
# file : pulse_xmpp_agent/lib/grafcetdeploy.py

import sys
import os
import platform
import os.path
import json
import datetime
import getpass
import socket
from lib.utils import (
    getMacAdressList,
    getIPAdressList,
    shellcommandtimeout,
    shutdown_command,
    reboot_command,
    isBase64,
    isBase64tostring,
    downloadfile,
    simplecommand,
    send_data_tcp,
    call_plugin_sequentially,
)
from lib.configuration import setconfigfile
import traceback
import logging
try:
    import netifaces
except ImportError:  # netifaces_plus absent (ex. Python récent sans wheel)
    from lib import netifaces_compat as netifaces
import re
from .managepackage import managepackage
from tempfile import mkstemp
import zipfile
import base64
import time
import copy
import shlex
import psutil
from lib import winsession
from lib.winsession import SessionCommand
from .agentconffile import pulseTempDir

if sys.platform.startswith("win"):
    from lib.registerwindows import constantregisterwindows

logger = logging.getLogger()


class grafcet:
    def __init__(self, objectxmpp, datasend):
        # verify exist directory packagedir
        if not os.path.isdir(managepackage.packagedir()):
            os.makedirs(managepackage.packagedir())
        if sys.platform.startswith("win"):
            # Droits du dossier des paquets : écriture réservée à pulseuser
            from lib.winacl import secure_packages_dir

            secure_packages_dir(managepackage.packagedir())
        self.datasend = datasend
        self.parameterdynamic = {}
        self.advanced_param_deploy = {}
        self.descriptorsection = {"action_section_install": -1}
        self.objectxmpp = objectxmpp
        self.userconecter = None
        self.userstatus = None
        self.userid = None
        self.userconectdate = None
        self.usersessionenv = None
        self.data = self.datasend["data"]
        self.sessionid = self.datasend["sessionid"]
        self.__clean_protected()
        self.sequence = self.data["descriptor"]["sequence"]
        self.__initialise_user_connected__()
        self.dynamic_param_deploy = {}

        # Dynamic parameters sent from msc.commands.parameters (master side).
        raw_command_parameters = self.data.get("command_parameters")

        # Compatibility fallbacks for older/alternate payload shapes.
        if raw_command_parameters in (None, "", {}):
            raw_command_parameters = self.datasend.get("command_parameters")
        if raw_command_parameters in (None, "", {}):
            raw_command_parameters = self.data.get("parameters")
        if raw_command_parameters in (None, "", {}):
            raw_command_parameters = self.datasend.get("parameters")

        if isinstance(raw_command_parameters, dict):
            self.dynamic_param_deploy = copy.deepcopy(raw_command_parameters)
        elif isinstance(raw_command_parameters, str) and raw_command_parameters.strip():
            try:
                parsed = json.loads(raw_command_parameters)
                if isinstance(parsed, dict):
                    self.dynamic_param_deploy = parsed
                else:
                    self.dynamic_param_deploy = {"payload": parsed}
            except Exception:
                self.dynamic_param_deploy = {"payload": raw_command_parameters}

        if (
            "advanced" in self.data
            and "paramdeploy" in self.data["advanced"]
            and isinstance(self.data["advanced"]["paramdeploy"], dict)
        ):
            self.advanced_param_deploy = copy.deepcopy(self.data["advanced"]["paramdeploy"])
            # there are  dynamic parameters.
            for k, v in list(self.data["advanced"]["paramdeploy"].items()):
                self.parameterdynamic[k] = v
        if "repriseok" in self.data and self.data["repriseok"] != "":
            self.objectxmpp.xmpplog(
                self.data["repriseok"],
                type="deploy",
                sessionname=self.sessionid,
                priority=self.data["stepcurrent"],
                action="xmpplog",
                who=self.objectxmpp.boundjid.bare,
                how="",
                why="",
                module="Deployment | Error | Terminate | Notify",
                date=None,
                fromuser=self.userconecter,
                touser="",
            )
        if "repriseerror" in self.data:
            self.objectxmpp.xmpplog(
                self.data["repriseerror"],
                type="deploy",
                sessionname=self.sessionid,
                priority=self.data["stepcurrent"],
                action="xmpplog",
                who=self.objectxmpp.boundjid.bare,
                how="",
                why="",
                module="Deployment | Error | Terminate | Notify",
                date=None,
                fromuser=self.userconecter,
                touser="",
            )
            self.__terminate_remote_deploy()
            return
        if "stepcurrent" not in self.data:
            return
        try:
            # search section in sequence
            self.find_step_type()
            # attribute step curent in function section
            if int(self.data["stepcurrent"]) == 0:
                if not self.__enter_section__():
                    return
            self.workingstep = self.sequence[self.data["stepcurrent"]]
            self.__execstep__()  # call action workingstep
        except BaseException as e:
            logger.exception(
                "Deployment of package %s stopped by an unexpected error at step %s, session %s",
                self.__package_label__(),
                self.data.get("stepcurrent"),
                self.sessionid,
            )
            self.datasend["ret"] = 255

            if "jidmaster" in self.datasend["data"]:
                # retourne resultat error to master for end session on master.
                self.objectxmpp.send_message(
                    mto=self.datasend["data"]["jidmaster"],
                    mbody=json.dumps(self.datasend),
                    mtype="chat",
                )
            self.objectxmpp.session.clearnoevent(self.sessionid)
            msg_user = [
                '<span class="log_err">Error initializing grafcet</span>',
                f'<span class="log_err">{str(e)}</span>',
            ]
            self.__affiche_message(msg_user, module="Deployment | Error | Execution")
            self.terminate(-1, True, "end error initialisation deploy")

    def __terminate_remote_deploy(self):
        self.sequence = self.data["descriptor"]["sequence"]
        self.workingstep = self.sequence[self.data["stepcurrent"]]
        self.terminate(-1, False, f'end error re {self.workingstep["step"]}')
        self.__affiche_message(
            "[%s] - [%s]: Error relaunch"
            " of deployment after shutdown "
            % (self.data["name"], self.workingstep["step"]),
            module="Deployment | Execution | Error",
        )

    def __affiche_message(self, msg, module="Deployment | Execution | Notification"):
        if type(msg) != list:
            msg = [msg]
        if msg:
            try:
                self.workingstep["step"]
                wkset = self.workingstep["step"]
            except:
                wkset = -1
            for messagetxtlog in msg:
                self.objectxmpp.xmpplog(
                    messagetxtlog,
                    type="deploy",
                    sessionname=self.sessionid,
                    priority=wkset,
                    action="xmpplog",
                    who=self.objectxmpp.boundjid.bare,
                    how="",
                    why=self.data["name"],
                    module="Deployment | notification | Execution",
                    date=None,
                    fromuser=self.data["login"],
                    touser="",
                )

    def __initialise_user_connected__(self):
        """
        cette function search si 1 utilisateur est connected.
        """
        # call function pour avoir connected user
        # implementer en 1er version uniquement pour windows

        if sys.platform.startswith(self.USER_SESSION_PLATFORMS):
            self.__initialise_user_session__()
            return
        if not sys.platform.startswith("win"):
            return
        try:
            self.userstatus = None
            self.userconectdate = None
            self.userconecter = None
            # Session interactive active via l'API WTS : l'analyse du texte de
            # "query user" se décale quand la session est déconnectée (pas de
            # nom de session) et donnait un identifiant de session invalide.
            session_id, user = winsession.active_session_user()
            if session_id is not None:
                self.userconecter = user
                self.userid = session_id
                self.userstatus = "Active"
                msg_user = f'[{self.data["name"]}]-[{self.data["stepcurrent"]}]: Currently connected user {self.userconecter} in active session {self.userid}'
            else:
                msg_user = f'[{self.data["name"]}]-[{self.data["stepcurrent"]}]: No active user session (the user is logged off or disconnected)'
            self.__affiche_message(msg_user, module="Deployment | Execution")
        except:
            logger.exception(
                "Failed to find the connected user for deployment %s", self.sessionid
            )
            self.userconecter = None
            self.userstatus = None
            self.userid = None
            self.userconectdate = None

    USER_WINDOW_ACTIONS = (
        "action_notification",
        "action_question",
        "action_loop_question",
    )

    USER_SESSION_PLATFORMS = ("linux", "darwin")

    def __initialise_user_session__(self):
        """
        Search the user of the active graphical session, only for a
        deployment holding a step which shows a notification to the user.
        """
        self.userconecter = None
        self.userid = None
        self.usersessionenv = None
        try:
            if not any(
                stepseq.get("action") in self.USER_WINDOW_ACTIONS
                for stepseq in self.sequence
            ):
                return
            kiosk = __import__("scheduling_launch_kiosk")
            session_type = None
            if sys.platform.startswith("linux"):
                session = kiosk.get_linux_graphical_session()
                env = kiosk.get_user_graphical_env(session["uid"]) if session else {}
                if session and "DISPLAY" in env:
                    self.userconecter = session["user"]
                    self.userid = session["uid"]
                    self.usersessionenv = env
                    session_type = session["type"]
            elif sys.platform.startswith("darwin"):
                user = kiosk.get_macos_console_user()
                uid = kiosk._uid_of(user) if user else None
                if uid:
                    self.userconecter = user
                    self.userid = uid
                    session_type = "aqua"
            if self.userconecter is not None:
                msg_user = f'[{self.data["name"]}]-[{self.data["stepcurrent"]}]: Currently connected user {self.userconecter} graphical session [{session_type}]'
            else:
                msg_user = f'[{self.data["name"]}]-[{self.data["stepcurrent"]}]: No user connected to a graphical session'
            self.__affiche_message(msg_user, module="Deployment | Execution")
        except Exception:
            logger.exception(
                "Failed to find the graphical session of the user for deployment %s",
                self.sessionid,
            )
            self.userconecter = None
            self.userid = None
            self.usersessionenv = None

    def __notification_script__(self):
        """
        Notification window delivered with the agent, on every system.
        """
        return os.path.join(
            os.path.dirname(os.path.dirname(os.path.realpath(__file__))),
            "script",
            "medulla_notification.py",
        )

    def __user_session_launcher__(self):
        """
        Start of the command running a program in the graphical session of
        the connected user, one form per system.
        """
        if sys.platform.startswith("linux"):
            env = dict(self.usersessionenv, QT_QPA_PLATFORM="xcb")
            return ["runuser", "-u", self.userconecter, "--", "env"] + [
                "%s=%s" % (k, v) for k, v in env.items()
            ]
        if sys.platform.startswith("darwin"):
            return ["launchctl", "asuser", str(self.userid), "sudo", "-u", self.userconecter]
        raise NotImplementedError("user session launcher on %s" % sys.platform)

    def __log_user_notification__(self):
        """Says whether the step notification is shown: without a user session nobody sees it."""
        if self.userconecter is None:
            logger.info(
                "Deployment %s step %s notification not shown, no user session is open",
                self.sessionid,
                self.workingstep["step"],
            )
        else:
            logger.debug(
                "Deployment %s step %s shows a notification in the user session",
                self.sessionid,
                self.workingstep["step"],
            )

    def __user_session_notification_command__(self, options):
        """
        Command showing the notification window in the graphical session of
        the connected user, empty when it cannot be shown.
        """
        if self.userconecter is None:
            return ""
        script = self.__notification_script__()
        if not os.path.isfile(script):
            self.__affiche_message(
                """[%s]-[%s]: notification script missing %s"""
                % (self.data["name"], self.workingstep["step"], script),
                module="Deployment | Execution | Notification",
            )
            return ""
        return shlex.join(
            self.__user_session_launcher__()
            + [sys.executable, script]
            + [str(option) for option in options]
        )

    def find_step_type(self):
        for stepseq in self.sequence:
            if "action" in stepseq:
                if stepseq["action"] == "action_section_install":
                    self.descriptorsection["action_section_install"] = stepseq["step"]
                elif stepseq["action"] == "action_section_uninstall":
                    self.descriptorsection["action_section_uninstall"] = stepseq["step"]
                elif stepseq["action"] == "action_section_update":
                    self.descriptorsection["action_section_update"] = stepseq["step"]
                elif stepseq["action"] == "action_section_launch":
                    self.descriptorsection["action_section_launch"] = stepseq["step"]
                elif stepseq["action"] == "actionsuccescompletedend":
                    self.descriptorsection["actionsuccescompletedend"] = stepseq["step"]

    SECTION_MARKERS = {
        "install": "action_section_install",
        "uninstall": "action_section_uninstall",
        "update": "action_section_update",
        "launch": "action_section_launch",
    }

    # uninstall en dernier car c'est l'action la plus destructive ; launch en est
    # exclu et doit toujours etre demande explicitement.
    SECTION_PRIORITY = ("install", "update", "uninstall")

    def __requested_section__(self):
        """Retourne la section explicitement demandee, ou None.

        Deux sources de selecteur, par priorite decroissante :
        1. ``advanced.paramdeploy.section``, choix explicite au lancement ;
        2. ``descriptor.info.type_section``, nature declaree du package.

        Le point 2 est indispensable : un package d'update porte
        ``type_section: update`` mais ne declare aucune section ``install``.

        Returns:
            str | None: nom de section demandee, None si aucun selecteur.
        """
        section = str(self.parameterdynamic.get("section", "")).lower()
        if section in self.SECTION_MARKERS:
            return section

        info = self.data.get("descriptor", {}).get("info", {})
        section = str(info.get("type_section", "")).lower()
        if section in self.SECTION_MARKERS:
            return section

        return None

    def __available_sections__(self):
        """Sections effectivement declarees dans le descripteur.

        Returns:
            dict: nom de section -> numero du step marqueur.
        """
        return {
            name: self.descriptorsection[key]
            for name, key in self.SECTION_MARKERS.items()
            if self.descriptorsection.get(key, -1) != -1
        }

    def __enter_section__(self):
        """Positionne ``stepcurrent`` sur la premiere etape a executer.

        Regles de selection :
        1. Aucun marqueur de section : execution depuis le step 0.
        2. Selecteur fourni et section presente : cette section est executee.
        3. Selecteur fourni mais section absente : erreur explicite. Executer
           une autre section que celle demandee serait dangereux, en
           particulier entre install et uninstall.
        4. Aucun selecteur : priorite install > update > uninstall.

        Un marqueur ``action_section_*`` delimite la FIN d'une section : le
        moteur doit entrer a ``marqueur + 1``. Entrer sur le marqueur declenche
        ``action_section_*``, qui saute vers ``actionsuccescompletedend`` et
        clot le deploiement en succes sans rien avoir execute.

        Returns:
            bool: True si une etape executable a ete determinee. False si le
            deploiement a ete termine en erreur, l'appelant doit s'arreter.
        """
        available = self.__available_sections__()

        if not available:
            return True

        requested = self.__requested_section__()

        if requested is None:
            requested = next(
                (name for name in self.SECTION_PRIORITY if name in available), None
            )
            if requested is None:
                # Seule une section hors priorite est declaree, typiquement launch.
                requested = next(iter(available))
        elif requested not in available:
            dispo = ", ".join(sorted(available))
            logger.error(
                "Package %s has no %s section, available sections are %s, session %s",
                self.__package_label__(),
                requested,
                dispo,
                self.sessionid,
            )
            self.__affiche_message(
                '[%s]: ERREUR - section "%s" absente du descripteur '
                "(disponibles : %s)" % (self.data["name"], requested, dispo),
                module="Deployment | Error | Execution",
            )
            self.workingstep = self.sequence[0]
            self.terminate(-1, False, "end error section %s not found" % requested)
            return False

        self.parameterdynamic["section"] = requested
        logger.debug(
            "Deployment %s of package %s runs the %s section",
            self.sessionid,
            self.__package_label__(),
            requested,
        )

        marker_step = available[requested]
        entry_step = marker_step + 1

        if entry_step >= len(self.sequence):
            logger.error(
                "Package %s has an empty %s section, nothing after step %s, session %s",
                self.__package_label__(),
                requested,
                marker_step,
                self.sessionid,
            )
            self.__affiche_message(
                '[%s]: ERREUR - section "%s" vide' % (self.data["name"], requested),
                module="Deployment | Error | Execution",
            )
            self.workingstep = self.sequence[marker_step]
            self.terminate(-1, False, "end error section %s empty" % requested)
            return False

        # Le marqueur est marque comme traite pour ne pas etre rejoue.
        self.__action_completed__(self.sequence[marker_step])
        self.data["stepcurrent"] = entry_step
        self.__affiche_message(
            "[%s]-[%s]: Starting %s section"
            % (self.data["name"], entry_step, requested.capitalize()),
            module="Deployment | Execution",
        )
        return True

    def __session_ticks__(self):
        # session counters are decremented once per handlemanagesession period
        period = getattr(self.objectxmpp, "laps_time_handlemanagesession", 20)
        try:
            timeout = int(float(self.workingstep.get("timeout", 0)))
        except (TypeError, ValueError):
            timeout = 0
        return 180 + -(-max(timeout, 0) // period)

    def __keep_session_alive__(self):
        try:
            objsession = self.objectxmpp.session.sessionfromsessiondata(self.sessionid)
            if objsession is None:
                return
            ticks = self.__session_ticks__()
            if ticks > objsession.timevalid:
                self.objectxmpp.session.reactualisesession(self.sessionid, ticks)
                objsession.sauvesession()
        except Exception:
            logger.exception(
                "Failed to extend the lifetime of deployment session %s", self.sessionid
            )

    def __execstep__(self):
        # call function self.workingstep['action']
        # execute step current
        self.__keep_session_alive__()
        method = getattr(self, self.workingstep["action"])
        method()

    def __Next_Step__(self):
        # next Step for xmpp message
        if "stepcurrent" not in self.data:
            return
        self.data["stepcurrent"] = self.data["stepcurrent"] + 1
        self.sendnextstep()

    def sendnextstep(self):  # self.objectxmpp.boundjid.bare
        self.objectxmpp.send_message(
            mto=self.objectxmpp.boundjid.bare,
            mbody=json.dumps(self.datasend),
            mtype="chat",
        )

    def __Etape_Next_in__(self):
        if "stepcurrent" not in self.data:
            return
        self.data["stepcurrent"] = self.data["stepcurrent"] + 1
        self.workingstep = self.sequence[self.data["stepcurrent"]]
        self.__execstep__()

    def __set_backtoworksession__(self):
        # tag les signaux "restart" and "reload" dans le descripteur de session
        self.datasend["data"]["restart"] = True
        self.datasend["data"]["sessionreload"] = True

    def __unset_backtoworksession(self):
        # Removes the "restart" and "reload" signals in the session descriptor
        # next running if session existe then session clearing
        self.datasend["data"]["sessionreload"] = False
        self.datasend["data"]["restart"] = False

    def __session_survives_restart__(self, running):
        # A script can outlast the agent: a restarted agent comes back on this step
        self.datasend["data"]["sessionreload"] = running
        if not running:
            self.data.pop("running_process", None)
        self.__save_session__()

    def __save_running_process__(self, pid):
        try:
            created = psutil.Process(pid).create_time()
        except psutil.Error:
            return
        self.data["running_process"] = {"pid": pid, "created": created}
        self.__save_session__()

    def __wait_process_of_previous_run__(self):
        # The agent restarted while the script ran: let it end before running the step again
        # Kept in the session until the process ends: the agent may restart again meanwhile
        running = self.data.get("running_process")
        if not running:
            return
        try:
            process = psutil.Process(running["pid"])
            if process.create_time() != running["created"]:
                return
        except psutil.Error:
            return
        self.__affiche_message(
            f'[{self.data["name"]}]-[{self.workingstep["step"]}]: Agent restarted during'
            f" the step: waiting for process {running['pid']} before running it again",
            module="Deployment | Execution",
        )
        try:
            process.wait(timeout=self.workingstep["timeout"])
        except psutil.TimeoutExpired:
            pass

    def __save_session__(self):
        objsession = self.objectxmpp.session.sessionfromsessiondata(self.sessionid)
        if objsession is None:
            objsession = self.objectxmpp.session.createsessiondatainfo(
                self.sessionid,
                datasession=self.datasend,
                timevalid=self.__session_ticks__(),
            )
        objsession.setdatasession(self.datasend)

    def __next_current_step__(self):
        # pointer to the next step
        self.data["stepcurrent"] = self.data["stepcurrent"] + 1

    def __action_completed__(self, datajson):
        """
        update compteur step used
        """
        try:
            if "completed" in datajson:
                datajson["completed"] = datajson["completed"] + 1
            else:
                datajson["completed"] = 1
        except Exception:
            logger.exception(
                "Failed to mark a step as completed in deployment %s", self.sessionid
            )

    def __detect_connected_users__(self):
        """
        Return connected interactive users as text metadata for templates.
        """
        result = {
            "connected": "false",
            "user": "none",
            "users": "none",
            "count": "0",
            "session_id": "none",
            "source": "none",
        }
        users = []
        session_id = "none"

        try:
            if sys.platform.startswith("win"):
                query_result = simplecommand("query user")
                for line in query_result.get("result", [])[1:]:
                    line = line.strip().lstrip(">").strip()
                    if not line:
                        continue
                    parts = [part for part in line.split(" ") if part]
                    if len(parts) >= 3 and parts[2].isdigit() and not parts[1].isdigit():
                        users.append(parts[0])
                        if session_id == "none":
                            session_id = parts[2]
            elif sys.platform.startswith("linux"):
                who_result = simplecommand("who")
                for line in who_result.get("result", []):
                    parts = [part for part in line.strip().split(" ") if part]
                    if parts:
                        users.append(parts[0])
            elif sys.platform.startswith("darwin"):
                console_result = simplecommand("stat -f %Su /dev/console")
                if console_result.get("result"):
                    console_user = console_result["result"][0].strip()
                    if console_user and console_user != "root":
                        users.append(console_user)
        except (OSError, ValueError, TypeError, KeyError, IndexError):
            logger.exception(
                "Failed to list the connected users for deployment %s", self.sessionid
            )

        users = sorted({user for user in users if user})
        if users:
            result["connected"] = "true"
            result["user"] = users[0]
            result["users"] = ",".join(users)
            result["count"] = str(len(users))
            result["session_id"] = session_id
            if sys.platform.startswith("win"):
                result["source"] = "windows_query_user"
            elif sys.platform.startswith("linux"):
                result["source"] = "linux_who"
            elif sys.platform.startswith("darwin"):
                result["source"] = "mac_stat_console"

        return result

    def __boot_time_epoch__(self):
        try:
            if sys.platform.startswith("linux"):
                with open("/proc/stat", "r") as proc_stat_file:
                    for line in proc_stat_file:
                        if line.startswith("btime "):
                            return int(line.split()[1])
            elif sys.platform.startswith("win"):
                command = (
                    "powershell -NoProfile -Command "
                    '"[int][double]::Parse((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Subtract([datetime]::UnixEpoch).TotalSeconds)"'
                )
                command_result = simplecommand(command)
                if command_result.get("result"):
                    return int(command_result["result"][0].strip())
            elif sys.platform.startswith("darwin"):
                command_result = simplecommand("sysctl -n kern.boottime")
                if command_result.get("result"):
                    match = re.search(r"sec\s*=\s*(\d+)", command_result["result"][0])
                    if match:
                        return int(match.group(1))
        except (OSError, ValueError, TypeError, KeyError, IndexError):
            logger.exception(
                "Failed to read the boot time for deployment %s", self.sessionid
            )
        return None

    def __target_release__(self):
        candidates = [
            self.data.get("name", ""),
            self.data.get("descriptor", {}).get("info", {}).get("name", ""),
            self.data.get("descriptor", {}).get("info", {}).get("description", ""),
        ]
        for candidate in candidates:
            match = re.search(r"\b\d{2}H[12]\b", str(candidate), re.IGNORECASE)
            if match:
                return match.group(0).upper()
        return "none"

    def __is_system_context__(self):
        if hasattr(os, "geteuid"):
            return "true" if os.geteuid() == 0 else "false"
        return "true" if getpass.getuser().lower() in ["system", "localsystem"] else "false"

    def __template_condition_is_true__(self, condition):
        value = str(condition or "").strip().lower()
        return value in {"true", "vrai", "1", "yes", "ok"}

    def __process_template_directives__(self, cmd):
        def replace_if_text(match):
            condition = match.group(1)
            message_true = match.group(2)
            message_false = match.group(3)
            return (
                message_true
                if self.__template_condition_is_true__(condition)
                else message_false
            )

        cmd = re.sub(
            r"@@@IF\|(.*?)\|(.*?)\|(.*?)@@@",
            replace_if_text,
            cmd,
            flags=re.IGNORECASE,
        )
        return cmd

    def replaceTEMPLATE(self, cmd):
        # print "__________________________________"
        # print  "replaceTEMPLATE in %s"% cmd
        # print "__________________________________"

        if (
            "@@@ADVANCED_PARAM_DEPLOY_JSON@@@" in cmd
            or "@@@ADVANCED_PARAM_DEPLOY_B64@@@" in cmd
            or "@@@ADVANCED_PARAM_DEPLOY_SHELL@@@" in cmd
        ):
            advanced_param_deploy_json = self.__advanced_param_deploy_json()
            cmd = cmd.replace("@@@ADVANCED_PARAM_DEPLOY_JSON@@@", advanced_param_deploy_json)
            cmd = cmd.replace(
                "@@@ADVANCED_PARAM_DEPLOY_B64@@@",
                self.__json_to_b64(advanced_param_deploy_json),
            )
            cmd = cmd.replace(
                "@@@ADVANCED_PARAM_DEPLOY_SHELL@@@",
                self.__json_to_shell(advanced_param_deploy_json),
            )

        if (
            "@@@MERGED_DEPLOY_PARAMS_JSON@@@" in cmd
            or "@@@MERGED_DEPLOY_PARAMS_B64@@@" in cmd
            or "@@@MERGED_DEPLOY_PARAMS_SHELL@@@" in cmd
        ):
            merged_deploy_params_json = self.__merged_deploy_params_json()
            cmd = cmd.replace("@@@MERGED_DEPLOY_PARAMS_JSON@@@", merged_deploy_params_json)
            cmd = cmd.replace(
                "@@@MERGED_DEPLOY_PARAMS_B64@@@",
                self.__json_to_b64(merged_deploy_params_json),
            )
            cmd = cmd.replace(
                "@@@MERGED_DEPLOY_PARAMS_SHELL@@@",
                self.__json_to_shell(merged_deploy_params_json),
            )

        if (
            "@@@DYNAMIC_PARAM_DEPLOY_JSON@@@" in cmd
            or "@@@DYNAMIC_PARAM_DEPLOY_B64@@@" in cmd
            or "@@@DYNAMIC_PARAM_DEPLOY_SHELL@@@" in cmd
            or "@@@DYNAMIC_PARAM_DEPLOY@@@" in cmd
        ):
            dynamic_param_deploy_json = self.__dynamic_param_deploy_json()
            cmd = cmd.replace("@@@DYNAMIC_PARAM_DEPLOY_JSON@@@", dynamic_param_deploy_json)
            cmd = cmd.replace(
                "@@@DYNAMIC_PARAM_DEPLOY_B64@@@",
                self.__json_to_b64(dynamic_param_deploy_json),
            )
            cmd = cmd.replace(
                "@@@DYNAMIC_PARAM_DEPLOY_SHELL@@@", self.__json_to_shell(dynamic_param_deploy_json)
            )
            # Replace by raw JSON text so script/command keeps explicit descriptor intent.
            cmd = cmd.replace(
                "@@@DYNAMIC_PARAM_DEPLOY@@@",
                dynamic_param_deploy_json,
            )

        connected_user_placeholders = (
            "@@@USER_CONNECTED@@@",
            "@@@CONNECTED_USER@@@",
            "@@@CONNECTED_USERS@@@",
            "@@@CONNECTED_USER_COUNT@@@",
            "@@@CONNECTED_USER_SESSION_ID@@@",
            "@@@CONNECTED_USER_SOURCE@@@",
        )
        if any(placeholder in cmd for placeholder in connected_user_placeholders):
            connected_users = self.__detect_connected_users__()
            cmd = cmd.replace("@@@USER_CONNECTED@@@", connected_users["connected"])
            cmd = cmd.replace("@@@CONNECTED_USER@@@", connected_users["user"])
            cmd = cmd.replace("@@@CONNECTED_USERS@@@", connected_users["users"])
            cmd = cmd.replace("@@@CONNECTED_USER_COUNT@@@", connected_users["count"])
            cmd = cmd.replace("@@@CONNECTED_USER_SESSION_ID@@@", connected_users["session_id"])
            cmd = cmd.replace("@@@CONNECTED_USER_SOURCE@@@", connected_users["source"])
        if "@@@BOOT_TIME_ISO8601@@@" in cmd or "@@@UPTIME_SECONDS@@@" in cmd:
            boot_time_epoch = self.__boot_time_epoch__()
            if "@@@BOOT_TIME_ISO8601@@@" in cmd:
                if boot_time_epoch is None:
                    boot_time_iso8601 = "none"
                else:
                    boot_time_iso8601 = (
                        datetime.datetime.fromtimestamp(
                            boot_time_epoch,
                            datetime.timezone.utc,
                        )
                        .replace(microsecond=0)
                        .isoformat()
                        .replace("+00:00", "Z")
                    )
                cmd = cmd.replace("@@@BOOT_TIME_ISO8601@@@", boot_time_iso8601)
            if "@@@UPTIME_SECONDS@@@" in cmd:
                uptime_seconds = (
                    "none"
                    if boot_time_epoch is None
                    else str(max(0, int(time.time()) - boot_time_epoch))
                )
                cmd = cmd.replace("@@@UPTIME_SECONDS@@@", uptime_seconds)
        if "@@@IS_SYSTEM_CONTEXT@@@" in cmd:
            cmd = cmd.replace("@@@IS_SYSTEM_CONTEXT@@@", self.__is_system_context__())
        if "@@@PROCESS_PID@@@" in cmd:
            cmd = cmd.replace("@@@PROCESS_PID@@@", str(os.getpid()))
        deployment_placeholders = (
            "@@@DEPLOYMENT_SECTION@@@",
            "@@@DEPLOYMENT_STEP@@@",
        )
        if any(placeholder in cmd for placeholder in deployment_placeholders):
            workingstep = getattr(self, "workingstep", {})
            cmd = cmd.replace("@@@DEPLOYMENT_SECTION@@@", str(workingstep.get("action") or "none"))
            cmd = cmd.replace("@@@DEPLOYMENT_STEP@@@", str(workingstep.get("step", "none")))
        if "@@@PACKAGE_LOCAL_SHARE@@@" in cmd:
            cmd = cmd.replace(
                "@@@PACKAGE_LOCAL_SHARE@@@",
                str(self.data.get("descriptor", {}).get("info", {}).get("localisation_server") or "none"),
            )
        if "@@@TARGET_RELEASE@@@" in cmd:
            cmd = cmd.replace("@@@TARGET_RELEASE@@@", self.__target_release__())

        time_placeholders = (
            "@@@NOW_EPOCH@@@",
            "@@@NOW_ISO8601@@@",
            "@@@DATE_YYYYMMDD@@@",
            "@@@TIME_HHMMSS@@@",
            "@@@TIMEZONE@@@",
        )
        if any(placeholder in cmd for placeholder in time_placeholders):
            now_utc = datetime.datetime.now(datetime.timezone.utc)
            if "@@@NOW_EPOCH@@@" in cmd:
                cmd = cmd.replace("@@@NOW_EPOCH@@@", str(int(now_utc.timestamp())))
            if "@@@NOW_ISO8601@@@" in cmd:
                now_iso8601 = now_utc.replace(microsecond=0).isoformat().replace("+00:00", "Z")
                cmd = cmd.replace("@@@NOW_ISO8601@@@", now_iso8601)
            if "@@@DATE_YYYYMMDD@@@" in cmd:
                cmd = cmd.replace("@@@DATE_YYYYMMDD@@@", now_utc.strftime("%Y%m%d"))
            if "@@@TIME_HHMMSS@@@" in cmd:
                cmd = cmd.replace("@@@TIME_HHMMSS@@@", now_utc.strftime("%H%M%S"))
            if "@@@TIMEZONE@@@" in cmd:
                cmd = cmd.replace("@@@TIMEZONE@@@", str(datetime.datetime.now().astimezone().tzinfo))

        if "@@@EXEC_USER@@@" in cmd:
            cmd = cmd.replace("@@@EXEC_USER@@@", getpass.getuser())
        if "@@@HOME_DIR@@@" in cmd:
            cmd = cmd.replace("@@@HOME_DIR@@@", os.path.expanduser("~"))
        if "@@@WORKING_DIR@@@" in cmd:
            cmd = cmd.replace("@@@WORKING_DIR@@@", os.getcwd())

        if "@@@FQDN@@@" in cmd:
            cmd = cmd.replace("@@@FQDN@@@", socket.getfqdn())
        if "@@@OS_VERSION@@@" in cmd:
            cmd = cmd.replace("@@@OS_VERSION@@@", platform.version())
        if "@@@KERNEL_VERSION@@@" in cmd:
            cmd = cmd.replace("@@@KERNEL_VERSION@@@", platform.release())

        if "@@@PATH_SEP@@@" in cmd:
            cmd = cmd.replace("@@@PATH_SEP@@@", os.sep)
        if "@@@LINE_SEP@@@" in cmd:
            cmd = cmd.replace("@@@LINE_SEP@@@", os.linesep)
        if "@@@NULL_DEVICE@@@" in cmd:
            cmd = cmd.replace("@@@NULL_DEVICE@@@", os.devnull)

        # Generic plugin call: @@@PLUGIN_CALL_<name>@@@ or @@@PLUGIN_CALL_"<name>"@@@
        # Case-insensitive. The plugin name is normalized to lowercase.
        # Example: @@@PLUGIN_CALL_my_plugin@@@
        #          @@@PLUGIN_CALL_"My_Plugin"@@@
        for _m in re.finditer(r'@@@PLUGIN_CALL_"?([^@"]+?)"?@@@', cmd, re.IGNORECASE):
            _raw_name = _m.group(1).strip().strip('"').strip().lower()
            cmd = cmd.replace(_m.group(0), f"@@@DEPLOY_ACTION_PLUGIN_CALL_{_raw_name}@@@")

        # remplace all dynamic parameters by values.
        # eg :  @@@DYNAMIC_PARAM@@@section@@@ is dynamique parameter "section"
        # Si le parameter dynamic section exist, it is replace by value.
        # for def a paramater dynamic. "Dynamic parameters Packages" Single advanced launch.
        # eg  In Single advanced launch:     "section" : "install", "otherparameter" : "data"
        #
        if "@@@DYNAMIC_PARAM@@@" in cmd:
            listname = re.findall(r"@@@DYNAMIC_PARAM@@@(.*?)@@@", cmd)
            for nameparameter in listname:
                if nameparameter in self.parameterdynamic:
                    cmd = cmd.replace(
                        f"@@@DYNAMIC_PARAM@@@{nameparameter}@@@",
                        self.parameterdynamic[nameparameter],
                    )
        if "@@@PREC_RESULT@@@" in cmd and "oldresult" in self.datasend["data"]:
            cmd = cmd.replace("@@@PREC_RESULT@@@", self.datasend["data"]["oldresult"])
        if "@@@PREC_RETURNCODE@@@" in cmd and "oldreturncode" in self.datasend["data"]:
            cmd = cmd.replace(
                "@@@PREC_RETURNCODE@@@", self.datasend["data"]["oldreturncode"]
            )
        if "@@@JID_MASTER@@@" in cmd:
            cmd = cmd.replace("@@@JID_MASTER@@@", self.datasend["data"].get("jidmaster", "none"))
        if "@@@JID_RELAYSERVER@@@" in cmd:
            cmd = cmd.replace("@@@JID_RELAYSERVER@@@", self.datasend["data"].get("jidrelay", "none"))
        if "@@@JID_MACHINE@@@" in cmd:
            cmd = cmd.replace("@@@JID_MACHINE@@@", self.datasend["data"].get("jidmachine", "none"))
        if "@@@IP_MACHINE@@@" in cmd:
            cmd = cmd.replace("@@@IP_MACHINE@@@", self.datasend["data"].get("ipmachine", "none"))
        if "@@@IP_RELAYSERVER@@@" in cmd:
            cmd = cmd.replace("@@@IP_RELAYSERVER@@@", self.datasend["data"].get("iprelay", "none"))
        if "@@@IP_MASTER@@@" in cmd:
            cmd = cmd.replace("@@@IP_MASTER@@@", self.datasend["data"].get("ipmaster", "none"))
        if "@@@PACKAGE_NAME@@@" in cmd:
            cmd = cmd.replace("@@@PACKAGE_NAME@@@", self.datasend["data"].get("name", "none"))
        if "@@@SESSION_ID@@@" in cmd:
            cmd = cmd.replace("@@@SESSION_ID@@@", self.datasend.get("sessionid", "none"))
        if "@@@HOSTNAME@@@" in cmd:
            cmd = cmd.replace("@@@HOSTNAME@@@", platform.node().split(".")[0])

        if "@@@PYTHON_IMPLEMENTATION@@@" in cmd:
            cmd = cmd.replace(
                "@@@PYTHON_IMPLEMENTATION@@@", platform.python_implementation()
            )
        if "@@@PYTHON_PATH@@@" in cmd:
            cmd = cmd.replace("@@@PYTHON_PATH@@@", sys.executable)

        if "@@@ARCHI_MACHINE@@@" in cmd:
            cmd = cmd.replace("@@@ARCHI_MACHINE@@@", platform.machine())
        if "@@@OS_FAMILY@@@" in cmd:
            cmd = cmd.replace("@@@OS_FAMILY@@@", platform.system())

        if "@@@OS_COMPLET_NAME@@@" in cmd:
            cmd = cmd.replace("@@@OS_COMPLET_NAME@@@", platform.platform())

        if "@@@UUID_PACKAGE@@@" in cmd:
            cmd = cmd.replace(
                "@@@UUID_PACKAGE@@@",
                os.path.basename(self.datasend["data"].get("pathpackageonmachine", "none")),
            )

        if "@@@PACKAGE_DIRECTORY_ABS_MACHINE@@@" in cmd:
            cmd = cmd.replace(
                "@@@PACKAGE_DIRECTORY_ABS_MACHINE@@@",
                self.datasend["data"].get("pathpackageonmachine", "none"),
            )

        if "@@@LIST_INTERFACE_NET@@@" in cmd:
            cmd = cmd.replace("@@@LIST_INTERFACE_NET@@@", " ".join(netifaces.interfaces()))

        # Replace windows registry value in template (only for windows)
        # @@@VRW@@@HKEY@@K@@Subkey@@K@@value@@@VRW@@@
        for t in re.findall("@@@VRW@@@.*?@@@VRW@@@", cmd):
            if not sys.platform.startswith("win"):
                cmd = cmd.replace(t, "")
                logger.warning(
                    "Package %s reads a Windows registry value on a system that is not Windows, value left empty, session %s",
                    self.__package_label__(),
                    self.sessionid,
                )
            else:
                import winreg

                keywindows = t.replace("@@@VRW@@@", "").split("@@K@@")
                key = winreg.OpenKey(
                    constantregisterwindows.getkey(keywindows[0]),
                    keywindows[1],
                    0,
                    winreg.KEY_READ,
                )
                (valeur, typevaleur) = winreg.QueryValueEx(key, keywindows[1])
                winreg.CloseKey(key)
                cmd = cmd.replace(t, str(valeur))

        # Replace windows registry value type in template (only for windows)
        # @@@TRW@@@HKEY@@K@@Subkey@@K@@value@@@TRW@@@
        for t in re.findall("@@@TRW@@@.*?@@@TRW@@@", cmd):
            if not sys.platform.startswith("win"):
                cmd = cmd.replace(t, " ")
                logger.warning(
                    "Package %s reads a Windows registry type on a system that is not Windows, value left empty, session %s",
                    self.__package_label__(),
                    self.sessionid,
                )
            else:
                import winreg

                keywindows = t.replace("@@@TRW@@@", "").split("@@K@@")
                key = winreg.OpenKey(
                    constantregisterwindows.getkey(keywindows[0]),
                    keywindows[1],
                    0,
                    winreg.KEY_READ,
                )
                (valeur, typevaleur) = winreg.QueryValueEx(key, keywindows[1])
                winreg.CloseKey(key)
                cmd = cmd.replace(t, typevaleur)

        if "@@@LIST_INTERFACE_NET_NO_LOOP@@@" in cmd:
            cmd = cmd.replace(
                "@@@LIST_INTERFACE_NET_NO_LOOP@@@",
                " ".join([x for x in netifaces.interfaces() if x != "lo" and x != ""]),
            )

        if "@@@LIST_MAC_ADRESS@@@" in cmd:
            cmd = cmd.replace("@@@LIST_MAC_ADRESS@@@", " ".join(getMacAdressList()))

        if "@@@LIST_IP_ADRESS@@@" in cmd:
            cmd = cmd.replace("@@@LIST_IP_ADRESS@@@", " ".join(getIPAdressList()))

        if "@@@IP_MACHINE_XMPP@@@" in cmd:
            cmd = cmd.replace("@@@IP_MACHINE_XMPP@@@", self.data.get("ipmachine", "none"))

        # Quick fix for blacklisted mac addresses
        # TODO: A proper fix to blacklisted mac addresses will allow uncommenting
        # the below block
        # cmd = cmd.replace(
        #     '@@@MAC_ADRESS_MACHINE_XMPP@@@',
        #     MacAdressToIp(
        #         self.data['ipmachine']))

        if "@@@TMP_DIR@@@" in cmd:
            cmd = cmd.replace("@@@TMP_DIR@@@", pulseTempDir())
        # recherche variable environnement
        for t in re.findall("@_@.*?@_@", cmd):
            z = t.replace("@_@", "")
            cmd = cmd.replace(t, os.environ[z])
        if "@@@IF|" in cmd.upper():
            cmd = self.__process_template_directives__(cmd)
        # print "__________________________________"
        # print "replace TEMPLATE ou %s"% cmd
        # print "__________________________________"
        return cmd

    def __dynamic_param_deploy_json(self):
        return json.dumps(
            self.dynamic_param_deploy if self.dynamic_param_deploy else {},
            separators=(",", ":"),
        )

    def __json_to_b64(self, raw_json):
        return base64.b64encode(raw_json.encode("utf-8")).decode("ascii")

    def __json_to_shell(self, raw_json):
        return shlex.quote(raw_json)

    def __advanced_param_deploy_json(self):
        return json.dumps(
            self.advanced_param_deploy if self.advanced_param_deploy else {},
            separators=(",", ":"),
        )

    def __merged_deploy_params_json(self):
        merged = {}
        if isinstance(self.dynamic_param_deploy, dict):
            merged.update(self.dynamic_param_deploy)
        if isinstance(self.advanced_param_deploy, dict):
            # User launch-time choice has final priority over MSC defaults.
            merged.update(self.advanced_param_deploy)
        return json.dumps(merged, separators=(",", ":"))

    def __handle_plugin_call_marker(self, plugin_name):
        """Dispatch any plugin by name via @@@PLUGIN_CALL_<name>@@@ grafcet marker.

        The plugin receives marker_payload, command_parameters,
        dynamic_param_deploy and advanced_param_deploy.

        Args:
            plugin_name (str): Normalized (lowercase) plugin name to call.

        Returns:
            True after dispatching and finalizing the step.
        """
        msg = {
            "from": self.objectxmpp.boundjid.bare,
            "to": self.objectxmpp.boundjid.bare,
            "type": "chat",
        }

        payload_data = {
            "command_parameters": copy.deepcopy(self.dynamic_param_deploy),
            "dynamic_param_deploy": copy.deepcopy(self.dynamic_param_deploy),
            "advanced_param_deploy": copy.deepcopy(self.advanced_param_deploy),
            "marker_payload": {},
            "payload": self.__merged_deploy_params_json(),
            "deploy_step": self.workingstep.get("step", 0),
            "source": "grafcetdeploy",
        }

        logger.debug(
            "Deployment %s calls plugin %s at step %s",
            self.sessionid,
            plugin_name,
            payload_data["deploy_step"],
        )

        dataerror = {
            "action": f"result{plugin_name}",
            "sessionid": self.sessionid,
            "ret": 255,
            "base64": False,
            "data": {"msg": f"ERROR: {plugin_name}"},
        }

        call_plugin_sequentially(
            plugin_name,
            self.objectxmpp,
            plugin_name,
            self.sessionid,
            payload_data,
            msg,
            dataerror,
        )

        self.__action_completed__(self.workingstep)
        self.workingstep["codereturn"] = 0
        self.__resultinfo__(
            self.workingstep,
            [f"PLUGIN_CALL {plugin_name} executed", json.dumps({})],
        )
        self.steplog()
        if self.__Go_to_by_jump_succes_and_error__(0):
            return True
        self.__Etape_Next_in__()
        return True

    def __search_Next_step_int__(self, val):
        """
        goto to val
        search step next for step number value
        workingstep is the new step current
        """
        valstep = 0
        if isinstance(val, int):
            for step_in_sequence in self.sequence:
                if int(step_in_sequence["step"]) == val:
                    self.data["stepcurrent"] = val
                    self.workingstep = self.sequence[self.data["stepcurrent"]]
                    return 0
                valstep = valstep + 1
            logger.error(
                "Package %s jumps to step %s which does not exist, session %s",
                self.__package_label__(),
                val,
                self.sessionid,
            )
            self.terminate(
                -1,
                False,
                f"end error inconsistency in descriptor verify the step number [step {val} not exist]",
            )
            self.__affiche_message(
                f'[{val}] : Descriptor error: Verify the step number [step {self.data["name"]} not exist]',
                module="Deployment | Error | Execution",
            )
            return 5
        elif isinstance(val, str):
            if val == "next":
                self.data["stepcurrent"] = self.data["stepcurrent"] + 1
                self.workingstep = self.sequence[self.data["stepcurrent"]]
                return 0
            elif val == "end":
                for step_in_sequence in self.sequence:
                    if self.sequence["action"] == "actiondeploymentcomplete":
                        self.data["stepcurrent"] = int(step_in_sequence["step"])
                        self.workingstep = self.sequence[self.data["stepcurrent"]]
                        return 0
                    valstep = valstep + 1
                logger.error(
                    "Package %s has no final success step to jump to, session %s",
                    self.__package_label__(),
                    self.sessionid,
                )
                return 5
            elif val == "error":
                for step_in_sequence in self.sequence:
                    if self.sequence["action"] == "actionerrordeployment":
                        self.data["stepcurrent"] = int(step_in_sequence["step"])
                        self.workingstep = self.sequence[self.data["stepcurrent"]]
                        return 0
                    valstep = valstep + 1
                logger.error(
                    "Package %s has no final error step to jump to, session %s",
                    self.__package_label__(),
                    self.sessionid,
                )
                return 5
            else:
                for step_in_sequence in self.sequence:
                    if step_in_sequence["actionlabel"] == val:
                        self.data["stepcurrent"] = int(step_in_sequence["step"])
                        self.workingstep = self.sequence[self.data["stepcurrent"]]
                        return 0
                valstep = valstep + 1
                logger.error(
                    "Package %s jumps to label %s which does not exist, session %s",
                    self.__package_label__(),
                    val,
                    self.sessionid,
                )
                return 5
        else:
            logger.error(
                "Package %s jumps to an invalid target %r, session %s",
                self.__package_label__(),
                val,
                self.sessionid,
            )
            self.data["stepcurrent"] = self.data["stepcurrent"] + 1
            return 5

    def __kiosk_uninstall_has_content__(self):
        """True if the uninstall section holds a real command or script.

        A declared but empty section would give a Delete button that runs
        nothing. Same rule as get_packages_for_machine on the substitute.
        """
        in_uninstall_section = False
        for step in self.data.get("descriptor", {}).get("sequence", []):
            step_action = step.get("action", "")
            if step_action == "action_section_uninstall":
                in_uninstall_section = True
                continue
            if step_action in ("actionsuccescompletedend", "actionerrorcompletedend"):
                in_uninstall_section = False
                continue
            if in_uninstall_section and (
                str(step.get("command", "")).strip()
                or str(step.get("script", "")).strip()
            ):
                return True
        return False

    def __kiosk_actions_installed__(self):
        """Kiosk buttons for a package that just got installed: (actions, launcher).

        Everything is local in the descriptor. Mirrors the installed branch of
        get_packages_for_machine on the substitute; the launcher is read from
        the same place, base64 as the kiosk expects.
        """
        actions = []
        launcher = self.data.get("descriptor", {}).get("info", {}).get("launcher", "")
        if launcher:
            actions.append("Launch")

        if self.__kiosk_uninstall_has_content__():
            actions.append("Delete")
        else:
            # No uninstall: non actionable "Installed" badge instead of a button.
            actions.append("Installed")
        return actions, launcher

    def __notify_kiosk_deployment_end__(self, ret):
        """Tell the local kiosk the deployment it asked for is over (ret 0 = ok).

        Unblocks the button right away with the final buttons, without waiting
        for the next inventory. The substitute stays the source of truth and
        resends the list then.
        """
        try:
            path = self.datasend["data"].get("path", "")
            uuid = os.path.basename(path) if path else ""
            if not uuid:
                logger.warning(
                    "Kiosk not told the end of deployment %s: package path missing",
                    self.sessionid,
                )
                return

            actions, launcher = (
                self.__kiosk_actions_installed__() if ret == 0 else ([], "")
            )
            msgkiosk = {
                "action": "deploymentEnd",
                "sessionid": self.sessionid,
                "data": {
                    "uuid": uuid,
                    "success": ret == 0,
                    "action": actions,
                    "launcher": launcher,
                },
                "ret": 0,
                "base64": False,
            }
            logger.debug(
                "Kiosk told the end of deployment %s of package %s, code %s, buttons %s",
                self.sessionid,
                uuid,
                ret,
                actions,
            )
            send_data_tcp(
                json.dumps(msgkiosk), port=self.objectxmpp.config.kiosk_local_port
            )
        except Exception:
            # A missing kiosk must never take the deployment down with it.
            logger.exception(
                "Failed to tell the kiosk the end of deployment %s", self.sessionid
            )

    def terminate(self, ret, clear=True, msgstate=""):
        """
        use for terminate deploy
        send msg to log sequence
        Clean client disk packages (ie clear)
        """
        if ret == 0:
            logger.info(
                "Deployment of package %s finished successfully, session %s",
                self.__package_label__(),
                self.sessionid,
            )
        elif msgstate == "end error" and getattr(self, "lastcommandstep", None):
            step, label, codereturn = self.lastcommandstep
            logger.error(
                "Deployment of package %s failed after step %s (%s) returned code %s, session %s",
                self.__package_label__(),
                step,
                label,
                codereturn,
                self.sessionid,
            )
        else:
            logger.error(
                "Deployment of package %s failed with code %s, session %s: %s",
                self.__package_label__(),
                ret,
                self.sessionid,
                msgstate or "no detail",
            )
        # Kiosk deployments get a "commandkiosk" sessionid (plugin_resultkiosk).
        # Done before "path" is deleted below, as it holds the package uuid.
        if str(self.sessionid).startswith("commandkiosk"):
            self.__notify_kiosk_deployment_end__(ret)
        login = self.data["login"]
        self.__clean_protected()
        restarmachine = False
        shutdownmachine = False
        if (
            "advanced" in self.datasend["data"]
            and "shutdownrequired" in self.datasend["data"]["advanced"]
            and self.datasend["data"]["advanced"]["shutdownrequired"] is True
        ):
            shutdownmachine = True
            self.__affiche_message(
                f'Shutdown required for machine after deployment on {self.datasend["data"]["name"]}',
                module="Deployment|Terminate|Execution|Restart|Notify",
            )
        if (
            not shutdownmachine
            and "advanced" in self.datasend["data"]
            and "rebootrequired" in self.datasend["data"]["advanced"]
            and self.datasend["data"]["advanced"]["rebootrequired"] is True
        ):
            restarmachine = True
            self.__affiche_message(
                f'Reboot required for machine after deploy on {self.datasend["data"]["name"]}',
                module="Deployment|Terminate|Execution|Restart|Notify",
            )
        datas = {}
        datas = self.datasend
        try:
            self.__action_completed__(self.workingstep)
        except AttributeError:
            # grafcet instance has no attribute 'workingstep'
            self.datasend["data"]["status"] = "ABORT PACKAGE WORKFLOW ERROR"
            self.objectxmpp.xmpplog(
                '<span class="log_err">Workflow error. Please check your package<span>',
                type="deploy",
                sessionname=self.sessionid,
                priority=-2,
                action="xmpplog",
                who=self.objectxmpp.boundjid.bare,
                how="",
                why="",
                module="Deployment | Error | Terminate | Notify",
                date=None,
                fromuser=login,
                touser="",
            )
        try:
            self.objectxmpp.session.clearnoevent(self.sessionid)
            self.datasend["action"] = "result" + self.datasend["action"]
            if "quitonerror" not in self.datasend["data"]["descriptor"]["info"]:
                quiterror = True
            else:
                quiterror = self.datasend["data"]["descriptor"]["info"]["quitonerror"]
            try:
                del self.datasend["data"]["result"]
            except KeyError:
                pass
            try:
                del self.datasend["data"]["methodetransfert"]
            except KeyError:
                pass
            try:
                del self.datasend["data"]["path"]
            except KeyError:
                pass
            try:
                del self.datasend["data"]["restart"]
            except KeyError:
                pass
            try:
                del self.datasend["data"]["sessionreload"]
            except KeyError:
                pass
            try:
                del self.datasend["data"]["stepcurrent"]
            except KeyError:
                pass
            try:
                del self.datasend["data"]["Devent"]
            except KeyError:
                pass
            try:
                del self.datasend["data"]["Dtypequery"]
            except KeyError:
                pass
            try:
                self.datasend["data"]["environ"] = str(os.environ)
            except KeyError:
                pass
            self.datasend["ret"] = ret
            os.chdir(managepackage.packagedir())
            if clear:
                if sys.platform.startswith("win"):
                    os.system(
                        f'rmdir /s /q "{self.datasend["data"]["pathpackageonmachine"]}"'
                    )
                else:
                    os.system(f'rm -Rf {self.datasend["data"]["pathpackageonmachine"]}')
            datas = self.datasend

            if msgstate != "":
                self.datasend["data"]["msgstate"] = msgstate
            self.datasend["data"]["uname"] = list(platform.uname())
            logstruct = copy.deepcopy(self.datasend)
            logstruct["data"]["action"] = logstruct["action"]
            logstruct["action"] = "xmpplog"
            logstruct["data"]["ret"] = ret
            logstruct["data"]["sessionid"] = self.sessionid
            # self.objectxmpp.send_message(
            # mto=self.objectxmpp.sub_logger,
            # mbody=json.dumps(logstruct),
            # mtype="chat",
            # )
            self.objectxmpp.sendbigdatatoagent(
                self.objectxmpp.sub_logger, json.dumps(logstruct), segment_size=65535
            )
        except Exception:
            err = str(traceback.format_exc())
            logger.exception(
                "Failed to close deployment %s and send its result to the log substitute",
                self.sessionid,
            )
            logstruct = copy.deepcopy(self.datasend)
            logstruct["data"]["action"] = logstruct["action"]
            logstruct["action"] = "xmpplog"
            logstruct["data"]["ret"] = ret
            logstruct["data"]["sessionid"] = self.sessionid
            logstruct["data"]["tracebackmachine"] = err
            logstruct["ret"] = 255
            self.objectxmpp.send_message(
                mto=self.objectxmpp.sub_logger,
                mbody=json.dumps(logstruct),
                mtype="chat",
            )

        try:
            del datas["data"]["descriptor"]["sequence"]
        except KeyError:
            pass
        try:
            del datas["data"]["environ"]
        except KeyError:
            pass
        try:
            del datas["data"]["packagefile"]
        except KeyError:
            pass
        try:
            del datas["data"]["transfert"]
        except KeyError:
            pass
        try:
            self.objectxmpp.send_message(
                mto=self.datasend["data"]["jidmaster"],
                mbody=json.dumps(datas),
                mtype="chat",
            )
        except Exception:
            logger.exception(
                "Failed to send the result of deployment %s to the master",
                self.sessionid,
            )
        try:
            datapackage = self.datasend
            mach = self.datasend["data"]["jidmachine"]
            datapackage["data"] = {}
            if msgstate != "":
                datapackage["msgstate"] = {"msg": msgstate, "quitonerror": quiterror}
            datapackage["action"] = "applicationdeploymentjson"

            if shutdownmachine:
                self.__affiche_message(
                    "DEPLOYMENT TERMINATE and shutdown machine",
                    module="Deployment | Terminate | Notify",
                )
            else:
                self.objectxmpp.send_message(
                    mto=mach,
                    mbody=json.dumps(datapackage),
                    mtype="chat",
                )

        except Exception:
            logger.exception(
                "Failed to chain deployment %s to its next package", self.sessionid
            )
        try:
            if shutdownmachine:
                shutdown_command()
        except Exception:
            logger.exception(
                "Failed to shut the machine down after deployment %s", self.sessionid
            )
        try:
            if restarmachine:
                reboot_command()
        except Exception:
            logger.exception(
                "Failed to reboot the machine after deployment %s", self.sessionid
            )

    def __package_label__(self):
        try:
            label = self.data["descriptor"]["info"]["name"]
        except (KeyError, TypeError):
            label = ""
        return label or self.data.get("name", "")

    def steplog(self, command=None):
        """
        Writes the step that just ran in the log file, to call before the jump to the next step.
        A step that ran a command gives its return code only, neither the command nor
        its output (both may hold a secret); any other step gives its parameters.
        """
        step = self.workingstep
        label = step.get("actionlabel") or step.get("action", "")
        if command is None:
            command = step.get("command")
        codereturn = step.get("codereturn")
        if command and codereturn not in (None, ""):
            # Kept for the error line written when the deployment ends in failure
            self.lastcommandstep = (step["step"], label, codereturn)
        if not logger.isEnabledFor(logging.DEBUG):
            return
        if not command or codereturn in (None, ""):
            logger.debug(
                "Deployment %s of package %s, step %s (%s) done with parameters:\n%s",
                self.sessionid,
                self.__package_label__(),
                step["step"],
                label,
                json.dumps(
                    {
                        k: v
                        for k, v in step.items()
                        if k
                        not in (
                            "command",
                            "script",
                            "script_source",
                            "message",
                            "titlemessage",
                        )
                    },
                    indent=4,
                    sort_keys=True,
                    default=str,
                ),
            )
            return
        logger.debug(
            "Deployment %s of package %s, step %s (%s) returned code %s",
            self.sessionid,
            self.__package_label__(),
            step["step"],
            label,
            codereturn,
        )

    def __log_branch__(self, trace, target):
        logger.debug(
            "Deployment %s of package %s, step %s: %s",
            self.sessionid,
            self.__package_label__(),
            self.workingstep["step"],
            ", ".join(list(trace or []) + [target]),
        )

    def __terminateifcompleted__(self, workingstep):
        """test if step taged completed"""
        if "completed" in self.workingstep:
            if self.workingstep["completed"] >= 1:
                return True
        return False

    def __resultinfo__(self, workingstepinfo, listresult):
        for t in workingstepinfo:
            if t == "@resultcommand":
                workingstepinfo[t] = os.linesep.join(listresult)
            elif t.endswith("lastlines"):
                nb = t.split("@")
                nb1 = -int(nb[0])
                tab = listresult[nb1:]
                workingstepinfo[t] = os.linesep.join(tab)
            elif t.endswith("firstlines"):
                nb = t.split("@")
                nb1 = int(nb[0])
                tab = listresult[:nb1]
                workingstepinfo[t] = os.linesep.join(tab)

    def __jump_to_label__(self, label: str, trace=None) -> bool:
        """
        Jump to a step having actionlabel == label.
        Returns True if a jump occurred, otherwise False.
        """
        logger = logging.getLogger()

        for step in self.sequence:
            if step.get("actionlabel") == label:
                self.__log_and_notify__(
                    "debug",
                    f"Branching to {label} at step {step['step']}",
                    tofile=False,
                )
                self.__log_branch__(trace, f"going to step {step['step']} ({label})")
                self.__search_Next_step_int__(step["step"])
                self.__execstep__()
                return True

        self.__log_and_notify__("warning",f"Label '{label}' not found in sequence.")
        return False

    def __jump_on_returncode_success__(self, returncode: int) -> bool:
        """
        If returncode == 0 → END_SUCCESS
        Else → END_ERROR (optional if you want)
        """
        if returncode == 0:
            return self.__jump_to_label__("END_SUCCESS")
        else:
            return self.__jump_to_label__("END_ERROR")

    def __jump_to_next_step__(self, trace=None) -> bool:
        """
        Jump to next step in sequence.
        If next step contains special action sections,
        jump to END_SUCCESS instead.
        """
        logger = logging.getLogger()

        current_step_number = self.workingstep["step"]

        # Trouver prochaine étape
        next_steps = [
            step for step in self.sequence
            if step.get("step") > current_step_number
        ]

        if not next_steps:
            self.__log_and_notify__("debug", "No next step found.", tofile=False)
            return False

        # Prendre la plus proche
        next_step = sorted(next_steps, key=lambda x: x["step"])[0]

        self.__log_and_notify__(
            "debug", f"Next step detected: {next_step['step']}", tofile=False
        )

        # Vérification des sections spéciales
        special_sections = {
            "action_section_install",
            "action_section_uninstall",
            "action_section_update",
        }

        if any(section in next_step for section in special_sections):
            self.__log_and_notify__("debug",
                "Next step contains install/uninstall/update section. "
                "Redirecting to END_SUCCESS.",
                tofile=False,
            )
            return self.__jump_to_label__(
                "END_SUCCESS",
                list(trace or [])
                + [f"next step {next_step['step']} opens another section"],
            )

        # Sinon saut normal
        self.__log_and_notify__(
            "debug", f"Branching to next step {next_step['step']}", tofile=False
        )
        self.__log_branch__(trace, f"going to step {next_step['step']}")
        self.__search_Next_step_int__(next_step["step"])
        self.__execstep__()
        return True


    def __log_and_notify__(self, level: str, message: str, tofile: bool = True):
        """
        Central logging + notification handler.

        Parameters:
            level   : "debug", "info", "warning", "error"
            message : message body (without prefix formatting)
            tofile  : False sends the notification without writing the log file

        Behavior:
            - Logs via Python logger unless tofile is False
            - Sends notification via __affiche_message
            - DEBUG notifications are sent only if logger level allows DEBUG
        """

        logger = logging.getLogger()

        formatted_message = (
            f'[{self.data["name"]}]-[{self.workingstep["step"]}]: {message}'
        )

        level = level.lower()
        logargs = (
            "Deployment %s of package %s, step %s: %s",
            self.sessionid,
            self.__package_label__(),
            self.workingstep["step"],
            message,
        )

        # -----------------------------
        # DEBUG
        # -----------------------------
        if level == "debug":
            if tofile:
                logger.debug(*logargs)

            if logger.isEnabledFor(logging.DEBUG):
                self.__affiche_message(
                    formatted_message,
                    module="Deployment | Execution | Debug",
                )

        # -----------------------------
        # INFO
        # -----------------------------
        elif level == "info":
            logger.info(*logargs)
            self.__affiche_message(
                formatted_message,
                module="Deployment | Execution | Info",
            )

        # -----------------------------
        # WARNING
        # -----------------------------
        elif level == "warning":
            logger.warning(*logargs)
            self.__affiche_message(
                formatted_message,
                module="Deployment | Execution | Warning",
            )

        # -----------------------------
        # ERROR
        # -----------------------------
        elif level == "error":
            logger.error(*logargs)
            self.__affiche_message(
                formatted_message,
                module="Deployment | Execution | Error",
            )

        else:
            logger.error(
                "Deployment %s message dropped, unknown log level %s: %s",
                self.sessionid,
                level,
                message,
            )

    def __Go_to_by_jump_succes_and_error__(self, returncode):
        """
        Evaluate branching rules based on a return code.

        Logic overview:
        ----------------
        1. Normalize the return code to an integer.
        If invalid → default to 0 and log WARNING.

        2. Evaluate all keys in self.workingstep starting with:
            "gotoreturncode@<condition>"

        Supported condition syntaxes:

        Simple comparisons:
            n               → equivalent to == n
            ==n, =n         → equal to n
            !=n, !n         → different from n
            <n, <=n
            >n, >=n

        Interval comparisons (comma separator required):
            INn1,n2         → n1 <= returncode <= n2
            OUTn1,n2        → returncode < n1 OR returncode > n2

        Notes:
        - Interval separator MUST be a comma.
        - Negative numbers are supported.
        - Conditions are evaluated in declaration order.
        - First matching condition triggers a jump.
        - Invalid conditions are ignored but logged as WARNING
            and notified to Deployment manager.

        3. If no condition matches:
            - If returncode == 0 → jump to END_SUCCESS
            - Otherwise → jump to next step in sequence

        Returns:
            True  → a jump was executed
            False → no jump possible
        """

        logger = logging.getLogger()
        self.__log_and_notify__(
            "debug", f"[GoTo] Received return code: {returncode}", tofile=False
        )

        # ==========================================================
        # Package presence check (notification level only)
        # ==========================================================
        # package_uuid = self.workingstep.get("packageuuid")
        #
        # if not package_uuid:
        #     logger.warning("[GoTo] Missing package UUID in working step.")
        #
        #     self.__affiche_message(
        #         f'[{self.data["name"]}]-[{self.workingstep["step"]}]: '
        #         f'WARNING - Missing package UUID in working step.',
        #         module="Deployment | Execution | Warning",
        #     )

        # ==========================================================
        # 1️⃣ Normalize return code
        # ==========================================================
        try:
            returncode = int(returncode)
        except (TypeError, ValueError):
            logger.warning(
                "Deployment %s step %s returned a code that is not a number, %r, 0 used instead",
                self.sessionid,
                self.workingstep["step"],
                returncode,
            )

            self.__affiche_message(
                f'[{self.data["name"]}]-[{self.workingstep["step"]}]: '
                f'WARNING - Invalid return code "{returncode}" received. '
                f'Defaulting to 0.',
                module="Deployment | Execution | Warning",
            )

            returncode = 0
        self.__log_and_notify__(
            "debug", f"[GoTo] Normalized return code: {returncode}", tofile=False
        )
        trace = [f"return code {returncode}"]

        self.workingstep["completed"] = True
        self.workingstep["successed"] = True

        # ==========================================================
        # 2️⃣ Comparison operators
        # ==========================================================
        operators = {
            "=": lambda a, b: a == b,
            "==": lambda a, b: a == b,
            "!=": lambda a, b: a != b,
            "!": lambda a, b: a != b,
            ">": lambda a, b: a > b,
            "<": lambda a, b: a < b,
            ">=": lambda a, b: a >= b,
            "<=": lambda a, b: a <= b,
        }

        # ==========================================================
        # 3️⃣ Evaluate gotoreturncode@ conditions
        # ==========================================================
        for key in self.workingstep:

            if not key.startswith("gotoreturncode@"):
                continue

            condition_part = key.split("@", 1)[1].strip()

            # ======================================================
            # 3.1️⃣ Interval handling
            # ======================================================
            if condition_part.upper().startswith(("IN", "OUT")):

                interval_match = re.match(
                    r'^(IN|OUT)\s*(-?\d+)\s*,\s*(-?\d+)$',
                    condition_part,
                    re.IGNORECASE,
                )

                if not interval_match:
                    logger.warning(
                        "Deployment %s step %s has an unreadable return code interval %s, condition ignored",
                        self.sessionid,
                        self.workingstep["step"],
                        condition_part,
                    )

                    self.__affiche_message(
                        f'[{self.data["name"]}]-[{self.workingstep["step"]}]: '
                        f'WARNING - Invalid interval format "{condition_part}". '
                        f'Expected INn1,n2 or OUTn1,n2.',
                        module="Deployment | Execution | Warning",
                    )
                    continue

                op_symbol = interval_match.group(1).upper()
                start = int(interval_match.group(2))
                end = int(interval_match.group(3))

                self.__log_and_notify__(
                    "debug",
                    f"[GoTo] Interval detected: {op_symbol} {start},{end}",
                    tofile=False,
                )
                if start > end:
                    logger.warning(
                        "Deployment %s step %s has a return code interval %s whose start is above its end, condition ignored",
                        self.sessionid,
                        self.workingstep["step"],
                        condition_part,
                    )

                    self.__affiche_message(
                        f'[{self.data["name"]}]-[{self.workingstep["step"]}]: '
                        f'WARNING - Invalid interval "{condition_part}" '
                        f'(start greater than end).',
                        module="Deployment | Execution | Warning",
                    )
                    continue

                matched = (
                    start <= returncode <= end
                    if op_symbol == "IN"
                    else returncode < start or returncode > end
                )

                if matched:
                    self.__log_and_notify__(
                        "debug",
                        f"[GoTo] Interval MATCHED → Jumping to '{self.workingstep[key]}'",
                        tofile=False,
                    )
                    trace.append(f'condition "{op_symbol} {start},{end}" matched')
                    return self.__jump_to_label__(self.workingstep[key], trace)

                self.__log_and_notify__(
                    "debug", "[GoTo] Interval NOT matched", tofile=False
                )
                trace.append(f'condition "{op_symbol} {start},{end}" not matched')
                continue

            # ======================================================
            # 3.2️⃣ Simple comparison
            # ======================================================
            if condition_part.lstrip("-").isdigit():
                op_symbol = "=="
                value = int(condition_part)
                self.__log_and_notify__(
                    "debug",
                    f"[GoTo] Default equality comparison: == {value}",
                    tofile=False,
                )
            else:
                match = re.match(
                    r'(==|!=|>=|<=|>|<|=|!)?\s*(-?\d+)$',
                    condition_part,
                )

                if not match:
                    logger.warning(
                        "Deployment %s step %s has an unreadable return code condition %s, condition ignored",
                        self.sessionid,
                        self.workingstep["step"],
                        condition_part,
                    )

                    self.__affiche_message(
                        f'[{self.data["name"]}]-[{self.workingstep["step"]}]: '
                        f'WARNING - Invalid condition format "{condition_part}".',
                        module="Deployment | Execution | Warning",
                    )
                    continue

                op_symbol = match.group(1) or "=="
                value = int(match.group(2))

                if op_symbol not in operators:
                    logger.warning(
                        "Deployment %s step %s uses an unknown operator %s in return code condition %s, condition ignored",
                        self.sessionid,
                        self.workingstep["step"],
                        op_symbol,
                        condition_part,
                    )

                    self.__affiche_message(
                        f'[{self.data["name"]}]-[{self.workingstep["step"]}]: '
                        f'WARNING - Unsupported operator "{op_symbol}" '
                        f'in condition "{condition_part}".',
                        module="Deployment | Execution | Warning",
                    )
                    continue

                self.__log_and_notify__(
                    "debug",
                    f"[GoTo] Operator detected: {op_symbol} {value}",
                    tofile=False,
                )

            # ======================================================
            # 3.3️⃣ Evaluate operator
            # ======================================================
            if operators[op_symbol](returncode, value):
                self.__log_and_notify__(
                    "debug",
                    f"[GoTo] Condition MATCHED → Jumping to '{self.workingstep[key]}'",
                    tofile=False,
                )
                trace.append(f'condition "{op_symbol} {value}" matched')
                return self.__jump_to_label__(self.workingstep[key], trace)

            self.__log_and_notify__(
                "debug", "[GoTo] Condition NOT matched", tofile=False
            )
            trace.append(f'condition "{op_symbol} {value}" not matched')

        # ==========================================================
        # 4️⃣ No condition matched
        # ==========================================================
        # politique decider
        # self.__log_and_notify__("debug","[GoTo] No explicit condition matched.")
        #
        # if self.__jump_on_returncode_success__(returncode):
        #     self.__log_and_notify__("debug","[GoTo] Jump executed via __jump_on_returncode_success__.")
        #     return True

        self.__log_and_notify__(
            "debug", "[GoTo] Attempting jump to next step.", tofile=False
        )
        result = self.__jump_to_next_step__(trace)

        if not result:
            logger.error(
                "Deployment %s of package %s has no step to go to after step %s",
                self.sessionid,
                self.__package_label__(),
                self.workingstep["step"],
            )
            self.__affiche_message(
                f'[{self.data["name"]}]-[{self.workingstep["step"]}]: '
                f'ERROR - No valid jump destination found.',
                module="Deployment | Execution | Error",
            )

        return result


    def __Go_to_by_jump__(self, result):
        if "goto" in self.workingstep:
            self.__search_Next_step_int__(self.workingstep["goto"])
            self.__execstep__()
            return True
        elif "gotoyes" in self.workingstep and result == "yes":
            # goto Faire directement reboot
            self.__search_Next_step_int__(self.workingstep["gotoyes"])
            self.__execstep__()
            return True
        elif "gotono" in self.workingstep and result == "no":
            # goto attendre pour Faire reboot
            self.__search_Next_step_int__(self.workingstep["gotono"])
            self.__execstep__()
            return True
        elif "gotoopen" in self.workingstep and result == "open":
            # goto attendre pour Faire reboot
            self.__search_Next_step_int__(self.workingstep["gotoopen"])
            self.__execstep__()
            return True
        elif "gotosave" in self.workingstep and result == "save":
            # goto attendre pour Faire reboot
            self.__search_Next_step_int__(self.workingstep["gotosave"])
            self.__execstep__()
            return True
        elif "gotocancel" in self.workingstep and result == "cancel":
            # goto attendre pour Faire reboot
            self.__search_Next_step_int__(self.workingstep["gotocancel"])
            self.__execstep__()
            return True
        elif "gotoclose" in self.workingstep and result == "close":
            # goto attendre pour Faire reboot
            self.__search_Next_step_int__(self.workingstep["gotoclose"])
            self.__execstep__()
            return True
        elif "gotodiscard" in self.workingstep and result == "discard":
            # goto attendre pour Faire reboot
            self.__search_Next_step_int__(self.workingstep["gotodiscard"])
            self.__execstep__()
            return True
        elif "gotoapply" in self.workingstep and result == "apply":
            # goto attendre pour Faire reboot
            self.__search_Next_step_int__(self.workingstep["gotoapply"])
            self.__execstep__()
            return True
        elif "gotoreset" in self.workingstep and result == "reset":
            # goto attendre pour Faire reboot
            self.__search_Next_step_int__(self.workingstep["gotoreset"])
            self.__execstep__()
            return True
        elif "gotorestoreDefaults" in self.workingstep and result == "restoreDefaults":
            # goto attendre pour Faire reboot
            self.__search_Next_step_int__(self.workingstep["gotorestoreDefaults"])
            self.__execstep__()
            return True
        elif "gotoabort" in self.workingstep and result == "abort":
            # goto attendre pour Faire reboot
            self.__search_Next_step_int__(self.workingstep["gotoabort"])
            self.__execstep__()
            return True
        elif "gotoretry" in self.workingstep and result == "retry":
            # goto attendre pour Faire reboot
            self.__search_Next_step_int__(self.workingstep["gotoretry"])
            self.__execstep__()
            return True
        elif "gotoignore" in self.workingstep and result == "ignore":
            # goto attendre pour Faire reboot
            self.__search_Next_step_int__(self.workingstep["gotoignore"])
            self.__execstep__()
            return True
        else:
            return False

    def __alternatefolder(self):
        if "packageuuid" in self.workingstep:
            self.workingstep["packageuuid"] = self.replaceTEMPLATE(
                self.workingstep["packageuuid"]
            )
            directoryworking = os.path.join(
                managepackage.packagedir(), self.workingstep["packageuuid"]
            )
            if os.path.isdir(directoryworking):
                os.chdir(directoryworking)
                self.workingstep["pwd"] = os.getcwd()
                self.__affiche_message(
                    f'[{self.data["name"]}]-[{self.workingstep["step"]}]: Using package folder {self.workingstep["packageuuid"]}',
                    module="Deployment | Execution | Warning",
                )
            else:
                self.__affiche_message(
                    "[%s]-[%s]: Warning : Requested package "
                    "directory missing!!!:  %s"
                    % (
                        self.data["name"],
                        self.workingstep["step"],
                        self.workingstep["packageuuid"],
                    ),
                    module="Deployment | Execution | Warning",
                )
        self.workingstep["pwd"] = os.getcwd()
        self.__affiche_message(
            f'[{self.data["name"]}]-[{self.workingstep["step"]}]: Current directory {self.workingstep["pwd"]}',
            module="Deployment | Execution | Notification",
        )

    # --------------------------------------------------#
    # DEFINITIONS OF EXISTING ACTIONS FOR A DESCRIPTOR###
    # --------------------------------------------------#

    def action_pwd_package(self):
        """
        {
                "action": "action_pwd_package",
                "step": 0,
                "packageuuid" : ""  obtionnel
        }
        """
        try:
            if self.__terminateifcompleted__(self.workingstep):
                return
            self.__protected()
            self.__action_completed__(self.workingstep)
            self.__alternatefolder()
            self.steplog()
            self.__Etape_Next_in__()
        except Exception as e:
            logger.exception(
                "Deployment %s stopped by an unexpected error in action_pwd_package at step %s",
                self.sessionid,
                self.workingstep["step"],
            )
            self.terminate(
                -1,
                False,
                f'end error in action_pwd_package step {self.workingstep["step"]}',
            )
            self.__affiche_message(
                f'[{self.data["name"]}] - [{self.workingstep["step"]}]: Error action_pwd_package : {str(e)}',
                module="Deployment | Execution | Error",
            )

    def action_section_install(self):
        """
        {
                "action": "action_section_install",
                "step": 1
        }
        """
        try:
            if self.__terminateifcompleted__(self.workingstep):
                return
            if "section" in self.parameterdynamic:
                strsection = str(self.parameterdynamic["section"]).upper()
                self.__affiche_message(
                    f'[{self.data["name"]}]-[{self.workingstep["step"]}]: End of section {strsection}',
                    module="Deployment | Execution",
                )
            # goto succes
            self.__search_Next_step_int__(
                self.descriptorsection["actionsuccescompletedend"]
            )
            self.__execstep__()
            return
        except Exception as e:
            logger.exception(
                "Deployment %s stopped by an unexpected error in action_section_install at step %s",
                self.sessionid,
                self.workingstep["step"],
            )
            self.terminate(
                -1,
                False,
                f'end error in action_section_install step {self.workingstep["step"]}',
            )
            self.__affiche_message(
                f'[{self.data["name"]}] - [{self.workingstep["step"]}]: Error action_section_install : {str(e)}',
                module="Deployment | Execution | Error",
            )

    def action_section_uninstall(self):
        """
        {
                "action": "action_section_uninstall",
                "step": 1
        }
        """
        try:
            if self.__terminateifcompleted__(self.workingstep):
                return
            if "section" in self.parameterdynamic:
                strsection = str(self.parameterdynamic["section"]).upper()
                self.__affiche_message(
                    f'[{self.data["name"]}]-[{self.workingstep["step"]}]: End of section {strsection}',
                    module="Deployment | Execution",
                )
            # goto succes
            self.__search_Next_step_int__(
                self.descriptorsection["actionsuccescompletedend"]
            )
            self.__execstep__()
            return
        except Exception as e:
            logger.exception(
                "Deployment %s stopped by an unexpected error in action_section_uninstall at step %s",
                self.sessionid,
                self.workingstep["step"],
            )
            self.terminate(
                -1,
                False,
                f'end error in action_section_uninstall step {self.workingstep["step"]}',
            )
            self.__affiche_message(
                f'[{self.data["name"]}] - [{self.workingstep["step"]}]: Error action_section_uninstall : {str(e)}',
                module="Deployment | Execution | Error",
            )

    def action_section_update(self):
        """
        {
                "action": "action_section_update",
                "step": 1
        }
        """
        try:
            if self.__terminateifcompleted__(self.workingstep):
                return
            if "section" in self.parameterdynamic:
                strsection = str(self.parameterdynamic["section"]).upper()
                self.__affiche_message(
                    f'[{self.data["name"]}]-[{self.workingstep["step"]}]: End of section {strsection}',
                    module="Deployment | Execution",
                )
            # goto succes
            self.__search_Next_step_int__(
                self.descriptorsection["actionsuccescompletedend"]
            )
            self.__execstep__()
            return
        except Exception as e:
            logger.exception(
                "Deployment %s stopped by an unexpected error in action_section_update at step %s",
                self.sessionid,
                self.workingstep["step"],
            )
            self.terminate(
                -1,
                False,
                f'end error in action_section_update step {self.workingstep["step"]}',
            )
            self.__affiche_message(
                f'[{self.data["name"]}] - [{self.workingstep["step"]}]: Error action_section_update : {str(e)}',
                module="Deployment | Execution | Error",
            )

    def action_section_launch(self):
        """
        {
                "action": "action_section_launch",
                "step": 1
        }
        """
        try:
            if self.__terminateifcompleted__(self.workingstep):
                return
            if "section" in self.parameterdynamic:
                strsection = str(self.parameterdynamic["section"]).upper()
                self.__affiche_message(
                    f'[{self.data["name"]}]-[{self.workingstep["step"]}]: End of section {strsection}',
                    module="Deployment | Execution",
                )
            # goto succes
            self.__search_Next_step_int__(
                self.descriptorsection["actionsuccescompletedend"]
            )
            self.__execstep__()
            return
        except Exception as e:
            logger.exception(
                "Deployment %s stopped by an unexpected error in action_section_launch at step %s",
                self.sessionid,
                self.workingstep["step"],
            )
            self.terminate(
                -1,
                False,
                f'end error in action_section_launch step {self.workingstep["step"]}',
            )
            self.__affiche_message(
                f'[{self.data["name"]}] - [{self.workingstep["step"]}]: Error action_section_launch : {str(e)}',
                module="Deployment | Execution | Error",
            )

    def action_comment(self):
        """
        {
                "action": "action_comment",
                "step": n,
                "comment" : "salut la compagnie"
        }
        """
        try:
            if self.__terminateifcompleted__(self.workingstep):
                return
            self.__protected()
            self.__action_completed__(self.workingstep)
            if "comment" in self.workingstep:
                self.workingstep["comment"] = self.replaceTEMPLATE(
                    self.workingstep["comment"]
                )
            else:
                self.workingstep["comment"] = "no comment user"
            self.__affiche_message(
                f'[{self.data["name"]}]-[{self.workingstep["step"]}]: User comment : {self.workingstep["comment"]}',
                module="Deployment | Execution",
            )

            self.steplog()
            self.__Etape_Next_in__()
        except Exception as e:
            logger.exception(
                "Deployment %s stopped by an unexpected error in action_comment at step %s",
                self.sessionid,
                self.workingstep["step"],
            )
            self.terminate(
                -1,
                False,
                f'end error in action_comment step {self.workingstep["step"]}',
            )
            self.__affiche_message(
                f'[{self.data["name"]}] - [{self.workingstep["step"]}]: Error action_comment : {str(e)}',
                module="Deployment | Execution | Error",
            )

    def action_set_environ(self):
        """
        {
                "action": "action_set_environ",
                "step": 0,
                "environ" : {"PLIP22" : "plop"  }
        }
        """
        try:
            if self.__terminateifcompleted__(self.workingstep):
                return
            self.__action_completed__(self.workingstep)
            if "environ" in self.workingstep:
                if isinstance(self.workingstep["environ"], dict):
                    for z in self.workingstep["environ"]:
                        a = self.replaceTEMPLATE(z)
                        b = self.replaceTEMPLATE(self.workingstep["environ"][a])
                        os.environ[a] = b
                        self.__affiche_message(
                            f'[{self.data["name"]}]-[{self.workingstep["step"]}] : Set environment parameter {a} = {b}',
                            module="Deployment | Error | Execution",
                        )
            self.steplog()
            self.__Etape_Next_in__()
        except Exception as e:
            logger.exception(
                "Deployment %s stopped by an unexpected error in action_set_environ at step %s",
                self.sessionid,
                self.workingstep["step"],
            )
            self.terminate(
                -1,
                False,
                f'end error in action_set_environ step {self.workingstep["step"]}',
            )
            self.__affiche_message(
                f'[{self.data["name"]}]-[{self.workingstep["step"]}]: Error action_set_environ ',
                module="Deployment | Error | Execution",
            )

    def action_set_config_file(self):
        """
        {
                "action": "action_set_config_file",
                "step": 0,
                "set" : "add@__@agentconf@__@global@__@log_level@__@DEBUG" or "del@__@agentconf@__@global@__@log_level"
        }
        """
        try:
            if self.__terminateifcompleted__(self.workingstep):
                return
            self.__action_completed__(self.workingstep)
            if "set" in self.workingstep:
                self.workingstep["set"] = base64.b64decode(self.workingstep["set"])
                # now b64encode and b64decode use bytes instead of str
                self.workingstep["set"] = self.workingstep["set"].decode("utf-8")
                if isinstance(self.workingstep["set"], str):
                    self.workingstep["set"] = str(self.workingstep["set"])
                    if self.workingstep["set"] != "":
                        dataconfiguration = self.workingstep["set"].split("@__@")
                        if len(dataconfiguration) > 0 and dataconfiguration[
                            0
                        ].lower() in ["add", "del"]:
                            # traitement configuration.
                            if not setconfigfile(dataconfiguration):
                                self.__affiche_message(
                                    f'[{self.data["name"]}]-[{self.workingstep["step"]}] : Error setting configuration option {self.workingstep["set"]}',
                                    module="Deployment | Error | Configuration",
                                )
                            else:
                                self.__affiche_message(
                                    f'[{self.data["name"]}]-[{self.workingstep["step"]}] : Set configuration option {self.workingstep["set"]}',
                                    module="Deployment | Notify | Configuration",
                                )
            self.steplog()
            self.__Etape_Next_in__()
        except Exception as e:
            logger.exception(
                "Deployment %s stopped by an unexpected error in action_set_config_file at step %s",
                self.sessionid,
                self.workingstep["step"],
            )
            self.terminate(
                -1,
                False,
                f'end error in action_set_config_file step {self.workingstep["step"]}',
            )
            self.__affiche_message(
                f'[{self.data["name"]}]-[{self.workingstep["step"]}]: Error action_set_config_file ',
                module="Deployment | Error | Execution",
            )

    def action_no_operation(self):
        """
        {
                "action": "action_no_operation",
                "step": n,
                "environ" : {"PLIP22" : "plop" ,"kk" }
        }
        """
        try:
            if self.__terminateifcompleted__(self.workingstep):
                return
            self.__action_completed__(self.workingstep)
            self.steplog()
            self.__Etape_Next_in__()
        except Exception as e:
            logger.exception(
                "Deployment %s stopped by an unexpected error in action_no_operation at step %s",
                self.sessionid,
                self.workingstep["step"],
            )
            self.terminate(
                -1,
                False,
                f'end error in action_no_operation step {self.workingstep["step"]}',
            )
            self.__affiche_message(
                f'[{self.data["name"]}]-[{self.workingstep["step"]}]: Error action_no_operation',
                module="Deployment | Error | Execution",
            )

    def action_unzip_file(self):
        """
        unzip file from python
        descriptor type
        {
            "step" : intnb,
            "action" : "action_unzip_file",
            "filename" : "namefile",
            "pathdirectorytounzip" : "pathdirextract",
            "@resultcommand": "",
            "packageuuid" : ""

        }
        filename if current directory or pathfilename
        optionnel
            @resultcommand list files
            10@lastlines 10 last lines
            10@firstlines 10 first lines
            succes
            error
            goto
        """
        try:
            if self.__terminateifcompleted__(self.workingstep):
                return
            self.__action_completed__(self.workingstep)
            self.workingstep["filename"] = self.replaceTEMPLATE(
                self.workingstep["filename"]
            )
            self.workingstep["pwd"] = ""
            if os.path.isdir(self.datasend["data"]["pathpackageonmachine"]):
                os.chdir(self.datasend["data"]["pathpackageonmachine"])
                self.workingstep["pwd"] = os.getcwd()
            self.__protected()
            self.__alternatefolder()
            zip_ref = zipfile.ZipFile(self.workingstep["filename"], "r")
            if "pathdirectorytounzip" not in self.workingstep:
                self.workingstep["pathdirectorytounzip"] = self.replaceTEMPLATE(".")
                zip_ref.extractall(self.datasend["data"]["pathpackageonmachine"])
            else:
                self.workingstep["pathdirectorytounzip"] = self.replaceTEMPLATE(
                    self.workingstep["pathdirectorytounzip"]
                )
                zip_ref.extractall(self.workingstep["pathdirectorytounzip"])
            listname = zip_ref.namelist()
            self.__resultinfo__(self.workingstep, listname)
            zip_ref.close()
            self.__affiche_message(
                f'[{self.data["name"]}]-[{self.workingstep["step"]}]: Extracting {self.workingstep["filename"]} to directory {self.workingstep["pathdirectorytounzip"]}',
                module="Deployment | Error | Execution",
            )
            self.steplog()
            if "goto" in self.workingstep:
                self.__search_Next_step_int__(self.workingstep["goto"])
                self.__execstep__()
                return

            if "succes" in self.workingstep:
                # goto succes
                self.__search_Next_step_int__(self.workingstep["succes"])
                self.__execstep__()
            else:
                self.__Etape_Next_in__()
        except Exception as e:
            self.workingstep["@resultcommand"] = traceback.format_exc()
            logger.error(
                "Deployment %s failed to extract an archive at step %s: %s",
                self.sessionid,
                self.workingstep["step"],
                e,
            )
            self.__affiche_message(
                f'[{self.data["name"]}]-[{self.workingstep["step"]}]: Error extracting {self.workingstep["filename"]} to directory {self.workingstep["pathdirectorytounzip"]}',
                module="Deployment | Error | Execution",
            )
            if "error" in self.workingstep:
                self.__search_Next_step_int__(self.workingstep["error"])
                self.__execstep__()
            else:
                self.__Etape_Next_in__()

    def actionprocessscript(self):
        """
        Executes a command, retrieves its return code and output, and directs the flow to the appropriate next step.

        - Executes the command specified in `workingstep` with a defined timeout.
        - Processes the command output and return code, storing results as specified in the package descriptor.
        - Directs to the next step based on the return code, using predefined rules in the descriptor or default success/error paths.
        """
        try:
            if self.__terminateifcompleted__(self.workingstep):
                return
            self.workingstep["command"] = isBase64tostring(self.workingstep["command"])
            # HTML form textareas post scripts with CRLF; normalize to LF so
            # unix shells don't choke on the \r (Windows tolerates LF just fine).
            self.workingstep["command"] = self.workingstep["command"].replace(
                "\r\n", "\n"
            )
            self.workingstep["command"] = self.replaceTEMPLATE(
                self.workingstep["command"]
            )

            # Generic PLUGIN_CALL dispatch
            _pc_match = re.search(r"@@@DEPLOY_ACTION_PLUGIN_CALL_([^@]+)@@@",
                                  self.workingstep["command"])
            if _pc_match:
                if self.__handle_plugin_call_marker(_pc_match.group(1).strip().lower()):
                    return

            if "timeout" not in self.workingstep:
                try:
                    self.workingstep["timeout"] = int(
                        self.objectxmpp.config.default_timeout
                    )
                except BaseException:
                    self.workingstep["timeout"] = 800
                logger.debug(
                    "Deployment %s step %s has no timeout, %s seconds used",
                    self.sessionid,
                    self.workingstep["step"],
                    self.workingstep["timeout"],
                )
            else:
                try:
                    self.workingstep["timeout"] = int(self.workingstep["timeout"])
                except BaseException:
                    self.workingstep["timeout"] = 800
                    logger.warning(
                        "Deployment %s step %s has a timeout that is not a number, %s seconds used",
                        self.sessionid,
                        self.workingstep["step"],
                        self.workingstep["timeout"],
                    )
            # working Step recup from process et session
            self.__protected(self.workingstep["timeout"])
            self.workingstep["pwd"] = ""
            if os.path.isdir(self.datasend["data"]["pathpackageonmachine"]):
                os.chdir(self.datasend["data"]["pathpackageonmachine"])
                self.workingstep["pwd"] = os.getcwd()

            self.__alternatefolder()
            # Execute the order and recover the return code and the output
            code_return, output_lines = (
                self.objectxmpp.process_on_end_send_message_xmpp.add_processcommand(
                    self.workingstep["command"],
                    self.datasend,
                    self.objectxmpp.boundjid.bare,
                    self.objectxmpp.boundjid.bare,
                    self.workingstep["timeout"],
                    self.workingstep["step"],
                )
            )

            # Indicate the return code and process the results
            self.workingstep["codereturn"] = code_return
            # Apply __Reultinfo__ to treat the results of the order
            self.__resultinfo__(self.workingstep, output_lines)
            self.steplog()

            if code_return == 0:
                self.__Go_to_by_jump_succes_and_error__(code_return)
            else:
                if f"gotoreturncode@{code_return}" in self.workingstep:
                    self.__Go_to_by_jump_succes_and_error__(code_return)
                else:
                    self.__Go_to_by_jump_succes_and_error__(code_return)

        except Exception as e:
            logger.exception(
                "Deployment %s stopped by an unexpected error in actionprocessscript at step %s",
                self.sessionid,
                self.workingstep["step"],
            )
            self.terminate(
                -1,
                False,
                f'end error in actionprocessscript step {self.workingstep["step"]}',
            )
            self.__affiche_message(
                f'[{self.data["name"]}]-[{self.workingstep["step"]}]: Error in actionprocessscript step',
                module="Deployment | Error | Execution",
            )

    def action_command_natif_shell(self):
        """information
        "@resultcommand or nb@lastlines or nb@firstlines": "",
        "action": "action_command_natif_shell",
        "codereturn": "",
        "command": "ls",
        "error": "END",
        "step": "1",
        "succes": 3
        timeout
        """
        try:
            if self.__terminateifcompleted__(self.workingstep):
                return
            self.workingstep["command"] = self.replaceTEMPLATE(
                self.workingstep["command"]
            )

            # Generic PLUGIN_CALL dispatch
            _pc_match2 = re.search(r"@@@DEPLOY_ACTION_PLUGIN_CALL_([^@]+)@@@",
                                   self.workingstep["command"])
            if _pc_match2:
                if self.__handle_plugin_call_marker(_pc_match2.group(1).strip().lower()):
                    return

            # self.objectxmpp.logtopulse("action_command_natif_shell")
            # todo si action deja faite return
            if "timeout" not in self.workingstep:
                self.workingstep["timeout"] = 15
                logger.debug(
                    "Deployment %s step %s has no timeout, %s seconds used",
                    self.sessionid,
                    self.workingstep["step"],
                    self.workingstep["timeout"],
                )
            self.__protected(self.workingstep["timeout"])
            re = shellcommandtimeout(
                self.workingstep["command"], self.workingstep["timeout"]
            ).run()
            self.__action_completed__(self.workingstep)
            self.workingstep["codereturn"] = re["codereturn"]
            result = [x.strip("\n") for x in re["result"] if x != ""]
            self.__resultinfo__(self.workingstep, result)
            self.__affiche_message(
                f'[{self.data["name"]}] - [{self.workingstep["step"]}]: Error code {self.workingstep["codereturn"]} for command : {self.workingstep["command"]} ',
                module="Deployment | Error | Execution",
            )
            self.steplog()
            if self.__Go_to_by_jump_succes_and_error__(re["codereturn"]):
                return
            self.__Etape_Next_in__()
            return
        except Exception as e:
            logger.exception(
                "Deployment %s hit an unexpected error in action_command_natif_shell at step %s",
                self.sessionid,
                self.workingstep["step"],
            )
            if re["codereturn"] != 0 and "error" in self.workingstep:
                self.__search_Next_step_int__(self.workingstep["succes"])
                self.__execstep__()
                return
            self.terminate(
                -1,
                False,
                f'end error in action_command_natif_shell step {self.workingstep["step"]}',
            )
            self.objectxmpp.xmpplog(
                "[%s]-[%s]: Error action_command_natif_shell"
                % (self.data["name"], self.workingstep["step"]),
                type="deploy",
                sessionname=self.sessionid,
                priority=self.workingstep["step"],
                action="xmpplog",
                who=self.objectxmpp.boundjid.bare,
                how="",
                why=self.data["name"],
                module="Deployment | Error | Execution",
                date=None,
                fromuser=self.data["login"],
                touser="",
            )

    def action_command_natif(self):
        """Backward-compatible alias for action_command_natif_shell."""
        return self.action_command_natif_shell()

    def __clean_protected(self):
        dir_reprise_session = os.path.join(
            os.path.dirname(os.path.realpath(__file__)), "INFOSTMP", "REPRISE"
        )
        filelistprotected = [
            os.path.join(dir_reprise_session, x)
            for x in os.listdir(dir_reprise_session)
            if os.path.isfile(os.path.join(dir_reprise_session, x))
            and x.endswith(self.sessionid)
            and x.startswith("medulla_protected")
        ]
        for t in filelistprotected:
            if os.path.isfile(t):
                os.remove(t)

    def __protected(self, timeout=3600):
        self.__clean_protected()
        if int(timeout) < 3600:
            timeout = 3600
        if "reprise" not in self.workingstep:
            self.workingstep["reprise"] = 0
            self.workingstep["protected"] = int(time.time()) + int(timeout)
            namefile = f'medulla_protected@_@{self.workingstep["protected"]}@_@{timeout}@_@{self.workingstep["step"]}@_@{self.sessionid}'
            self.__sauvedatasessionrepriseinterface(namefile, self.datasend)

    def actionprocessscriptfile(self):
        """
        {
                "step": intnb,
                "action": "actionprocessscriptfile",
                "typescript": "",
                "script" :  "",
                "suffix" : "",
                "bang" : "",
                "codereturn": "",
                "timeout": 900,
                "error": 5,
                "success": 3,
                "@resultcommand": "",
                "packageuuid" : ""
        }
        bang et suffix sont prioritaire sur ceux trouver depuis le typescript
        title action is Execute script
        script is copy in file in temp.
        execution of temp file

        typescript list python, tcl,

        """

        suffix = None
        shebang = None
        commandtype = ""

        if sys.platform.startswith("win"):
            # exec for power shell " powershell -executionpolicy bypass -File
            # <ton_script_ps1>"
            extensionscriptfile = {
                "python": {"suffix": "py", "bang": "#!/usr/bin/python"},
                "visualbasicscript": {"suffix": "vbs", "bang": ""},
                "Batch": {"suffix": "bat", "bang": ""},
                "powershell": {
                    "suffix": "ps1",
                    "bang": "",
                    "commandtype": "powershell -executionpolicy bypass -File ",
                },
            }
        elif sys.platform.startswith("linux"):
            extensionscriptfile = {
                "python": {
                    "suffix": "py",
                    "bang": "#!/usr/bin/python",
                    "commandtype": "python",
                },
                "Batch": {
                    "suffix": "sh",
                    "bang": "#!/bin/bash",
                    "commandtype": "/bin/bash ",
                },
                "unixKornshell": {
                    "suffix": "ksh",
                    "bang": "#!/bin/ksh",
                    "commandtype": "/bin/ksh",
                },
                "unixCshell": {
                    "suffix": "csh",
                    "bang": "#!/bin/csh",
                    "commandtype": "/bin/csh ",
                },
            }
        elif sys.platform.startswith("darwin"):
            extensionscriptfile = {
                "python": {
                    "suffix": "py",
                    "bang": "#!/usr/bin/python",
                    "commandtype": "python",
                },
                "Batch": {
                    "suffix": "sh",
                    "bang": "#!/bin/bash",
                    "commandtype": "/bin/bash",
                },
                "unixKornshell": {
                    "suffix": "ksh",
                    "bang": "#!/bin/ksh",
                    "commandtype": "/bin/ksh",
                },
                "unixCshell": {
                    "suffix": "csh",
                    "bang": "#!/bin/csh",
                    "commandtype": "/bin/csh",
                },
            }

        try:
            if self.__terminateifcompleted__(self.workingstep):
                return
            # The step rewrites its script below: keep the source for a second run
            if "script_source" in self.workingstep:
                self.workingstep["script"] = self.workingstep["script_source"]
            else:
                self.workingstep["script_source"] = self.workingstep["script"]
            self.workingstep["script"] = isBase64tostring(self.workingstep["script"])
            # HTML form textareas post scripts with CRLF; normalize to LF so
            # unix shells don't choke on the \r (Windows tolerates LF just fine).
            self.workingstep["script"] = self.workingstep["script"].replace(
                "\r\n", "\n"
            )
            self.workingstep["script"] = self.replaceTEMPLATE(
                self.workingstep["script"]
            )

            # Generic PLUGIN_CALL dispatch
            _pc_match3 = re.search(r"@@@DEPLOY_ACTION_PLUGIN_CALL_([^@]+)@@@",
                                   self.workingstep["script"])
            if _pc_match3:
                if self.__handle_plugin_call_marker(_pc_match3.group(1).strip().lower()):
                    return

            if "timeout" not in self.workingstep:
                self.workingstep["timeout"] = 900
                logger.debug(
                    "Deployment %s step %s has no timeout, %s seconds used",
                    self.sessionid,
                    self.workingstep["step"],
                    self.workingstep["timeout"],
                )
            else:
                self.workingstep["timeout"] = float(self.workingstep["timeout"])

            self.workingstep["pwd"] = ""
            if os.path.isdir(self.datasend["data"]["pathpackageonmachine"]):
                os.chdir(self.datasend["data"]["pathpackageonmachine"])
                self.workingstep["pwd"] = os.getcwd()
            self.__alternatefolder()
            if self.workingstep["typescript"] in extensionscriptfile:
                suffix = extensionscriptfile[self.workingstep["typescript"]]["suffix"]
                shebang = extensionscriptfile[self.workingstep["typescript"]]["bang"]
                if "commandtype" in extensionscriptfile[self.workingstep["typescript"]]:
                    commandtype = extensionscriptfile[self.workingstep["typescript"]][
                        "commandtype"
                    ]

            if "suffix" in self.workingstep and self.workingstep["suffix"] != "":
                # Search sufix and extension for typescript.
                suffix = self.workingstep["suffix"]

            if "bang" in self.workingstep and self.workingstep["bang"] != "":
                # Search sufix and extension for typescript.
                shebang = self.workingstep["bang"]

            self.workingstep["suffix"] = suffix if suffix is not None else ""
            if shebang is not None:
                self.workingstep["bang"] = shebang
                if shebang != "" and not self.workingstep["script"].startswith(
                    self.workingstep["bang"]
                ):
                    self.workingstep["script"] = (
                        self.workingstep["bang"]
                        + os.linesep
                        + self.workingstep["script"]
                    )
            else:
                self.workingstep["bang"] = ""

            self.workingstep["script"] = self.replaceTEMPLATE(
                self.workingstep["script"]
            )
            fd, temp_path = mkstemp(suffix=f".{suffix}")
            # TODO:  See how we deal with \
            st = self.workingstep["script"]

            if sys.platform.startswith("win"):
                encoding = "cp1252"
            else:  # Linux or Mac
                encoding = "utf-8"

            if suffix in ["bat", "ps1"]:
                os.write(fd, st.encode(encoding))
            else:
                os.write(fd, st.replace("\\", "\\\\").encode(encoding))
            os.close(fd)
            self.workingstep["script"] = f"script in temp file : {temp_path}"
            # Create command
            if commandtype is not None:
                command = commandtype + temp_path
            # working Step recup from process et session
            if command != "":
                self.__wait_process_of_previous_run__()
                self.__session_survives_restart__(True)
                code_return, output_lines = (
                    self.objectxmpp.process_on_end_send_message_xmpp.add_processcommand(
                        command,
                        self.datasend,
                        self.objectxmpp.boundjid.bare,
                        self.objectxmpp.boundjid.bare,
                        self.workingstep["timeout"],
                        self.workingstep["step"],
                        on_start=self.__save_running_process__,
                    )
                )
                self.__session_survives_restart__(False)

            # Indicate the return code and process the results
            self.workingstep["codereturn"] = code_return
            # Apply __Reultinfo__ to treat the results of the order
            self.__resultinfo__(self.workingstep, output_lines)
            self.steplog(command)

            if code_return == 0:
                self.__Go_to_by_jump_succes_and_error__(code_return)
            else:
                if f"gotoreturncode@{code_return}" in self.workingstep:
                    self.__Go_to_by_jump_succes_and_error__(code_return)
                else:
                    self.__Go_to_by_jump_succes_and_error__(code_return)

        except Exception as e:
            logger.exception(
                "Deployment %s stopped by an unexpected error in actionprocessscriptfile at step %s",
                self.sessionid,
                self.workingstep["step"],
            )
            self.terminate(
                -1,
                False,
                f'end error in actionprocessscriptfile step {self.workingstep["step"]}',
            )
            self.__affiche_message(
                f'[{self.data["name"]}]-[{self.workingstep["step"]}]: Error in actionprocessscriptfile step',
                module="Deployment | Error | Execution",
            )

    def actionsuccescompletedend(self):
        """
        descriptor type
        {
            "step" : 11,
            "action" : "actionsuccescompletedend",
            "clear" : "True"
            "inventory" : "True"
        }
        clear optionnel option
        if clear is not defini then clear = True
        inventory optionnel option
        if inventory is not defini then inventory = True
        """
        inventory = True
        self.__protected()
        if "inventory" in self.workingstep:
            boolstr = str(self.workingstep["inventory"])
            # status inventory "No inventory / Inventory on change / Forced inventory"
            if boolstr.lower() in {
                "true",
                "1",
                "y",
                "yes",
                "ok",
                "forced",
                "forced inventory",
            }:
                inventory = True
                self.workingstep["actioninventory"] = "forced"

            if boolstr.lower() in {
                "false",
                "0",
                "n",
                "no",
                "ko",
                "non",
                "not" "no inventory",
            }:
                inventory = False
                self.workingstep["actioninventory"] = "noforced"

            if boolstr.lower() in {"Inventory on change", "noforced"}:
                inventory = True
                self.workingstep["actioninventory"] = "noforced"

        if "actioninventory" not in self.workingstep:
            self.workingstep["actioninventory"] = "forced"
        inventoryfile = ""
        clear = True
        if "clear" in self.workingstep:
            if isinstance(self.workingstep["clear"], bool):
                clear = self.workingstep["clear"]
            else:
                self.workingstep["clear"] = str(self.workingstep["clear"])
                if self.workingstep["clear"] == "False":
                    clear = False
        self.__affiche_message(
            f'[{self.data["name"]}]-[{self.workingstep["step"]}] :<span class="log_ok">Execution successful<span>',
            module="Deployment | Error | Execution | Notify",
        )
        if self.__terminateifcompleted__(self.workingstep):
            return
        self.terminate(0, clear, "end success")
        if inventory:
            # genere inventaire et envoi inventaire
            # call plugin inventory pour master.
            if sys.platform.startswith("linux"):
                inventoryfile = os.path.join("/", "tmp", "inventory.txt")
            else:
                inventoryfile = os.path.join(pulseTempDir(), "inventory.txt")
            self.__affiche_message(
                "Starting inventory", module="Deployment | Execution | Inventory"
            )
            try:
                self.objectxmpp.handleinventory(
                    forced=self.workingstep["actioninventory"], sessionid=self.sessionid
                )
            except Exception:
                logger.exception(
                    "Failed to start the inventory after deployment %s", self.sessionid
                )
            # Waiting active generated new inventory
            doinventory = False
            timeinventory = 0
            for indextime in range(48):  # Waiting max 2 minutes
                if os.path.isfile(inventoryfile):
                    doinventory = True
                    timeinventory = (indextime + 1) * 5
                    break
                time.sleep(5)
            if doinventory:
                self.__affiche_message(
                    f"Sending new inventory from {self.objectxmpp.boundjid.bare} : (generated in {timeinventory} s)",
                    module="Deployment | Execution | Inventory",
                )

    def actionerrorcompletedend(self):
        """
        descriptor type
        {
            "step" : 11,
            "action" : "actionerrorcompletedend",
            "clear" : true
        }
        clear optionnel option
        if clear is not defini then clear = True
        """
        clear = True
        if "clear" in self.workingstep and isinstance(self.workingstep["clear"], bool):
            clear = self.workingstep["clear"]
        self.__affiche_message(
            f'[{self.data["name"]}]-[{self.workingstep["step"]}] :<span class="log_err"> Deployment aborted <span>',
            module="Deployment | Error | Execution | Notify",
        )
        if self.__terminateifcompleted__(self.workingstep):
            return
        self.terminate(-1, clear, "end error")

    def actionconfirm(self):
        """
        descriptor type
        {
            "step" : 7,
            "action": "actionconfirm",
            "title" : "titre de la fenetre",
            "query" : "Question demandé",
            "boutontype" :[yes | no | Open | Save | Cancel | Close | Discard | Apply | Reset|  RestoreDefaults |Abort | Retry | Ignore ]
            "icon" :  ["noIcon" |  question | information | warning | critical }
            "goto" : numStep
            "gotoyes" : numStep
            "gotono" :numStep
            "gotoopen": numStep
            "gotosave" :numStep
            "gotocancel" : numStep
            "gotoclose" :numStep
            "gotodiscard" : numStep
            "gotoapply" :numStep
            "gotoreset" :numStep
            "gotorestoreDefaults" :numStep
            "gotoabort":numStep
            "gotoretry":numStep
            "gotoIgnore": numStep
        gotoxxx assure le branchement a l'etape precisé
        # goto est 1 branchement prioritaire non conditionel quelque soit le choix de la doalog box il y a branchement.
        # gotoxxx suivant le choix des boutons, xxx le bouton choix
        #list des boutons possibles

        # bouton yes -> branchement etape pointer par gotoyes
        # bouton no -> branchement etape pointer par gotono

        """
        # composition command
        if "title" not in self.workingstep:
            self.workingstep["title"] = "Confirmation"
        if "icon" not in self.workingstep:
            self.workingstep["icon"] = "information"
        if "query" not in self.workingstep:
            self.workingstep["query"] = "Yes or No"
        if "boutontype" not in self.workingstep:
            self.workingstep["boutontype"] = ["yes", "no"]

        if sys.platform.startswith("linux"):
            try:
                os.environ["DISPLAY"]
                linux_executable_dlg_confirm = "dlg_comfirm_pulse"
                command = (
                    linux_executable_dlg_confirm
                    + " -T "
                    + self.workingstep["title"]
                    + " -I "
                    + self.workingstep["icon"]
                    + " -Q "
                    + self.workingstep["query"]
                    + " -B "
                    + ",".join(self.workingstep["boutontype"])
                )
            except KeyError:
                logger.debug(
                    "Deployment %s step %s cannot show its confirmation, no X server: message sent with wall",
                    self.sessionid,
                    self.workingstep["step"],
                )
                os.system(
                    'echo "'
                    + self.workingstep["title"]
                    + "\n"
                    + self.workingstep["query"]
                    + '\n" | wall'
                )

                self.__Etape_Next_in__()
                return

        elif sys.platform.startswith("win"):
            win_executable_dlg_confirm = "dlg_comfirm_pulse"
            command = (
                win_executable_dlg_confirm
                + " -T "
                + self.workingstep["title"]
                + " -I "
                + self.workingstep["icon"]
                + " -Q "
                + self.workingstep["query"]
                + " -B "
                + ",".join(self.workingstep["boutontype"])
            )
        elif sys.platform.startswith("darwin"):
            Macos_executable_dlg_confirm = "dlg_comfirm_pulse"
            command = (
                Macos_executable_dlg_confirm
                + " -T "
                + self.workingstep["title"]
                + " -I "
                + self.workingstep["icon"]
                + " -Q "
                + self.workingstep["query"]
                + " -B "
                + ",".join(self.workingstep["boutontype"])
            )
        # TODO: si action deja faite return

        # appelle boite de dialog

        logger.debug(
            "Deployment %s step %s shows a confirmation",
            self.sessionid,
            self.workingstep["step"],
        )
        re = (
            command.run(60)
            if isinstance(command, SessionCommand)
            else shellcommandtimeout(command, 60).run()
        )
        self.steplog()
        result = [x.strip("\n") for x in re["result"] if x != ""]
        self.__affiche_message(
            f'[{self.data["name"]}]-[{self.workingstep["step"]}]: Dialog : Response {result[-1]}',
            module="Deployment | Error | Execution",
        )
        if self.__Go_to_by_jump__(result[0]):
            return
        if self.__Go_to_by_jump_succes_and_error__(re["codereturn"]):
            return
        self.__Etape_Next_in__()
        return

    def actionwaitandgoto(self):
        """
        descriptor type
        {
                    "step" : 8,
                    "action": "actionwaitandgoto",
                    "waiting" : 60,
                    "goto" : 7
        }
        """
        try:
            if self.__terminateifcompleted__(self.workingstep):
                return
            # todo si action deja faite return
            if "waiting" not in self.workingstep:
                self.workingstep["waiting"] = "10"
            logger.debug(
                "Deployment %s step %s waits %s seconds",
                self.sessionid,
                self.workingstep["step"],
                self.workingstep["waiting"],
            )
            self.__affiche_message(
                f'[{self.data["name"]}]-[{self.workingstep["step"]}]: Waiting {self.workingstep["waiting"]} s before resuming deployment',
                module="Deployment | Error | Execution",
            )
            time.sleep(int(self.workingstep["waiting"]))
            if "goto" in self.workingstep:
                self.__search_Next_step_int__(self.workingstep["goto"])
                self.__execstep__()
                return True
            self.steplog()
            self.__Etape_Next_in__()
        except Exception:
            logger.exception(
                "Deployment %s stopped by an unexpected error in actionwaitandgoto at step %s",
                self.sessionid,
                self.workingstep["step"],
            )
            self.terminate(
                -1,
                False,
                f'end error in actionwaitandgoto step {self.workingstep["step"]}',
            )
            self.__affiche_message(
                f'[{self.data["name"]}]-[{self.workingstep["step"]}]: Error in descriptor for action waitandgoto ',
                module="Deployment | Error | Execution",
            )

    def actionrestart(self):
        """
        descriptor type :
        {
            "step" : 9,
            "action": "actionrestart"
            "targetrestart" : "AM" or "MA"
        }
        """
        try:
            if self.__terminateifcompleted__(self.workingstep):
                return
            # prepare action suivante # pointe maintenant sur l tape suivante
            self.__next_current_step__()
            self.__action_completed__(self.workingstep)
            # tag this session [reload session] and [execute etape] newly
            # currente step.
            self.__set_backtoworksession__()

            if not (
                "targetrestart" in self.workingstep
                and self.workingstep["targetrestart"] == "AM"
            ):
                self.workingstep["targetrestart"] = "MA"

            # rewrite session
            objsession = self.objectxmpp.session.sessionfromsessiondata(self.sessionid)
            if objsession is None:
                logger.warning(
                    "Deployment session %s missing before the restart step, session created again",
                    self.sessionid,
                )
                objsession = self.objectxmpp.session.createsessiondatainfo(
                    self.sessionid,
                    datasession=self.datasend,
                    timevalid=self.__session_ticks__(),
                )
            objsession.setdatasession(self.datasend)
            # Restart machine based on OS
            self.steplog()

            if self.workingstep["targetrestart"] == "AM":
                # restart Agent Machine
                self.__affiche_message(
                    f'[{self.data["name"]}]-[{self.workingstep["step"]}]: Restart machine agent',
                    module="Deployment | Error | Execution",
                )

                self.objectxmpp.restartBot()
            else:
                # restart Machine
                self.__affiche_message(
                    f'[{self.data["name"]}]-[{self.workingstep["step"]}]: Restart machine',
                    module="Deployment | Error | Execution",
                )
                logger.info(
                    "Deployment of package %s restarts the machine at step %s, session %s",
                    self.__package_label__(),
                    self.workingstep["step"],
                    self.sessionid,
                )
                if sys.platform.startswith("linux"):
                    os.system("shutdown -r now")
                elif sys.platform.startswith("win"):
                    os.system("shutdown /r")
                elif sys.platform.startswith("darwin"):
                    os.system("shutdown -r now")
        except Exception:
            logger.exception(
                "Deployment %s stopped by an unexpected error in actionrestart at step %s",
                self.sessionid,
                self.workingstep["step"],
            )
            self.terminate(
                -1,
                False,
                f'end error in actionrestart {self.workingstep["targetrestart"]} step {self.workingstep["step"]}',
            )
            self.__affiche_message(
                "[%s]-[%s]: Error actionrestart"
                % (self.data["name"], self.workingstep["step"]),
                module="Deployment | Error | Execution",
            )

    def actioncleaning(self):
        self.__affiche_message(
            f'[{self.data["name"]}] Cleaning package',
            module="Deployment | Notification | Execution",
        )
        try:
            if self.__terminateifcompleted__(self.workingstep):
                return
            self.__action_completed__(self.workingstep)
            if (
                managepackage.packagedir()
                in self.datasend["data"]["pathpackageonmachine"]
            ):
                os.chdir(managepackage.packagedir())
                if sys.platform.startswith("win"):
                    os.system(
                        f'rmdir /s /q "{self.datasend["data"]["pathpackageonmachine"]}"'
                    )
                else:
                    os.system(f'rm -Rf {self.datasend["data"]["pathpackageonmachine"]}')
                self.__affiche_message(
                    f'[{self.data["name"]}]-[{self.workingstep["step"]}]: Deleting package file from machine',
                    module="Deployment | Error | Execution",
                )
            self.steplog()
            self.__Etape_Next_in__()
        except Exception as e:
            logger.exception(
                "Deployment %s stopped by an unexpected error in actioncleaning at step %s",
                self.sessionid,
                self.workingstep["step"],
            )
            self.terminate(
                -1,
                False,
                f'end error in actioncleaning step {self.workingstep["step"]}',
            )
            self.__affiche_message(
                f'[{self.data["name"]}]-[{self.workingstep["step"]}]: Error in actioncleaning step',
                module="Deployment | Error | Execution",
            )

    def getpackagemanager(self):
        """
        This function helps to find the update manager
        depending on the linux distribution.
        """
        if os.path.isfile("/etc/mageia-release"):
            return "urpmi --auto"
        if os.path.isfile("/etc/redhat-release"):
            return "yum"
        elif os.path.isfile("/etc/arch-release"):
            return "pacman"
        elif os.path.isfile("/etc/gentoo-release"):
            return "emerge"
        elif os.path.isfile("/etc/SuSE-release"):
            return "zypp"
        elif os.path.isfile("/etc/debian_version"):
            return "apt-get -q -y install "
        else:
            return ""

    def action_download(self):
        """
        {
            "action": "action_download",
            "actionlabel": "74539906",
            "fullpath": "",
            "step": 0,
            "url": "https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v7.8.9/npp.7.8.9.Installer.exe",
            "packageuuid" : ""
        }
        """
        try:
            if self.__terminateifcompleted__(self.workingstep):
                return
            self.__action_completed__(self.workingstep)
            self.workingstep["pwd"] = ""
            if os.path.isdir(self.datasend["data"]["pathpackageonmachine"]):
                os.chdir(self.datasend["data"]["pathpackageonmachine"])
                self.workingstep["pwd"] = os.getcwd()
            self.__alternatefolder()

            msg = f'[{self.data["name"]}]-[{self.workingstep["step"]}]: Downloading file {self.workingstep["url"]}'
            self.objectxmpp.xmpplog(
                msg,
                type="deploy",
                sessionname=self.sessionid,
                priority=self.workingstep["step"],
                action="xmpplog",
                who=self.objectxmpp.boundjid.bare,
                why=self.data["name"],
                module="Deployment | Error | Execution",
                date=None,
                fromuser=self.data["login"],
            )
            result, txtmsg = downloadfile(self.workingstep["url"]).downloadurl()

            if result:
                self.objectxmpp.xmpplog(
                    f'[{self.data["name"]}]-[{self.workingstep["step"]}] : {txtmsg} {self.workingstep["url"]}',
                    type="deploy",
                    sessionname=self.sessionid,
                    priority=self.workingstep["step"],
                    action="xmpplog",
                    who=self.objectxmpp.boundjid.bare,
                    why=self.data["name"],
                    module="Deployment | Execution",
                    date=None,
                    fromuser=self.data["login"],
                )
                if "succes" in self.workingstep:
                    # goto succes
                    self.__search_Next_step_int__(self.workingstep["succes"])
                    self.__execstep__()
                    return
            else:
                self.objectxmpp.xmpplog(
                    f'[{self.data["name"]}]-[{self.workingstep["step"]}] : {txtmsg} {self.workingstep["url"]}',
                    type="deploy",
                    sessionname=self.sessionid,
                    priority=self.workingstep["step"],
                    action="xmpplog",
                    who=self.objectxmpp.boundjid.bare,
                    why=self.data["name"],
                    module="Deployment | Execution",
                    date=None,
                    fromuser=self.data["login"],
                )
                if "error" in self.workingstep:
                    self.__search_Next_step_int__(self.workingstep["error"])
                    self.__execstep__()
                    return
                self.objectxmpp.xmpplog(
                    f'[{self.data["name"]}]-[{self.workingstep["step"]}] : Error downloading file but proceeding to next step {txtmsg}',
                    type="deploy",
                    sessionname=self.sessionid,
                    priority=self.workingstep["step"],
                    action="xmpplog",
                    who=self.objectxmpp.boundjid.bare,
                    why=self.data["name"],
                    module="Deployment | Execution",
                    date=None,
                    fromuser=self.data["login"],
                )
            self.steplog()
            self.__Etape_Next_in__()
        except Exception as e:
            logger.exception(
                "Deployment %s stopped by an unexpected error in action_download at step %s",
                self.sessionid,
                self.workingstep["step"],
            )
            self.terminate(-1, False, f'Transfer error {self.workingstep["step"]}')
            self.objectxmpp.xmpplog(
                f'[{self.data["name"]}]-[{self.workingstep["step"]}]: Transfer error',
                type="deploy",
                sessionname=self.sessionid,
                priority=self.workingstep["step"],
                action="xmpplog",
                who=self.objectxmpp.boundjid.bare,
                why=self.data["name"],
                module="Deployment | Error | Execution",
                date=None,
                fromuser=self.data["login"],
            )

    def action_kiosknotification(self):
        """
        Step notification msg for kiosk

        nota notif for  kiosk
        {
            "status": "Install",
            "stat": 20,
            "actionlabel": "d72f10ae",
            "step": 0,
            "action": "action_kiosknotification",
            "message": "totoot"
        }
        or
        {
            "status": "Install",
            "stat": 20,
            "actionlabel": "bd6720ca",
            "step": 0,
            "action": "action_kiosknotification",
            "message": ""
        }
        or
        {
            "action": "action_kiosknotification",
            "step": 0,
            "actionlabel": "bd6720ca",
            "message": ""
        }
        """
        try:
            if self.__terminateifcompleted__(self.workingstep):
                return
            self.__action_completed__(self.workingstep)
            self.workingstep["pathpackageonmachine"] = self.datasend["data"][
                "pathpackageonmachine"
            ]
            self.workingstep["name"] = self.datasend["data"]["name"]
            self.workingstep["path"] = self.datasend["data"]["path"]
            msgxmpp = {
                "action": "action_kiosknotification",
                "sessionid": self.sessionid,
                "data": self.workingstep,
                "ret": 0,
                "base64": False,
            }
            send_data_tcp(json.dumps(msgxmpp))
            self.steplog()
            self.__Etape_Next_in__()
        except Exception as e:
            logger.exception(
                "Deployment %s stopped by an unexpected error in action_kiosknotification at step %s",
                self.sessionid,
                self.workingstep["step"],
            )
            self.terminate(
                -1,
                False,
                f'end error in action_kiosknotification step {self.workingstep["step"]}',
            )
            self.objectxmpp.xmpplog(
                f'[{self.data["name"]}] - [{self.workingstep["step"]}]: Error action_kiosknotification : {str(e)}',
                type="deploy",
                sessionname=self.sessionid,
                priority=self.workingstep["step"],
                action="",
                who=self.objectxmpp.boundjid.bare,
                how="",
                why=self.data["name"],
                module="Deployment | Execution | Error",
                date=None,
                fromuser=self.data["login"],
                touser="",
            )

    def action_notification(self):
        """
        descriptor type
        "actionlabel": "55522cb7",
        "codereturn": "",
                "step": 0,
                "timeout": "200",
                "action": "action_notification",
                "message": "\ufffd\ufffde"
        """
        if "titlemessage" in self.workingstep:
            titlemessage = base64.b64decode(self.workingstep["titlemessage"])
        if "message" in self.workingstep:
            message = base64.b64decode(self.workingstep["message"])
        if "sizeheader" in self.workingstep:
            self.workingstep["sizeheader"] = int(self.workingstep["sizeheader"])
        if "sizemessage" in self.workingstep:
            self.workingstep["sizemessage"] = int(self.workingstep["sizemessage"])
        if isinstance(message, bytes):
            message = message.decode("utf-8")
        if isinstance(titlemessage, bytes):
            titlemessage = titlemessage.decode("utf-8")
        message = self.replaceTEMPLATE(message)
        titlemessage = self.replaceTEMPLATE(titlemessage)
        self.workingstep["message"] = base64.b64encode(message.encode("utf-8")).decode("utf-8")
        self.workingstep["titlemessage"] = base64.b64encode(titlemessage.encode("utf-8")).decode("utf-8")
        try:
            msg = []
            command = ""
            msg.append(
                """[%s]-[%s]:user notification message %s"""
                % (self.data["name"], self.workingstep["step"], message)
            )
            if sys.platform.startswith(self.USER_SESSION_PLATFORMS):
                command = self.__user_session_notification_command__(
                    [
                        "-M",
                        self.workingstep["message"],
                        "-B%s" % self.workingstep["titlemessage"],
                        "-t",
                        self.workingstep["timeout"],
                        "-Y",
                        self.workingstep["textbuttonyes"],
                        "-S%s" % int(self.workingstep["sizeheader"]),
                        "-s%s" % int(self.workingstep["sizemessage"]),
                        "-c",
                    ]
                )
                self.__log_user_notification__()
            elif sys.platform.startswith("win"):
                # self.objectxmpp.userconnected=None
                # self.objectxmpp.statusconnected=None
                # PAExec supprimé (détecté par les EDR) : lancement natif
                # dans la session utilisateur via lib/winsession.py
                command = SessionCommand(
                    [
                        winsession.gui_python(),
                        self.__notification_script__(),
                        "-M", self.workingstep["message"],
                        "-B%s" % self.workingstep["titlemessage"],
                        "-t", self.workingstep["timeout"],
                        "-Y", self.workingstep["textbuttonyes"],
                        "-S%s" % int(self.workingstep["sizeheader"]),
                        "-s%s" % int(self.workingstep["sizemessage"]),
                        "-c",
                    ],
                    session_id=self.userid,
                    # Fenêtre ouverte avec le compte de l'utilisateur, comme sous
                    # Linux (runuser) : jamais d'interface SYSTEM sur son bureau.
                    as_user=True,
                )
                self.__log_user_notification__()
            else:
                msg.append(
                    """[%s]-[%s]: notification not implemented on %s"""
                    % (self.data["name"], self.workingstep["step"], sys.platform)
                )

            if self.userconecter is None:
                msg.append(
                    """[%s]-[%s]: user session not active, the notification is not delivered. [notif : %s]"""
                    % (self.data["name"], self.workingstep["step"], message)
                )

            if command:
                re = (
                    command.run(600)
                    if isinstance(command, SessionCommand)
                    else shellcommandtimeout(command, 600).run()
                )
                self.steplog()
                logger.debug(
                    "Deployment %s step %s notification closed with code %s",
                    self.sessionid,
                    self.workingstep["step"],
                    re["code"],
                )
                if re["code"] == 2:
                    msg.append(
                        """[%s]-[%s]:<span class="log_warn">The user notification message """
                        """was not acknowledged within %s seconds.</span>"""
                        % (
                            self.data["name"],
                            self.workingstep["step"],
                            self.workingstep["timeout"],
                        )
                    )
                elif re["code"] == 0:
                    msg.append(
                        """[%s]-[%s]:The user notification message has been acknowledged."""
                        % (self.data["name"], self.workingstep["step"])
                    )
                else:
                    msg.append(
                        """[%s]-[%s]:<span class="log_err">The notification window ended with the unexpected """
                        """code %s, the notification is considered as not acknowledged.</span>"""
                        % (self.data["name"], self.workingstep["step"], re["code"])
                    )
            else:
                msg.append(
                    """[%s]-[%s]:command notification missing."""
                    % (self.data["name"], self.workingstep["step"])
                )
            self.__affiche_message(msg, module="Deployment | Execution | Notification")
            self.__action_completed__(self.workingstep)
            self.__Etape_Next_in__()
        except Exception as e:
            logger.exception(
                "Deployment %s stopped by an unexpected error in %s at step %s",
                self.sessionid,
                self.workingstep.get("action"),
                self.workingstep["step"],
            )
            self.terminate(
                -1,
                False,
                "end error in action_comment step %s" % self.workingstep["step"],
            )
            self.__affiche_message(
                "[%s] - [%s]: Error action_comment : %s"
                % (self.data["name"], self.workingstep["step"], str(e)),
                module="Deployment | Error | Notification",
            )

    def action_question(self):
        """
        descriptor type
            "gototimeout": "",
            "actionlabel": "2ddf9ad7",
            "gotono": "",
            "codereturn": "",
            "step": 0,
            "gotonouser": "",
            "gotoyes": "",
            "timeout": "800",
            "action": "action_question",
            "message": "rfrezfzef"
        """
        if "titlemessage" in self.workingstep:
            titlemessage = base64.b64decode(self.workingstep["titlemessage"])
        if "message" in self.workingstep:
            message = base64.b64decode(self.workingstep["message"]).decode("utf-8")
        if "sizeheader" in self.workingstep:
            self.workingstep["sizeheader"] = int(self.workingstep["sizeheader"])
        if "sizemessage" in self.workingstep:
            self.workingstep["sizemessage"] = int(self.workingstep["sizemessage"])
        try:
            msg = []
            command = ""
            msg.append(
                """[%s]-[%s]:user question message %s"""
                % (self.data["name"], self.workingstep["step"], message)
            )
            if self.userconecter is None:
                msg.append(
                    """[%s]-[%s]: user session not active, the question is not delivered. [notif : %s]"""
                    % (self.data["name"], self.workingstep["step"], message)
                )
            if sys.platform.startswith(self.USER_SESSION_PLATFORMS):
                command = self.__user_session_notification_command__(
                    [
                        "-M",
                        self.workingstep["message"],
                        "-B%s" % self.workingstep["titlemessage"],
                        "-t%s" % self.workingstep["timeout"],
                        "-Y",
                        self.workingstep["textbuttonyes"],
                        "-N",
                        self.workingstep["textbuttonno"],
                        "-S%s" % int(self.workingstep["sizeheader"]),
                        "-s%s" % int(self.workingstep["sizemessage"]),
                        "-c",
                    ]
                )
                self.__log_user_notification__()
            elif sys.platform.startswith("win"):
                # PAExec supprimé (détecté par les EDR)
                command = SessionCommand(
                    [
                        winsession.gui_python(),
                        self.__notification_script__(),
                        "-M", self.workingstep["message"],
                        "-B%s" % self.workingstep["titlemessage"],
                        "-t%s" % self.workingstep["timeout"],
                        "-Y", self.workingstep["textbuttonyes"],
                        "-N", self.workingstep["textbuttonno"],
                        "-S%s" % int(self.workingstep["sizeheader"]),
                        "-s%s" % int(self.workingstep["sizemessage"]),
                        "-c",
                    ],
                    session_id=self.userid,
                    # Fenêtre ouverte avec le compte de l'utilisateur, comme sous
                    # Linux (runuser) : jamais d'interface SYSTEM sur son bureau.
                    as_user=True,
                )
                self.__log_user_notification__()
            else:
                msg.append(
                    """[%s]-[%s]: question not implemented on %s"""
                    % (self.data["name"], self.workingstep["step"], sys.platform)
                )

            if self.userconecter is None:
                self.steplog()
                msg.append(
                    """[%s]-[%s]: user session not active, the question is not delivered. [notif : %s]"""
                    % (self.data["name"], self.workingstep["step"], message)
                )
                self.__affiche_message(
                    msg, module="Deployment | Execution | Notification"
                )
                if "gotonouser" in self.workingstep:
                    self.__search_Next_step_int__(self.workingstep["gotonouser"])
                    self.__execstep__()
                else:
                    self.__Etape_Next_in__()
                return True
            if command:
                re = (
                    command.run(600)
                    if isinstance(command, SessionCommand)
                    else shellcommandtimeout(command, 600).run()
                )
                self.steplog()
                logger.debug(
                    "Deployment %s step %s question closed with code %s, %s",
                    self.sessionid,
                    self.workingstep["step"],
                    re["code"],
                    {0: "the user answered yes", 1: "the user answered no"}.get(
                        re["code"], "the user did not answer"
                    ),
                )
                if re["code"] not in (0, 1, 2):
                    msg.append(
                        """[%s]-[%s]:<span class="log_err">The question window ended with the unexpected """
                        """code %s, the question is considered as not answered.</span>"""
                        % (self.data["name"], self.workingstep["step"], re["code"])
                    )
                if re["code"] not in (0, 1):
                    # timeout
                    msg.append(
                        """[%s]-[%s]:<span class="log_warn">The user question message """
                        """was not acknowledged within %s seconds.</span>"""
                        % (
                            self.data["name"],
                            self.workingstep["step"],
                            self.workingstep["timeout"],
                        )
                    )
                    self.__affiche_message(
                        msg, module="Deployment | Execution | Notification"
                    )
                    if "gototimeout" in self.workingstep:
                        self.__search_Next_step_int__(self.workingstep["gototimeout"])
                        self.__execstep__()
                    else:
                        self.__Etape_Next_in__()
                    return True

                elif re["code"] == 0:
                    msg.append(
                        """[%s]-[%s]:The user question message has been acknowledged. Positif resp"""
                        % (self.data["name"], self.workingstep["step"])
                    )
                    self.__affiche_message(
                        msg, module="Deployment | Execution | Notification"
                    )
                    if "gotoyes" in self.workingstep:
                        self.__search_Next_step_int__(self.workingstep["gotoyes"])
                        self.__execstep__()
                    else:
                        self.__Etape_Next_in__()
                    return True
                elif re["code"] == 1:
                    msg.append(
                        """[%s]-[%s]:The user Question message has been acknowledged. Negatif resp"""
                        % (self.data["name"], self.workingstep["step"])
                    )
                    self.__affiche_message(
                        msg, module="Deployment | Execution | Notification"
                    )
                    if "gotono" in self.workingstep:
                        self.__search_Next_step_int__(self.workingstep["gotono"])
                        self.__execstep__()
                    else:
                        self.__Etape_Next_in__()
                    return True
            else:
                msg.append(
                    """[%s]-[%s]:command question missing."""
                    % (self.data["name"], self.workingstep["step"])
                )
                self.__Etape_Next_in__()
                return True
        except Exception as e:
            logger.exception(
                "Deployment %s stopped by an unexpected error in %s at step %s",
                self.sessionid,
                self.workingstep.get("action"),
                self.workingstep["step"],
            )
            self.terminate(
                -1,
                False,
                "end error in action_comment step %s" % self.workingstep["step"],
            )
            self.__affiche_message(
                "[%s] - [%s]: Error action_comment : %s"
                % (self.data["name"], self.workingstep["step"], str(e)),
                module="Deployment | Error | Notification",
            )

    def __Setdirectorysessionreprise(self):
        """
        This functions a  directory if no exist
        @returns path directory INFO Temporaly and key RSA
        """
        dir_reprise_session = os.path.join(
            os.path.dirname(os.path.realpath(__file__)), "INFOSTMP", "REPRISE"
        )
        if not os.path.exists(dir_reprise_session):
            os.makedirs(dir_reprise_session, mode=0o007)
        return dir_reprise_session

    def __sauvedatasessionrepriseinterface(self, name, datasession):
        """
        Save the data session for resumption in a file.

        Parameters:
        - name (str): The name of the file to be created, including the path.
        - datasession (dict): The data session to be saved.

        Returns:
        - bool: True if the data session is successfully saved, False otherwise.

        The function attempts to save the provided datasession in a file specified by the given name. If successful,
        it returns True; otherwise, it logs an error message and removes the file if it exists, then returns False.

        Note: This function is intended for internal use and should not be called directly outside the class.
        """
        namesession = os.path.join(self.__Setdirectorysessionreprise(), name)

        try:
            with open(namesession, "w") as f:
                json.dump(datasession, f, indent=4)
            return True
        except Exception as e:
            logger.error(
                "Failed to save the state of deployment %s in %s: %s",
                self.sessionid,
                namesession,
                e,
            )
            if os.path.isfile(namesession):
                os.remove(namesession)
            return False
        return True

    def action_loop_question(self):
        """
        Process a loop question action based on the configured parameters.

        This function handles a loop question action, including decoding message and title, displaying notifications,
        and responding based on user input.

        Note: This function is part of a larger system and is designed for specific use cases. It handles notifications,
        user interactions, and session resumption.

        Raises:
        - Exception: Any unexpected error encountered during the execution of the loop question action.

        Returns:
        - bool: True if the action is successfully processed, False otherwise.
        """
        if "loopnumber" in self.workingstep:
            self.workingstep["loopnumber"] = int(self.workingstep["loopnumber"])
        if "timeloop" in self.workingstep:
            self.workingstep["timeloop"] = int(self.workingstep["timeloop"])
        if "timeout" in self.workingstep:
            self.workingstep["timeout"] = int(self.workingstep["timeout"])
        if "titlemessage" in self.workingstep:
            titlemessage = base64.b64decode(self.workingstep["titlemessage"]).decode(
                "utf-8"
            )
        if "message" in self.workingstep:
            message = base64.b64decode(self.workingstep["message"]).decode("utf-8")
        if "sizeheader" in self.workingstep:
            self.workingstep["sizeheader"] = int(self.workingstep["sizeheader"])
        if "sizemessage" in self.workingstep:
            self.workingstep["sizemessage"] = int(self.workingstep["sizemessage"])

        self.__initialise_user_connected__()  # le comportement peut changer si user se deconecte
        try:
            msg = []
            command = ""
            msg.append(
                """[%s]-[%s]:user question message %s"""
                % (self.data["name"], self.workingstep["step"], message)
            )
            if self.userconecter is None:
                msg.append(
                    """[%s]-[%s]: user session not active, the question is not delivered. [notif : %s]"""
                    % (self.data["name"], self.workingstep["step"], message)
                )
            if sys.platform.startswith(self.USER_SESSION_PLATFORMS):
                command = self.__user_session_notification_command__(
                    [
                        "-M",
                        self.workingstep["message"],
                        "-B%s" % self.workingstep["titlemessage"],
                        "-t",
                        self.workingstep["timeout"],
                        "-Y",
                        self.workingstep["textbuttonyes"],
                        "-N",
                        self.workingstep["textbuttonno"],
                        "-S%s" % self.workingstep["sizeheader"],
                        "-s%s" % self.workingstep["sizemessage"],
                        "-c",
                    ]
                )
                self.__log_user_notification__()
            elif sys.platform.startswith("win"):
                # PAExec supprimé (détecté par les EDR)
                command = SessionCommand(
                    [
                        winsession.gui_python(),
                        self.__notification_script__(),
                        "-M", self.workingstep["message"],
                        "-B%s" % self.workingstep["titlemessage"],
                        "-t", self.workingstep["timeout"],
                        "-Y", self.workingstep["textbuttonyes"],
                        "-N", self.workingstep["textbuttonno"],
                        "-S%s" % self.workingstep["sizeheader"],
                        "-s%s" % self.workingstep["sizemessage"],
                        "-c",
                    ],
                    session_id=self.userid,
                    # Fenêtre ouverte avec le compte de l'utilisateur, comme sous
                    # Linux (runuser) : jamais d'interface SYSTEM sur son bureau.
                    as_user=True,
                )

                self.__log_user_notification__()
            else:
                msg.append(
                    """[%s]-[%s]: question not implemented on %s"""
                    % (self.data["name"], self.workingstep["step"], sys.platform)
                )
            if self.userconecter is None:
                self.steplog()
                msg.append(
                    """[%s]-[%s]: user session not active, the question is not delivered. [notif : %s]"""
                    % (self.data["name"], self.workingstep["step"], message)
                )
                self.__affiche_message(
                    msg, module="Deployment | Execution | Notification"
                )

                if "gotonouser" in self.workingstep:
                    self.__search_Next_step_int__(self.workingstep["gotonouser"])
                    self.__execstep__()
                else:
                    self.__Etape_Next_in__()
                return True
            if command:
                re = (
                    command.run(1000)
                    if isinstance(command, SessionCommand)
                    else shellcommandtimeout(command, 1000).run()
                )
                self.steplog()
                logger.debug(
                    "Deployment %s step %s question closed with code %s, %s",
                    self.sessionid,
                    self.workingstep["step"],
                    re["code"],
                    {0: "the user answered yes", 1: "the user answered no"}.get(
                        re["code"], "the user did not answer"
                    ),
                )
                if re["code"] not in (0, 1, 2):
                    msg.append(
                        """[%s]-[%s]:<span class="log_err">The question window ended with the unexpected """
                        """code %s, the question is considered as not answered.</span>"""
                        % (self.data["name"], self.workingstep["step"], re["code"])
                    )
                if re["code"] not in (0, 1):
                    ## timeout pas de reponse utilisateur
                    msg.append(
                        """[%s]-[%s]:<span class="log_warn">The user question message """
                        """was not acknowledged within %s seconds.</span>"""
                        % (
                            self.data["name"],
                            self.workingstep["step"],
                            self.workingstep["timeout"],
                        )
                    )
                    self.__affiche_message(
                        msg, module="Deployment | Execution | Notification"
                    )
                    if "gototimeout" in self.workingstep:
                        self.__search_Next_step_int__(self.workingstep["gototimeout"])
                        self.__execstep__()
                    else:
                        self.__Etape_Next_in__()
                    return True

                elif re["code"] == 0:
                    # bouton positif
                    msg.append(
                        """[%s]-[%s]:The user question message has been acknowledged. Positif resp"""
                        % (self.data["name"], self.workingstep["step"])
                    )
                    self.__affiche_message(
                        msg, module="Deployment | Execution | Notification"
                    )
                    if "gotoyes" in self.workingstep:
                        self.__search_Next_step_int__(self.workingstep["gotoyes"])
                        self.__execstep__()
                    else:
                        self.__Etape_Next_in__()
                    return True
                elif re["code"] == 1:
                    # bouton negatif
                    # On doit reposer la question a n + timeloop si compteur n'est pas a 0
                    msg.append(
                        """[%s]-[%s]:The user Question message has been acknowledged. Negatif resp"""
                        % (self.data["name"], self.workingstep["step"])
                    )
                    # on verify le compteur -1
                    if "loopnumber" not in self.workingstep:
                        self.workingstep["loopnumber"] = 1
                    else:
                        self.workingstep["loopnumber"] = int(
                            self.workingstep["loopnumber"]
                        )
                    if "timeloop" not in self.workingstep:
                        self.workingstep["timeloop"] = 10
                    self.workingstep["loopnumber"] = (
                        int(self.workingstep["loopnumber"]) - 1
                    )
                    if self.workingstep["loopnumber"] <= 0:
                        # branchement gotolookterminate
                        if "gotolookterminate" in self.workingstep:
                            msg.append(
                                """[%s]-[%s]: Le compteur de demande " \
                            "est termine sans reponse positive"""
                                % (self.data["name"], self.workingstep["step"])
                            )
                            self.__search_Next_step_int__(
                                self.workingstep["gotolookterminate"]
                            )
                            self.__execstep__()
                    else:
                        # on attend n seconde
                        # 2 facons de regler cela
                        #   avec 1 sleep mais voir si le temps peut etre > 15 minutes.
                        # autrement save session et relancer apres n seconde.
                        # on sauve la session avec la convention suivante.   time de reprise en timestamp@@@_@@@sessionnumber
                        # exemple 1668091410@@@_@@@commandd04eb8ae68844bcb99
                        # rewrite session
                        self.__search_Next_step_int__(self.workingstep["actionlabel"])
                        msg.append(
                            """[%s]-[%s]: Remise dans %s seconde de cette demande a l'utilisateur %s"""
                            % (
                                self.data["name"],
                                self.workingstep["step"],
                                self.workingstep["timeloop"],
                                self.userconecter,
                            )
                        )
                        self.__affiche_message(msg)
                        msg = []
                        if float(self.workingstep["timeloop"]) >= 10.0:
                            namefile = "medulla_messagebox@_@%s@_@%s@_@%s@_@%s" % (
                                int(time.time()) + int(self.workingstep["timeloop"]),
                                int(self.workingstep["timeloop"]),
                                self.workingstep["actionlabel"],
                                self.sessionid,
                            )
                            self.__sauvedatasessionrepriseinterface(
                                namefile, self.datasend
                            )
                        else:
                            time.sleep(float(self.workingstep["timeloop"]))
                            self.__execstep__()
                            self.__affiche_message(msg)
                    return True
            else:
                msg.append(
                    """[%s]-[%s]:command question missing."""
                    % (self.data["name"], self.workingstep["step"])
                )
                self.__Etape_Next_in__()
                return True
        except Exception as e:
            logger.exception(
                "Deployment %s stopped by an unexpected error in %s at step %s",
                self.sessionid,
                self.workingstep.get("action"),
                self.workingstep["step"],
            )
            self.terminate(
                -1,
                False,
                "end error in action_comment step %s" % self.workingstep["step"],
            )
            self.__affiche_message(
                "[%s] - [%s]: Error action_comment : %s"
                % (self.data["name"], self.workingstep["step"], str(e)),
                module="Deployment | Error | Notification",
            )
