# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

import sys
import os
from subprocess import Popen
import shlex
import json
import subprocess
from lib import utils
import logging
import time
from lib.agentconffile import (
    conffilename,
    medullaPath,
    directoryconffile,
    pulseTempDir,
    conffilenametmp,
    rotation_file,
)

if sys.platform.startswith("win"):
    import win32security
    import ntsecuritycon
    import win32net
    import win32api

logger = logging.getLogger()
plugin = {"VERSION": "4.6", "NAME": "reverse_ssh_on", "TYPE": "all"}  # fmt: skip


def checkresult(result):
    if result["codereturn"] != 0:
        if len(result["result"]) == 0:
            result["result"][0] = ""
        logger.error("Reverse SSH command failed: %s", result["result"][-1])
    return result["codereturn"] == 0


def runProcess(cmd, shell=False, envoption=os.environ):
    logger.debug("Starting the reverse SSH command %s", cmd)
    args = shlex.split(cmd)
    return Popen(args, env=envoption, shell=shell).pid


@utils.set_logging_level
def action(objectxmpp, action, sessionid, data, message, dataerreur):
    returnmessage = dataerreur
    returnmessage["ret"] = 0
    if objectxmpp.config.agenttype in ["relayserver"]:
        # Make sure reversessh account and keys exist
        msg = []
        username = "reversessh"
        result, msglog = utils.reversessh_useraccount_mustexist_on_relay(username)
        if result is False:
            logger.error(
                "Reverse SSH account %s could not be checked on the relay: %s",
                username,
                msglog,
            )
        msg.append(msglog)
        result, msglog = utils.reversessh_keys_mustexist_on_relay(username)
        if result is False:
            logger.error(
                "Reverse SSH keys of %s could not be checked on the relay: %s",
                username,
                msglog,
            )
        msg.append(msglog)
        # Write message to logger
        for line in msg:
            objectxmpp.xmpplog(
                line,
                type="noset",
                sessionname=sessionid,
                priority=-1,
                action="xmpplog",
                who=objectxmpp.boundjid.bare,
                how="",
                why="",
                module="Notify | Packaging | Reversessh",
                date=None,
                fromuser="",
                touser="",
            )

        if hasattr(objectxmpp.config, "reverseserver_ssh_port"):
            reversessh_server_port = int(objectxmpp.config.reverseserver_ssh_port)
        else:
            reversessh_server_port = "22"

        if message["from"] == "console" or message["from"] == "master@pulse/MASTER":
            if "request" not in data:
                objectxmpp.send_message_agent("console", dataerreur)
                return
            if data["request"] == "askinfo":
                returnmessage["data"] = data
                returnmessage["data"]["fromplugin"] = plugin["NAME"]
                returnmessage["data"]["typeinfo"] = "info_xmppmachinebyuuid"
                returnmessage["data"]["sendother"] = "data@infos@jid"
                returnmessage["data"]["sendemettor"] = True
                returnmessage["data"]["relayserverip"] = objectxmpp.ipconnection
                returnmessage["data"]["reversessh_server_port"] = reversessh_server_port
                returnmessage["data"]["key"] = utils.get_relayserver_reversessh_idrsa(
                    "reversessh"
                )
                returnmessage["data"]["keypub"] = utils.get_relayserver_pubkey(
                    "reversessh"
                )
                returnmessage["data"]["keypubroot"] = utils.get_relayserver_pubkey(
                    "root"
                )
                returnmessage["ret"] = 0
                returnmessage["action"] = "askinfo"
                del returnmessage["data"]["request"]
                objectxmpp.send_message_agent(
                    "master@pulse/MASTER", returnmessage, mtype="chat"
                )
                objectxmpp.send_message_agent("console", returnmessage)
                return
        if message["from"].bare == message["to"].bare:
            if "request" not in data:
                objectxmpp.send_message_agent(message["to"], dataerreur)
                return
            if data["request"] == "askinfo":
                returnmessage["data"] = data
                returnmessage["data"]["fromplugin"] = plugin["NAME"]
                returnmessage["data"]["typeinfo"] = "info_xmppmachinebyuuid"
                returnmessage["data"]["sendother"] = "data@infos@jid"
                returnmessage["data"]["sendemettor"] = True
                returnmessage["data"]["relayserverip"] = objectxmpp.ipconnection
                returnmessage["data"]["reversessh_server_port"] = reversessh_server_port
                returnmessage["data"]["key"] = utils.get_relayserver_reversessh_idrsa(
                    "reversessh"
                )
                returnmessage["data"]["keypub"] = utils.get_relayserver_pubkey(
                    "reversessh"
                )
                returnmessage["data"]["keypubroot"] = utils.get_relayserver_pubkey(
                    "root"
                )
                returnmessage["ret"] = 0
                returnmessage["action"] = "askinfo"
                returnmessage["sessionid"] = sessionid
                del returnmessage["data"]["request"]
                objectxmpp.send_message_agent(
                    "master@pulse/MASTER", returnmessage, mtype="chat"
                )
                return
    else:
        objectxmpp.xmpplog(
            "REVERSE SSH",
            type="noset",
            sessionname=sessionid,
            priority=-1,
            action="xmpplog",
            who=objectxmpp.boundjid.bare,
            how="",
            why="",
            module="Notify | Packaging | Reversessh",
            date=None,
            fromuser="",
            touser="",
        )

        if data["options"] == "createreversessh":
            # Add the keys to pulseuser account (medullauser on macOS)
            username = "medullauser" if sys.platform.startswith("darwin") else "pulseuser"
            result, msglog = utils.create_idrsa_on_client(username, data["key"])
            if result is False:
                logger.error(
                    "Reverse SSH private key of %s could not be written: %s",
                    username,
                    msglog,
                )
            objectxmpp.xmpplog(
                msglog,
                type="noset",
                sessionname=sessionid,
                priority=-1,
                action="xmpplog",
                who=objectxmpp.boundjid.bare,
                how="",
                why="",
                module="Notify | Packaging | Reversessh",
                date=None,
                fromuser="",
                touser="",
            )
            try:
                reversetype = data["reversetype"]
            except Exception:
                reversetype = "R"
            try:
                remoteport = data["remoteport"]
            except Exception:
                remoteport = 22
            try:
                reversessh_server_port = data["reversessh_server_port"]
            except Exception:
                reversessh_server_port = 22

            objectxmpp.xmpplog(
                "Creating reverse ssh tunnel from machine : %s "
                "[type: %s / port :%s]" % (message["to"], reversetype, data["port"]),
                type="noset",
                sessionname=sessionid,
                priority=-1,
                action="xmpplog",
                who=objectxmpp.boundjid.bare,
                how="",
                why="",
                module="Notify | Packaging | Reversessh",
                date=None,
                fromuser="",
                touser="",
            )

            if sys.platform.startswith("linux"):
                filekey = os.path.join(
                    os.path.expanduser("~pulseuser"), ".ssh", "id_rsa"
                )
                dd = """#!/bin/bash
                /usr/bin/ssh -N -T -%s %s:localhost:%s -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i "%s" -l reversessh %s -p %s&
                """ % (
                    reversetype,
                    data["port"],
                    remoteport,
                    filekey,
                    data["relayserverip"],
                    reversessh_server_port,
                )
                reversesshsh = os.path.join(
                    os.path.expanduser("~pulseuser"), "reversessh.sh"
                )
                utils.file_put_contents(reversesshsh, dd)
                os.chmod(reversesshsh, 0o700)
                args = shlex.split(reversesshsh)
                if "persistence" not in data:
                    data["persistence"] = "no"
                if "persistence" in data and data["persistence"].lower() != "no":
                    if data["persistence"] in objectxmpp.reversesshmanage:
                        logger.debug(
                            "Closing the previous reverse SSH tunnel, PID %s",
                            objectxmpp.reversesshmanage[data["persistence"]],
                        )
                        cmd = "kill -9 %s" % str(
                            objectxmpp.reversesshmanage[data["persistence"]]
                        )
                        utils.simplecommandstr(cmd)
                        objectxmpp.xmpplog(
                            "Closing reverse ssh tunnel %s"
                            % str(objectxmpp.reversesshmanage[data["persistence"]]),
                            type="noset",
                            sessionname=sessionid,
                            priority=-1,
                            action="xmpplog",
                            who=objectxmpp.boundjid.bare,
                            how="",
                            why="",
                            module="Notify | Reversessh",
                            date=None,
                            fromuser="",
                            touser="",
                        )
                result = subprocess.Popen(args)
                if "persistence" in data and data["persistence"].lower() != "no":
                    objectxmpp.reversesshmanage[data["persistence"]] = str(result.pid)
                else:
                    objectxmpp.reversesshmanage["other"] = str(result.pid)
                logger.info(
                    "Reverse SSH tunnel started, relay port %s, local port %s, PID %s",
                    data["port"],
                    remoteport,
                    result.pid,
                )
                objectxmpp.xmpplog(
                    "Creating reverse ssh tunnel from machine : %s "
                    "[type: %s / port :%s]"
                    % (message["to"], reversetype, data["port"]),
                    type="noset",
                    sessionname=sessionid,
                    priority=-1,
                    action="xmpplog",
                    who=objectxmpp.boundjid.bare,
                    how="",
                    why="",
                    module="Notify | Packaging | Reversessh",
                    date=None,
                    fromuser="",
                    touser="",
                )
            elif sys.platform.startswith("win"):
                ############################################################
                # WINDOWS – Reverse SSH avec PowerShell + logs
                ############################################################

                # ----------------------------------------------------------
                # 1) Détermination de la clé SSH à utiliser
                # ----------------------------------------------------------
                try:
                    # Si l’utilisateur pulseuser existe, utiliser son HOME
                    win32net.NetUserGetInfo("", "pulseuser", 0)
                    filekey = os.path.join(
                        utils.getHomedrive("pulseuser"),
                        ".ssh",
                        "id_rsa"
                    )
                except BaseException:
                    # Sinon, fallback sur le home Medulla
                    filekey = os.path.join(medullaPath(), ".ssh", "id_rsa")

                # Appliquer les permissions correctes sur la clé privée
                utils.apply_perms_sshkey(filekey, private=True)
                sshexec = os.path.join("c:\\", "progra~1", "OpenSSH", "ssh.exe")
                reversesshps1 = os.path.join(medullaPath(), "bin", "reversessh.ps1")

                binpath = os.path.join("C:\\Progra~1", "Medulla", "bin")
                level = logger.getEffectiveLevel()
                debugmode=""
                if level <= logging.DEBUG:
                    debugmode="-v"

                linecmd = [
                    # Nettoyage de la clé connue
                    """ssh-keygen -R "[%s]:%s" """ % (data["relayserverip"], reversessh_server_port),

                    # Définition des fichiers stdout / stderr
                    """$stdout = Join-Path "%s" "reverse_ssh_stdout.log" """ % binpath,
                    """$stderr = Join-Path "%s" "reverse_ssh_stderr.log" """ % binpath,

                    # Lancement du SSH avec redirections
                    """$process = Start-Process -FilePath "%s" -ArgumentList "-N -T -%s %s:127.0.0.1:%s -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -i `"%s`" -l reversessh %s -p %s %s" -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru""" % (
                        sshexec,
                        reversetype,
                        data["port"],
                        remoteport,
                        filekey,
                        data["relayserverip"],
                        reversessh_server_port,
                        debugmode
                    ),

                    # PID
                    """$sshPID = $process.Id""",
                    """Write-Output "SSH process PID: $sshPID" """,

                    # Fichier PID
                    """$sshPID | Out-File -FilePath "%s\\$sshPID.pid" -Encoding ASCII""" % binpath,
                ]

                cmd1 = "\r\n".join(linecmd)

                if not os.path.exists(os.path.join(medullaPath(), "bin")):
                    os.makedirs(os.path.join(medullaPath(), "bin"))
                utils.file_put_contents(reversesshps1, cmd1)
                if "persistence" not in data:
                    data["persistence"] = "no"
                # clear tout les reverse ssh
                searchreversesshprocess = os.path.join(medullaPath(), "bin")
                for f in [
                    os.path.join(medullaPath(), "bin", x)
                    for x in os.listdir(searchreversesshprocess)
                    if x[-4:] == ".pid"
                ]:
                    # Add an exception for kiosk.pid, if not, the kiosk is killed too
                    if f.endswith("kiosk.pid"):
                        continue
                    pid = utils.file_get_contents(f).strip(" \n\r\t")
                    cmd = "taskkill /F /PID %s" % str(pid)
                    logger.debug("Closing the reverse SSH tunnel, PID %s", pid)
                    utils.simplecommand(cmd)
                    os.remove(f)
                    objectxmpp.xmpplog(
                        "Closing reverse ssh tunnel [PID : %s]" % str(f),
                        type="deploy",
                        sessionname=sessionid,
                        priority=-1,
                        action="xmpplog",
                        who=objectxmpp.boundjid.bare,
                        how="",
                        why="",
                        module="Notify | Reversessh",
                        date=None,
                        fromuser="",
                        touser="",
                    )
                result = utils.powerschellscriptps1(reversesshps1)
                reverse_ssh_stdout = os.path.join(binpath, "reverse_ssh_stdout.log")
                reverse_ssh_stderr = os.path.join(binpath, "reverse_ssh_stderr.log")
                reversessh_debug_content_out = None
                reversessh_debug_content_err = None

                # DEBUG ou plus verbeux
                if level <= logging.DEBUG:

                    objectxmpp.xmpplog(
                            "Reverse ssh script : %s"%cmd1,
                            type="deploy",
                            sessionname=sessionid,
                            priority=-1,
                            action="xmpplog",
                            who=objectxmpp.boundjid.bare,
                            how="",
                            why="",
                            module="Notify | Reversessh",
                            date=None,
                            fromuser="",
                            touser="",
                        )

                    if os.path.isfile(reverse_ssh_stdout) and os.path.getsize(reverse_ssh_stdout) > 0:

                        with open(reverse_ssh_stdout, "r", encoding="utf-8", errors="replace") as f:
                            reversessh_debug_content_out = f.read()
                        objectxmpp.xmpplog(
                            "reversessh info : %s"%reversessh_debug_content_out,
                            type="deploy",
                            sessionname=sessionid,
                            priority=-1,
                            action="xmpplog",
                            who=objectxmpp.boundjid.bare,
                            how="",
                            why="",
                            module="Notify | Reversessh",
                            date=None,
                            fromuser="",
                            touser="",
                        )
                    else:
                        pass
                    if os.path.isfile(reverse_ssh_stderr) and os.path.getsize(reverse_ssh_stderr) > 0:
                        with open(reverse_ssh_stderr, "r", encoding="utf-8", errors="replace") as f:
                            reversessh_debug_content_err = f.read()
                        objectxmpp.xmpplog(
                            "Reverse ssh output : %s"%reversessh_debug_content_err,
                            type="deploy",
                            sessionname=sessionid,
                            priority=-1,
                            action="xmpplog",
                            who=objectxmpp.boundjid.bare,
                            how="",
                            why="",
                            module="Notify | Reversessh",
                            date=None,
                            fromuser="",
                            touser="",
                        )
                    else:
                        pass

                # The PID file of the tunnel can appear a few seconds after the script
                pidfiles = []
                for _ in range(10):
                    time.sleep(1)
                    pidfiles = [
                        os.path.join(medullaPath(), "bin", x)
                        for x in os.listdir(searchreversesshprocess)
                        if x[-4:] == ".pid" and x != "kiosk.pid"
                    ]
                    if pidfiles:
                        break
                if not pidfiles:
                    logger.warning(
                        "Reverse SSH tunnel not started, relay port %s, local port %s",
                        data["port"],
                        remoteport,
                    )
                for f in pidfiles:
                    pidnumber = ""
                    try:
                        pidnumber = f.split("\\")[-1][:-4]
                    except BaseException:
                        pass
                    logger.info(
                        "Reverse SSH tunnel started, relay port %s, local port %s, PID %s",
                        data["port"],
                        remoteport,
                        pidnumber,
                    )
                    if "persistence" in data and data["persistence"].lower() != "no":
                        os.remove(f)
                        msg = (
                            "Creating reverse ssh tunnel [persistence: yes PID : %s]\nscript : %s"
                            % (pidnumber, cmd1)
                        )
                    else:
                        msg = (
                            "Creating reverse ssh tunnel [persistence: no PID : %s]\nscript :%s"
                            % (pidnumber, cmd1)
                        )
                    objectxmpp.xmpplog(
                        msg,
                        type="deploy",
                        sessionname=sessionid,
                        priority=-1,
                        action="xmpplog",
                        who=objectxmpp.boundjid.bare,
                        how="",
                        why="",
                        module="Notify | Reversessh",
                        date=None,
                        fromuser="",
                        touser="",
                    )
            elif sys.platform.startswith("darwin"):
                filekey = os.path.join(
                    os.path.expanduser("~medullauser"), ".ssh", "id_rsa"
                )
                dd = "#!/bin/bash\nexec /usr/bin/ssh -N -T -%s %s:localhost:%s -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ServerAliveInterval=10 -o ServerAliveCountMax=3 -i \"%s\" -l reversessh %s -p %s\n" % (
                    reversetype,
                    data["port"],
                    remoteport,
                    filekey,
                    data["relayserverip"],
                    reversessh_server_port,
                )
                reversesshsh = os.path.join(
                    os.path.expanduser("~medullauser"), "reversessh.sh"
                )
                utils.file_put_contents(reversesshsh, dd)
                os.chmod(reversesshsh, 0o700)
                args = shlex.split(reversesshsh)
                if "persistence" not in data:
                    data["persistence"] = "no"
                if "persistence" in data and data["persistence"].lower() != "no":
                    if data["persistence"] in objectxmpp.reversesshmanage:
                        logger.debug(
                            "Closing the previous reverse SSH tunnel, PID %s",
                            objectxmpp.reversesshmanage[data["persistence"]],
                        )
                        cmd = "kill -9 %s" % str(
                            objectxmpp.reversesshmanage[data["persistence"]]
                        )
                        utils.simplecommandstr(cmd)
                        objectxmpp.xmpplog(
                            "Closing reverse ssh tunnel %s"
                            % str(objectxmpp.reversesshmanage[data["persistence"]]),
                            type="noset",
                            sessionname=sessionid,
                            priority=-1,
                            action="xmpplog",
                            who=objectxmpp.boundjid.bare,
                            how="",
                            why="",
                            module="Notify | Reversessh",
                            date=None,
                            fromuser="",
                            touser="",
                        )
                result = subprocess.Popen(args)
                if "persistence" in data and data["persistence"].lower() != "no":
                    objectxmpp.reversesshmanage[data["persistence"]] = str(result.pid)
                else:
                    objectxmpp.reversesshmanage["other"] = str(result.pid)
                    data["persistence"] = "no"
                logger.info(
                    "Reverse SSH tunnel started, relay port %s, local port %s, PID %s",
                    data["port"],
                    remoteport,
                    result.pid,
                )
                objectxmpp.xmpplog(
                    "Creating reverse ssh tunnel [PID : %s]" % str(result.pid),
                    type="noset",
                    sessionname=sessionid,
                    priority=-1,
                    action="xmpplog",
                    who=objectxmpp.boundjid.bare,
                    how="",
                    why="",
                    module="Notify | Reversessh",
                    date=None,
                    fromuser="",
                    touser="",
                )
            else:
                logger.error(
                    "Reverse SSH tunnel not created, operating system %s is not supported",
                    sys.platform,
                )
        elif data["options"] == "stopreversessh":
            if sys.platform.startswith("win"):
                # voir cela powershell.exe "Stop-Process -Force
                # (Get-NetTCPConnection -LocalPort 22).OwningProcess"
                searchreversesshprocess = os.path.join(medullaPath(), "bin")
                for f in [
                    os.path.join(medullaPath(), "bin", x)
                    for x in os.listdir(searchreversesshprocess)
                    if x[-4:] == ".pid"
                ]:
                    # Add an Exception rule for kiosk. The kiosk defines a kiosk.pid file in path/to/Medulla/bin and it is included in this loop.
                    # So on every action done on kiosk (install update or delete), the kiosk launch a deployment which will call this plugin.
                    # This plugin comes here and kill the kiosk. The good news is the action (deployment) is done outside the kiosk.
                    if f.endswith("kiosk.pid"):
                        continue
                    pid = utils.file_get_contents(f).strip(" \n\r\t")
                    cmd = "taskkill /F /PID %s" % str(pid)
                    logger.debug("Closing the reverse SSH tunnel, PID %s", pid)
                    utils.simplecommand(cmd)
                    os.remove(f)
            else:
                os.system(
                    "lpid=$(ps aux | grep reversessh | grep -v grep | awk '{print $2}');kill -9 $lpid"
                )
                objectxmpp.reversessh = None

        returnmessage = dataerreur
        returnmessage["data"] = data
        returnmessage["ret"] = 0
