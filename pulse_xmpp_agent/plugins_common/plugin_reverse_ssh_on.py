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
plugin = {"VERSION": "4.10", "NAME": "reverse_ssh_on", "TYPE": "all"}  # fmt: skip


def _xmpplog(objectxmpp, sessionid, text, type="deploy"):
    objectxmpp.xmpplog(
        text,
        type=type,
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


def _kill_pid(pid):
    """Termine le processus pid s'il s'agit bien de ssh.exe (un PID peut être réutilisé)."""
    import psutil

    try:
        proc = psutil.Process(int(pid))
        if proc.name().lower() == "ssh.exe":
            proc.kill()
            return True
    except (psutil.Error, ValueError):
        pass
    return False


def _windows_reverse_ssh(
    objectxmpp, data, message, sessionid, reversetype, remoteport, reversessh_server_port
):
    """Tunnel SSH inverse sous Windows : ssh.exe lancé directement (sans
    PowerShell), avec ExitOnForwardFailure et ServerAliveInterval.

    - persistance « no » (déploiements) : PID dans bin/<pid>.pid, comme avant ;
      les tunnels « no » précédents sont fermés ;
    - persistance VNC / SSH / RDP (Guacamole) : PID dans
      bin/reversessh-<type>.tunnel ; seul le tunnel précédent du même type
      est fermé, ainsi que les anciens tunnels vers le même port du relais
      restés ouverts par les versions précédentes du plugin.
    """
    import psutil

    try:
        win32net.NetUserGetInfo("", "pulseuser", 0)
        filekey = os.path.join(utils.getHomedrive("pulseuser"), ".ssh", "id_rsa")
    except BaseException:
        filekey = os.path.join(medullaPath(), ".ssh", "id_rsa")
    utils.apply_perms_sshkey(filekey, private=True)

    sshexec = utils.openssh_tool("ssh.exe")
    bindir = os.path.join(medullaPath(), "bin")
    os.makedirs(bindir, exist_ok=True)
    persistence = str(data.get("persistence", "no") or "no")
    data["persistence"] = persistence
    forward = "%s:127.0.0.1:%s" % (data["port"], remoteport)

    # 1) Fermeture des tunnels précédents
    if persistence.lower() == "no":
        for name in os.listdir(bindir):
            if not name.endswith(".pid") or name == "kiosk.pid":
                continue
            path = os.path.join(bindir, name)
            pid = utils.file_get_contents(path).strip(" \n\r\t")
            if _kill_pid(pid):
                logger.debug("Closing the reverse SSH tunnel, PID %s", pid)
                _xmpplog(objectxmpp, sessionid, "Closing reverse ssh tunnel [PID : %s]" % path)
            try:
                os.remove(path)
            except OSError:
                pass
        tunnelfile = None
    else:
        tunnelfile = os.path.join(bindir, "reversessh-%s.tunnel" % persistence.upper())
        if os.path.isfile(tunnelfile):
            pid = utils.file_get_contents(tunnelfile).strip(" \n\r\t")
            if _kill_pid(pid):
                logger.debug("Closing the previous %s reverse SSH tunnel, PID %s", persistence, pid)
        # Tunnels vers le même port laissés ouverts par les versions précédentes
        for proc in psutil.process_iter(["name", "cmdline"]):
            try:
                if (proc.info["name"] or "").lower() == "ssh.exe" and forward in " ".join(
                    proc.info["cmdline"] or []
                ):
                    proc.kill()
                    logger.debug("Closing an old reverse SSH tunnel to %s, PID %s", forward, proc.pid)
            except psutil.Error:
                pass
        # Laisse au serveur SSH du relais le temps de libérer le port
        time.sleep(1)

    # 2) Lancement de ssh.exe
    cmd = [
        sshexec, "-N", "-T", "-%s" % reversetype, forward,
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=NUL",
        "-o", "ExitOnForwardFailure=yes",
        "-o", "ServerAliveInterval=10",
        "-o", "ServerAliveCountMax=3",
        "-i", filekey,
        "-l", "reversessh",
        str(data["relayserverip"]),
        "-p", str(reversessh_server_port),
    ]
    if logger.getEffectiveLevel() <= logging.DEBUG:
        cmd.append("-v")
    stdout_path = os.path.join(bindir, "reverse_ssh_stdout.log")
    stderr_path = os.path.join(bindir, "reverse_ssh_stderr.log")

    proc = None
    for attempt in (1, 2):
        with open(stdout_path, "wb") as out, open(stderr_path, "wb") as err:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        # ExitOnForwardFailure : ssh s'arrête vite si le port du relais est pris
        for _ in range(12):
            if proc.poll() is not None:
                break
            time.sleep(0.25)
        if proc.poll() is None:
            break
        logger.warning(
            "Reverse SSH tunnel %s exited with code %s (attempt %d)", forward, proc.returncode, attempt
        )
        time.sleep(2)

    if proc.poll() is not None:
        try:
            with open(stderr_path, "r", encoding="utf-8", errors="replace") as f:
                detail = f.read()[-1500:]
        except OSError:
            detail = ""
        logger.error("Reverse SSH tunnel %s not started: %s", forward, detail)
        _xmpplog(objectxmpp, sessionid, "Reverse ssh tunnel not started : %s" % detail)
        return

    pidpath = tunnelfile or os.path.join(bindir, "%s.pid" % proc.pid)
    with open(pidpath, "w", encoding="ascii") as f:
        f.write(str(proc.pid))
    logger.info(
        "Reverse SSH tunnel started, relay port %s, local port %s, PID %s",
        data["port"],
        remoteport,
        proc.pid,
    )
    _xmpplog(
        objectxmpp,
        sessionid,
        "Creating reverse ssh tunnel [persistence: %s PID : %s] %s"
        % (persistence, proc.pid, " ".join(cmd[:-1] if cmd[-1] == "-v" else cmd)),
    )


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
    returnmessage = dataerreur.copy()
    if objectxmpp.config.agenttype in ["relayserver"]:
        if "request" not in data and "typeinfo" in data:
            # Copie de la reponse askinfo renvoyee au relais par un substitut
            # (sendemettor) : le poste a deja recu l'ordre, rien a faire ici.
            logger.debug(
                "Reverse SSH session %s: copy of the askinfo answer from %s ignored",
                sessionid,
                message["from"],
            )
            return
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
                logger.error(
                    "Reverse SSH request %s from %s has no request field",
                    sessionid,
                    message["from"],
                )
                if message["from"] == "console":
                    objectxmpp.send_message_agent("console", dataerreur)
                else:
                    objectxmpp.send_message_agent(
                        message["from"], dataerreur, mtype="chat"
                    )
                return
            if data["request"] == "askinfo":
                returnmessage["data"] = data
                returnmessage["data"]["fromplugin"] = plugin["NAME"]
                returnmessage["data"]["typeinfo"] = "info_xmppmachinebyuuid"
                returnmessage["data"]["sendother"] = "data@infos@jid"
                # Le substitut envoie l'ordre au poste ; une copie au relais ne sert a rien
                returnmessage["data"]["sendemettor"] = False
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
                if message["from"] == "console":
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
                # Le substitut envoie l'ordre au poste ; une copie au relais ne sert a rien
                returnmessage["data"]["sendemettor"] = False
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
                # exec (et non &) : le PID gardé par l'agent est celui de ssh,
                # ce qui permet de fermer le tunnel précédent du même type
                dd = """#!/bin/bash
                exec /usr/bin/ssh -N -T -%s %s:localhost:%s -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ExitOnForwardFailure=yes -o ServerAliveInterval=10 -o ServerAliveCountMax=3 -i "%s" -l reversessh %s -p %s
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
                if data["persistence"].lower() != "no":
                    # Tunnels vers le même port restés ouverts (versions
                    # précédentes, redémarrage de l'agent) : ils occupent le
                    # port du relais et empêchent le nouveau tunnel de l'ouvrir
                    killed = subprocess.run(
                        ["pkill", "-f", "%s:localhost:%s" % (data["port"], remoteport)]
                    ).returncode == 0
                    # Laisse au relais le temps de libérer le port
                    # (ExitOnForwardFailure arrêterait le nouveau tunnel)
                    if killed or data["persistence"] in objectxmpp.reversesshmanage:
                        time.sleep(1)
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
                _windows_reverse_ssh(
                    objectxmpp, data, message, sessionid, reversetype, remoteport,
                    reversessh_server_port,
                )
            elif sys.platform.startswith("darwin"):
                filekey = os.path.join(
                    os.path.expanduser("~medullauser"), ".ssh", "id_rsa"
                )
                dd = "#!/bin/bash\nexec /usr/bin/ssh -N -T -%s %s:localhost:%s -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ServerAliveInterval=10 -o ServerAliveCountMax=3 -o ExitOnForwardFailure=yes -i \"%s\" -l reversessh %s -p %s\n" % (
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
                if data["persistence"].lower() != "no":
                    # Tunnels vers le même port restés ouverts (redémarrage de
                    # l'agent) : ils occupent le port du relais et empêchent le
                    # nouveau tunnel de l'ouvrir
                    killed = subprocess.run(
                        ["pkill", "-f", "%s:localhost:%s" % (data["port"], remoteport)]
                    ).returncode == 0
                    # Laisse au relais le temps de libérer le port
                    # (ExitOnForwardFailure arrêterait le nouveau tunnel)
                    if killed or data["persistence"] in objectxmpp.reversesshmanage:
                        time.sleep(1)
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
