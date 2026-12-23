#!/usr/bin/env python3
# -*- coding: utf-8; -*-
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

import os
import sys
import platform
import json
import logging
import time
import shlex
from .utils import (
    shellcommandtimeout,
    file_put_contents,
    file_get_contents,
    decode_strconsole,
    encode_strconsole,
    keypub,
    restartsshd,
    pulseuser_useraccount_mustexist,
    pulseuser_profile_mustexist,
    create_idrsa_on_client,
    add_key_to_authorizedkeys_on_client,
    powerschellscriptps1,
    getHomedrive,
    openssh_tool,
    agent_script,
    user_graphical_session,
    user_session_launcher,
)
import socket
import shutil
import ctypes
import locale
from . import winsession
from .agentconffile import (
    conffilename,
    medullaPath,
    kiosk_icon,
    directoryconffile,
    pulseTempDir,
    conffilenametmp,
    rotation_file,
)
import zlib
import re
import base64
import traceback
import subprocess
import psutil
from lib.managepackage import managepackage
from lib.update_remote_agent import Update_Remote_Agent
from .utils_psutil import (
    sensors_battery,
    winservices,
    clone_ps_aux,
    disk_usage,
    sensors_fans,
    mmemory,
    ifconfig,
    cpu_num,
    netstat,
)
from lib.update_remote_agent import agentinfoversion

if sys.platform.startswith("win"):
    import win32net
    import win32serviceutil

logger = logging.getLogger()


def callXmppFunctionIq(functionname, *args, **kwargs):
    return getattr(functionsynchroxmpp, functionname)(*args, **kwargs)


def dispach_iq_command(xmppobject, jsonin):
    """
    this function doit retourner un json string
    """
    data = json.loads(jsonin)

    # functions synch list
    listactioncommand = [
        "test",
        "remotecommandshell",
        "listremotefileedit",
        "remotefileeditaction",
        "remotexmppmonitoring",
        "keypub",
        "information",
        "keyinstall",
        "packageslist",
        "reversesshqa",
        "get_id_rsa",
        "screenlayout",
        "remotecontrolnotify",
    ]
    if data["action"] in listactioncommand:
        logger.debug("Calling IQ function %s", data["action"])
        result = callXmppFunctionIq(data["action"], xmppobject=xmppobject, data=data)
        if not isinstance(result, str):
            logging.getLogger().warning(
                "IQ function %s did not return a JSON string", data["action"]
            )
        return result
    else:
        logger.warning("Unknown IQ function %s requested, ignored", data["action"])
        return ""


def logdeploymsg(xmppobject, msg, sessionid):
    xmppobject.xmpplog(
        msg,
        type="deploy",
        sessionname=sessionid,
        priority=-1,
        action="xmpplog",
        who=xmppobject.boundjid.bare,
        module="Deployment | Cluster | Notify",
        date=None,
    )


def normalize_screen_layout(rawscreens):
    """
    Screens as (x, y, width, height), positions being unsigned 32-bit registry values.
    Returns them in the virtual desktop frame (origin top-left), deduplicated, sorted by x then y.
    """
    screens = set()
    for x, y, width, height in rawscreens:
        if width <= 0 or height <= 0:
            continue
        x = x - 0x100000000 if x >= 0x80000000 else x
        y = y - 0x100000000 if y >= 0x80000000 else y
        screens.add((x, y, width, height))
    if not screens:
        return []
    minx = min(screen[0] for screen in screens)
    miny = min(screen[1] for screen in screens)
    return [
        {"x": x - minx, "y": y - miny, "width": width, "height": height}
        for x, y, width, height in sorted(screens)
    ]


def read_windows_screen_layout():
    """
    Raw screens of the active display configuration, read in the Windows registry.
    The active configuration is the stored one with the highest Timestamp.
    """
    import winreg

    configurations = "SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers\\Configuration"
    latest = -1
    rawscreens = []
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, configurations) as root:
        for index in range(winreg.QueryInfoKey(root)[0]):
            try:
                with winreg.OpenKey(root, winreg.EnumKey(root, index)) as configuration:
                    timestamp = winreg.QueryValueEx(configuration, "Timestamp")[0]
                    if isinstance(timestamp, bytes):
                        timestamp = int.from_bytes(timestamp, "little")
                    if timestamp <= latest:
                        continue
                    found = []
                    for position in range(winreg.QueryInfoKey(configuration)[0]):
                        with winreg.OpenKey(
                            configuration, winreg.EnumKey(configuration, position)
                        ) as screen:
                            found.append(
                                tuple(
                                    int(winreg.QueryValueEx(screen, name)[0])
                                    for name in (
                                        "Position.cx",
                                        "Position.cy",
                                        "PrimSurfSize.cx",
                                        "PrimSurfSize.cy",
                                    )
                                )
                            )
                    if found:
                        latest = timestamp
                        rawscreens = found
            except (OSError, TypeError, ValueError):
                continue
    return rawscreens


def remote_control_texts():
    """
    Texts of the remote control notification: per language, the title then
    the sentence of each event.
    """
    return {
        "fr": (
            "Prise en main à distance",
            {
                "observe": "Un technicien regarde votre écran.",
                "control": "Un technicien prend le contrôle de votre poste.",
                "end": "La prise en main est terminée.",
            },
        ),
        "en": (
            "Remote control",
            {
                "observe": "A technician is viewing your screen.",
                "control": "A technician is taking control of your computer.",
                "end": "The remote control session has ended.",
            },
        ),
        "es": (
            "Control remoto",
            {
                "observe": "Un técnico está viendo su pantalla.",
                "control": "Un técnico toma el control de su equipo.",
                "end": "El control remoto ha terminado.",
            },
        ),
    }


def windows_user_language(user):
    """
    Two-letter display language of a Windows user, read in his registry
    hive, which is loaded while his session is open. Without it, the
    language of the system.
    """
    import winreg
    import win32security

    sid = None
    try:
        sid = win32security.ConvertSidToStringSid(
            win32security.LookupAccountName(None, user)[0]
        )
    except Exception as e:
        logger.debug("Language of user %s: no SID for this name: %s", user, e)
    if sid:
        for key, name in (
            ("Control Panel\\Desktop", "PreferredUILanguages"),
            ("Control Panel\\International\\User Profile", "Languages"),
        ):
            try:
                with winreg.OpenKey(winreg.HKEY_USERS, "%s\\%s" % (sid, key)) as settings:
                    languages = winreg.QueryValueEx(settings, name)[0]
            except OSError:
                continue
            if isinstance(languages, str):
                languages = [languages]
            if languages and languages[0]:
                return languages[0][:2].lower()
    # The agent runs as SYSTEM: its own display language is the one of the system
    language = locale.windows_locale.get(
        ctypes.windll.kernel32.GetUserDefaultUILanguage(), ""
    )
    return language[:2].lower()


def user_language(user):
    """
    Two-letter language of a user, read on the system: the agent runs under
    a system account, its own language is not his. Windows: the display
    language of the user, then the one of the system. Linux: the language
    chosen in his session, then the one of the system. Empty when none can
    be read.
    """
    if sys.platform.startswith("win"):
        return windows_user_language(user)
    language = ""
    # Language chosen by the user in his session, then the one of the system
    for path, key in (
        (os.path.join("/var/lib/AccountsService/users", user), "Language="),
        ("/etc/default/locale", "LANG="),
        ("/etc/locale.conf", "LANG="),
    ):
        try:
            with open(path, "r") as settings:
                values = [
                    line.strip()[len(key):].strip("\"'")
                    for line in settings
                    if line.strip().startswith(key)
                ]
        except Exception:
            continue
        if values and values[0]:
            language = values[0]
            break
    language = language or os.environ.get("LANG", "")
    return language[:2].lower()


def remote_control_frame_processes(user=None):
    """
    Processes of the notification script drawing the frame, found by their
    command line: on Linux and macOS the pid given back at the start is the
    one of the session launcher, not the one of the script.

    Args:
        user: only the frames of this user, so that the process of another
            account cannot pass for the frame of the connected user.
    """
    script = os.path.normcase(agent_script("medulla_notification.py"))
    found = []
    for process in psutil.process_iter(["cmdline", "username"]):
        command = process.info["cmdline"] or []
        if (
            len(command) > 2
            and os.path.normcase(os.path.realpath(command[1])) == script
            and "--remote-frame" in command[2:]
        ):
            owner = (process.info["username"] or "").split("\\")[-1]
            if user is None or owner.lower() == user.lower():
                found.append(process)
    return found


def update_remote_control_frame(event, vnc_port):
    """
    Frame around the screens of the connected user for a remote control event:
    shown while the session is observed or controlled, removed at its end.

    Returns:
        bool: True when a frame is running or was started.
    """
    if event not in ("observe", "control", "end"):
        return False

    processes = remote_control_frame_processes()
    if event == "end":
        for process in processes:
            try:
                process.terminate()
                logger.debug("Remote control frame stopped, pid %s", process.pid)
            except psutil.NoSuchProcess:
                pass
            except Exception as e:
                logger.warning(
                    "Remote control frame of pid %s could not be stopped: %s",
                    process.pid,
                    e,
                )
        return False

    script = agent_script("medulla_notification.py")
    if not os.path.isfile(script):
        logger.warning(
            "Remote control frame %s not shown, script missing %s", event, script
        )
        return False
    options = [script, "--remote-frame", str(vnc_port)]

    if sys.platform.startswith("win"):
        session_id, user = winsession.active_session_user()
        if session_id is None:
            logger.info(
                "Remote control frame %s not shown, no user session is open", event
            )
            return False
        if remote_control_frame_processes(user):
            return True
        result = winsession.run_in_session(
            [winsession.gui_python()] + options,
            session_id=session_id,
            wait=False,
            as_user=True,
        )
        if result["code"] != 0:
            logger.warning(
                "Remote control frame %s not shown, the script could not be started in the session of user %s",
                event,
                user,
            )
            return False
        logger.debug(
            "Remote control frame %s shown in the session of user %s, pid %s",
            event,
            user,
            result["pid"],
        )
        return True

    if not sys.platform.startswith(("linux", "darwin")):
        return False
    session = user_graphical_session()
    if session is None:
        logger.info(
            "Remote control frame %s not shown, no user session is open", event
        )
        return False
    if remote_control_frame_processes(session["user"]):
        return True
    env = {}
    if sys.platform.startswith("linux"):
        # A Wayland client can neither place a window nor keep it on top
        if session["type"] == "wayland" or "DISPLAY" not in session["env"]:
            logger.info(
                "Remote control frame %s not shown, the %s session of user %s cannot hold it",
                event,
                session["type"],
                session["user"],
            )
            return False
        env = dict(session["env"], QT_QPA_PLATFORM="xcb")
    subprocess.Popen(
        user_session_launcher(session["user"], session["uid"], env)
        + [sys.executable]
        + options,
        close_fds=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    logger.debug(
        "Remote control frame %s shown in the session of user %s",
        event,
        session["user"],
    )
    return True


def show_remote_control_notification(event):
    """
    System notification of a remote control event, started in the session
    of the connected user without waiting for it.

    Returns:
        bool: True when the notification was started.
    """
    texts = remote_control_texts()
    if event not in texts["en"][1]:
        logger.warning("Remote control notification not shown, unknown event %s", event)
        return False

    if sys.platform.startswith("win"):
        session_id, user = winsession.active_session_user()
        if session_id is None:
            logger.info(
                "Remote control notification %s not shown, no user session is open",
                event,
            )
            return False
        script = agent_script("medulla_notification.py")
        if not os.path.isfile(script):
            logger.warning(
                "Remote control notification %s not shown, script missing %s",
                event,
                script,
            )
            return False
        title, sentences = texts.get(user_language(user), texts["en"])
        # The script reads its texts in base64
        result = winsession.run_in_session(
            [
                winsession.gui_python(),
                script,
                "--remote-toast",
                "-B",
                base64.b64encode(title.encode("utf-8")).decode("ascii"),
                "-M",
                base64.b64encode(sentences[event].encode("utf-8")).decode("ascii"),
            ],
            session_id=session_id,
            wait=False,
            as_user=True,
        )
        if result["code"] != 0:
            logger.warning(
                "Remote control notification %s not shown, the script could not be started in the session of user %s",
                event,
                user,
            )
            return False
        logger.debug(
            "Remote control notification %s shown in the session of user %s",
            event,
            user,
        )
        return True

    if not sys.platform.startswith("linux"):
        # macOS warns the user itself as soon as its screen is shared
        return False

    session = user_graphical_session()
    if session is None:
        logger.info(
            "Remote control notification %s not shown, no user session is open", event
        )
        return False
    if shutil.which("notify-send") is None:
        logger.warning(
            "Remote control notification %s not shown, notify-send is not installed",
            event,
        )
        return False
    title, sentences = texts.get(user_language(session["user"]), texts["en"])
    runtime_dir = "/run/user/%s" % session["uid"]
    command = user_session_launcher(
        session["user"],
        session["uid"],
        {
            "XDG_RUNTIME_DIR": runtime_dir,
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=%s/bus" % runtime_dir,
        },
    )
    if shutil.which("gdbus") is None:
        command += ["notify-send"]
    else:
        # GNOME keeps a notification on screen as long as the user is idle:
        # it is closed after a few seconds, as Windows does by itself.
        command += [
            "sh",
            "-c",
            'id=$(notify-send -p "$@") && sleep 6 && gdbus call --session'
            " --dest org.freedesktop.Notifications"
            " --object-path /org/freedesktop/Notifications"
            ' --method org.freedesktop.Notifications.CloseNotification "$id"',
            "sh",
        ]
    command += ["-a", "Medulla"]
    icon = kiosk_icon()
    if icon and os.path.isfile(icon):
        command += ["-h", "string:image-path:%s" % icon]
    command += [title, sentences[event]]
    subprocess.Popen(
        command,
        close_fds=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    logger.debug(
        "Remote control notification %s shown in the session of user %s",
        event,
        session["user"],
    )
    return True


class functionsynchroxmpp:
    """
    this function must return json string
    """

    @staticmethod
    def test(xmppobject, data):
        return json.dumps(data)

    @staticmethod
    def get_id_rsa(xmppobject, data):
        private_key_ars = os.path.join(
            os.path.expanduser("~reversessh"), ".ssh", "id_rsa"
        )
        result = {"private_key_ars": file_get_contents(private_key_ars)}
        result["public_key_ars"] = file_get_contents(f"{private_key_ars}.pub")
        return json.dumps(result)

    @staticmethod
    def reversesshqa(xmppobject, data):
        """
        call directement plugin reverse ssh
        """
        datareverse = data["data"]
        portproxy = datareverse["portproxy"]
        remoteport = datareverse["remoteport"]
        if "private_key_ars" in datareverse:
            private_key_ars = datareverse["private_key_ars"].strip(" \t\n\r")
            create_idrsa_on_client("pulseuser", private_key_ars)
        if sys.platform.startswith("linux"):
            filekey = os.path.join(os.path.expanduser("~pulseuser"), ".ssh", "id_rsa")
            dd = """#!/bin/bash
            /usr/bin/ssh -t -t -%s 0.0.0.0:%s:%s:%s -o StrictHostKeyChecking=no -i "%s" -l reversessh %s -p %s&
            """ % (
                datareverse["type_reverse"],
                datareverse["portproxy"],
                datareverse["ipAM"],
                datareverse["remoteport"],
                filekey,
                datareverse["ipARS"],
                datareverse["port_ssh_ars"],
            )
            reversesshsh = os.path.join(
                os.path.expanduser("~pulseuser"), "reversessh.sh"
            )
            file_put_contents(reversesshsh, dd)
            os.chmod(reversesshsh, 0o700)
            args = shlex.split(reversesshsh)
            result = subprocess.Popen(args)
            logger.debug(
                "Reverse SSH tunnel started to %s:%s, proxy port %s, remote port %s",
                datareverse["ipARS"],
                datareverse["port_ssh_ars"],
                portproxy,
                remoteport,
            )
            # /usr/bin/ssh -t -t -R 36591:localhost:22 -o StrictHostKeyChecking=no -i /var/lib/pulse2/.ssh/id_rsa -l reversessh 212.83.136.107 -p 22
        elif sys.platform.startswith("win"):
            ################# win reverse #################
            try:
                win32net.NetUserGetInfo("", "pulseuser", 0)
                filekey = os.path.join(getHomedrive(), ".ssh", "id_rsa")
            except Exception:
                filekey = os.path.join(medullaPath(), ".ssh", "id_rsa")

            sshexec = openssh_tool("ssh.exe")
            reversesshps1 = os.path.join(medullaPath(), "bin", "reversessh.ps1")
            linecmd = [
                """$process = Start-Process -FilePath "%s" -ArgumentList "-t -t -%s %s:127.0.0.1:%s -o StrictHostKeyChecking=no -i `"%s`" -l reversessh %s -p %s" -PassThru""" % (sshexec, datareverse["type_reverse"], datareverse["portproxy"], remoteport, filekey, datareverse["ipARS"], datareverse["port_ssh_ars"]),
                """-PassThru""",
                """$sshPID = $process.Id""",
                """Write-Output "SSH process PID: $sshPID" """,
                """$sshPID | Out-File -FilePath "C:\\Progra~1\\Medulla\\bin\\$sshPID.pid" -Encoding ASCII""",
            ]
            cmd = "\r\n".join(linecmd)

            if not os.path.exists(os.path.join(medullaPath(), "bin")):
                os.makedirs(os.path.join(medullaPath(), "bin"))
            file_put_contents(reversesshps1, cmd)
            result = powerschellscriptps1(reversesshps1)
            time.sleep(2)
        elif sys.platform.startswith("darwin"):
            filekey = os.path.join(os.path.expanduser("~pulseuser"), ".ssh", "id_rsa")
            cmd = """#!/bin/bash
            /usr/bin/ssh -t -t -%s 0.0.0.0:%s:%s:%s -o StrictHostKeyChecking=no -i "%s" -l reversessh %s -p %s&
            """ % (
                datareverse["type_reverse"],
                datareverse["portproxy"],
                datareverse["ipAM"],
                datareverse["remoteport"],
                filekey,
                datareverse["ipARS"],
                datareverse["port_ssh_ars"],
            )
            reversesshsh = os.path.join(
                os.path.expanduser("~pulseuser"), "reversessh.sh"
            )
            file_put_contents(reversesshsh, cmd)
            os.chmod(reversesshsh, 0o700)
            args = shlex.split(reversesshsh)
            result = subprocess.Popen(args)
        else:
            logger.warning(
                "Reverse SSH tunnel not started: platform %s is not supported",
                sys.platform,
            )
        return json.dumps(data)

    @staticmethod
    def remotecommandshell(xmppobject, data):
        result = shellcommandtimeout(
            encode_strconsole(data["data"]), timeout=data["timeout"]
        ).run()
        re = [decode_strconsole(x).strip(os.linesep) + "\n" for x in result["result"]]
        result["result"] = re
        return json.dumps(result)

    @staticmethod
    def keypub(xmppobject, data):
        # verify relayserver
        try:
            result = {"result": {"key": keypub()}, "error": False, "numerror": 0}
        except Exception:
            logger.exception("Failed to read the SSH public key requested by IQ")
            result = {"result": {"key": ""}, "error": True, "numerror": 2}
        return json.dumps(result)

    @staticmethod
    def keyinstall(xmppobject, data):
        restartsshd()
        try:
            if "keyinstall" not in data["action"]:
                logger.error(
                    "SSH key installation refused: unexpected action %s in the IQ",
                    data["action"],
                )
                data["action"] = "resultkeyinstall"
                data["ret"] = 20
                data["data"]["msg_error"] = ["error format message"]
                return json.dumps(data, indent=4)
            # Make sure user account and profile exists
            username = "medullauser" if sys.platform.startswith("darwin") else "pulseuser"
            result, msglog = pulseuser_useraccount_mustexist(username)
            if result is False:
                logger.error(msglog)
            msgaction = [msglog]
            result, msglog = pulseuser_profile_mustexist(username)
            if result is False:
                logger.error(msglog)
            msgaction.append(msglog)

            # Add the keys to pulseuser account
            if "keyreverseprivatssh" in data["data"]:
                result, msglog = create_idrsa_on_client(
                    username, data["data"]["keyreverseprivatssh"]
                )
                if result is False:
                    logger.error(msglog)
                msgaction.append(msglog)
            result, msglog = add_key_to_authorizedkeys_on_client(
                username, data["data"]["key"]
            )
            if result is False:
                logger.error(msglog)
            msgaction.append(msglog)

            # Send logs to logger
            for line in msgaction:
                xmppobject.xmpplog(
                    line,
                    type="deploy",
                    sessionname=data["data"]["sessionid"],
                    priority=-1,
                    action="xmpplog",
                    who=xmppobject.boundjid.bare,
                    how="",
                    why="",
                    module="Deployment | Notify",
                    date=None,
                    fromuser="",
                    touser="",
                )

            data["action"] = "resultkeyinstall"
            data["ret"] = 0
            data["data"] = {"msg_action": msgaction}
            return json.dumps(data, indent=4)
        except Exception:
            logger.exception("Failed to install the SSH keys requested by IQ")
            data["action"] = "resultkeyinstall"
            data["ret"] = 255
            msgaction.append(f"{traceback.format_exc()}")
            data["data"]["msg_error"] = msgaction
            resltatreturn = json.dumps(data, indent=4)
            return resltatreturn

    @staticmethod
    def information(xmppobject, data):
        result = {"result": {"informationresult": {}}, "error": False, "numerror": 0}
        for info_ask in data["data"]["listinformation"]:
            try:
                if info_ask == "add_proxy_port_reverse":
                    if "param" in data["data"] and "proxyport" in data["data"]["param"]:
                        if xmppobject.config.agenttype in ["relayserver"]:
                            xmppobject.manage_persistence_reverse_ssh.add_port(
                                data["data"]["param"]["proxyport"]
                            )
                elif info_ask == "battery":
                    result["result"]["informationresult"][info_ask] = decode_strconsole(
                        sensors_battery()
                    )
                elif info_ask == "clean_reverse_ssh":
                    if xmppobject.config.agenttype in ["relayserver"]:
                        # on clean les reverse ssh non utiliser
                        xmppobject.manage_persistence_reverse_ssh.terminate_reverse_ssh_not_using()
                elif info_ask == "clone_ps_aux":
                    result["result"]["informationresult"][info_ask] = decode_strconsole(
                        clone_ps_aux()
                    )
                elif info_ask == "cpu_num":
                    result["result"]["informationresult"][info_ask] = decode_strconsole(
                        cpu_num()
                    )
                elif info_ask == "disk_usage":
                    result["result"]["informationresult"][info_ask] = decode_strconsole(
                        disk_usage()
                    )
                elif info_ask == "folders_packages":
                    result["result"]["informationresult"][
                        info_ask
                    ] = managepackage.packagedir()
                elif info_ask == "force_reconf":
                    filedata = ["BOOLCONNECTOR", "action_force_reconfiguration"]
                    for filename in filedata:
                        file = open(
                            os.path.join(
                                os.path.dirname(os.path.realpath(__file__)),
                                "..",
                                filename,
                            ),
                            "w",
                        )
                        file.close()
                        xmppobject.reconfagent()
                    result["result"]["informationresult"][info_ask] = (
                        "action force " "reconfiguration for" % xmppobject.boundjid.bare
                    )
                elif info_ask == "get_ars_key_id_rsa":
                    private_key_ars = os.path.join(
                        os.path.expanduser("~reversessh"), ".ssh", "id_rsa"
                    )
                    result["result"]["informationresult"][info_ask] = file_get_contents(
                        private_key_ars
                    )
                elif info_ask == "get_ars_key_id_rsa_pub":
                    public_key_ars = os.path.join(
                        os.path.expanduser("~reversessh"), ".ssh", "id_rsa.pub"
                    )
                    result["result"]["informationresult"][info_ask] = file_get_contents(
                        public_key_ars
                    )
                elif info_ask == "get_free_tcp_port":
                    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    tcp.bind(("", 0))
                    addr, port = tcp.getsockname()
                    tcp.close()
                    result["result"]["informationresult"][info_ask] = port
                elif info_ask == "ifconfig":
                    result["result"]["informationresult"][info_ask] = decode_strconsole(
                        ifconfig()
                    )
                elif info_ask == "invent_xmpp":
                    result["result"]["informationresult"][
                        info_ask
                    ] = xmppobject.searchInfoMachine()
                elif info_ask == "keypub":
                    result["result"]["informationresult"][info_ask] = keypub()
                elif info_ask == "mmemory":
                    result["result"]["informationresult"][info_ask] = decode_strconsole(
                        mmemory()
                    )
                elif info_ask == "netstat":
                    result["result"]["informationresult"][info_ask] = decode_strconsole(
                        netstat()
                    )
                elif info_ask == "os":
                    result["result"]["informationresult"][info_ask] = sys.platform
                elif info_ask == "os_version":
                    result["result"]["informationresult"][
                        info_ask
                    ] = platform.platform()
                elif info_ask == "profiluserpulse":
                    result["result"]["informationresult"][info_ask] = "pulseuser"
                elif info_ask == "sensors_fans":
                    result["result"]["informationresult"][info_ask] = decode_strconsole(
                        sensors_fans()
                    )
                elif info_ask == "winservices":
                    result["result"]["informationresult"][info_ask] = decode_strconsole(
                        winservices()
                    )
            except Exception as e:
                logger.warning(
                    "Information %s requested by IQ could not be collected: %s",
                    info_ask,
                    e,
                )
                result["result"]["informationresult"][info_ask] = ""
        return json.dumps(result)

    @staticmethod
    def listremotefileedit(xmppobject, data):
        listfileedit = [
            x for x in os.listdir(directoryconffile()) if x.endswith(".ini")
        ]
        data["data"] = {"result": listfileedit}
        return json.dumps(data)

    @staticmethod
    def screenlayout(xmppobject, data):
        screens = []
        if sys.platform.startswith("win"):
            try:
                screens = normalize_screen_layout(read_windows_screen_layout())
            except Exception as e:
                logger.warning("Screen layout could not be read: %s", e)
        data["data"] = {"screens": screens}
        return json.dumps(data)

    @staticmethod
    def remotecontrolnotify(xmppobject, data):
        shown = False
        try:
            shown = show_remote_control_notification(data["data"]["event"])
        except Exception as e:
            logger.warning("Remote control notification could not be shown: %s", e)
        try:
            update_remote_control_frame(
                data["data"]["event"],
                int(getattr(xmppobject.config, "rfbport", 5900)),
            )
        except Exception as e:
            logger.warning("Remote control frame could not be updated: %s", e)
        data["data"] = {"shown": shown}
        return json.dumps(data)

    @staticmethod
    def remotexmppmonitoring(xmppobject, data):
        result = ""
        if data["data"] == "battery":
            result = decode_strconsole(sensors_battery())
        elif data["data"] == "winservices":
            result = decode_strconsole(winservices())
        elif data["data"] == "clone_ps_aux":
            result = decode_strconsole(clone_ps_aux())
        elif data["data"] == "disk_usage":
            result = decode_strconsole(disk_usage())
        elif data["data"] == "sensors_fans":
            result = decode_strconsole(sensors_fans())
        elif data["data"] == "mmemory":
            result = decode_strconsole(mmemory())
        elif data["data"] == "ifconfig":
            result = decode_strconsole(ifconfig())
        elif data["data"] == "cpu_num":
            result = decode_strconsole(cpu_num())
        elif data["data"] == "agentinfos":
            # on doit verifie que l'image existe.
            descriptorimage = Update_Remote_Agent(xmppobject.img_agent)
            result = decode_strconsole(agentinfoversion(xmppobject))
        elif data["data"] == "netstat":
            result = decode_strconsole(netstat())
            result = re.sub("[ ]{2,}", "@", result)
        else:
            datastruct = json.loads(data["data"])
            if "subaction" in datastruct:
                result = functionsynchroxmpp.__execfunctionmonitoringparameter(
                    datastruct, xmppobject
                )
        if isinstance(result, str):
            result = result.encode("utf-8")
        result = base64.b64encode(zlib.compress(result, 9)).decode("utf-8")
        data["result"] = result
        return json.dumps(data)

    @staticmethod
    def __execfunctionmonitoringparameter(data, xmppobject):
        result = ""
        try:
            if data["subaction"] == "cputimes":
                func = getattr(sys.modules[__name__], data["subaction"])
                return decode_strconsole(
                    json.dumps(func(*data["args"], **data["kwargs"]))
                )
            elif data["subaction"] == "litlog":
                func = getattr(
                    sys.modules[__name__], "showlinelog"
                )  # call showlinelog from util
                data["kwargs"]["logfile"] = xmppobject.config.logfile
                return decode_strconsole(
                    json.dumps(func(*data["args"], **data["kwargs"]))
                )
            else:
                return ""
        except Exception as e:
            logger.exception(
                "Monitoring function %s requested by IQ failed", data.get("subaction")
            )
            return ""

    @staticmethod
    def remotefileeditaction(xmppobject, data):
        if "data" in data and "action" in data["data"]:
            if data["data"]["action"] == "loadfile":
                if "file" in data["data"]:
                    filename = os.path.join(directoryconffile(), data["data"]["file"])
                    if os.path.isfile(filename):
                        filedata = file_get_contents(filename)
                        data["data"] = {
                            "result": filedata,
                            "error": False,
                            "numerror": 0,
                        }
                        return json.dumps(data)
                    else:
                        data["data"] = {
                            "result": "error file missing",
                            "error": True,
                            "numerror": 128,
                        }
                else:
                    data["data"] = {"result": "error name file missing"}
            elif data["data"]["action"] == "create":
                if (
                    "file" in data["data"]
                    and data["data"]["file"] != ""
                    and "content" in data["data"]
                ):
                    filename = os.path.join(directoryconffile(), data["data"]["file"])
                    file_put_contents(filename, data["data"]["content"])
                    data["data"] = {
                        "result": f"create file {filename}",
                        "error": False,
                        "numerror": 0,
                    }
                    return json.dumps(data)
                else:
                    data["data"] = {
                        "result": "error create file : name file missing",
                        "error": True,
                        "numerror": 129,
                    }
            elif data["data"]["action"] == "save":
                if (
                    "file" in data["data"]
                    and data["data"]["file"] != ""
                    and "content" in data["data"]
                ):
                    filename = os.path.join(directoryconffile(), data["data"]["file"])
                    if os.path.isfile(filename):
                        file_put_contents(filename, data["data"]["content"])
                        data["data"] = {
                            "result": f"save file {filename}",
                            "error": False,
                            "numerror": 0,
                        }
                        return json.dumps(data)
                    else:
                        data["data"] = {
                            "result": f"error save config file {filename} missing",
                            "error": True,
                            "numerror": 130,
                        }
            elif data["data"]["action"] == "listconfigfile":
                listfileedit = [
                    x
                    for x in os.listdir(directoryconffile())
                    if (x.endswith(".ini") or x.endswith(".ini.local"))
                ]
                data["data"] = {"result": listfileedit, "error": False, "numerror": 0}
                return json.dumps(data)
            else:
                data["data"] = {
                    "result": "error the action parameter is not correct ",
                    "error": True,
                    "numerror": 131,
                }
        else:
            data["data"] = {
                "result": "error action remotefileeditaction parameter incorrect",
                "error": True,
                "numerror": 132,
            }
        return json.dumps(data)

    @staticmethod
    def packageslist(xmppobject, data):
        packages_path = os.path.join("/", "var", "lib", "pulse2", "packages")
        packages_list = {"total": 0, "datas": []}
        total = 0
        for folder, sub_folders, files in os.walk(packages_path):
            size_bytes = 0
            if (
                files
                and os.path.isfile(os.path.join(folder, "conf.json"))
                or os.path.isfile(os.path.join(folder, "xmppdeploy.json"))
            ):
                total += 1
                _files = []
                count_files = 0
                for f in files:
                    count_files += 1
                    path = os.path.join(folder, f)
                    size_bytes += os.stat(path).st_size
                    _files.append((f, os.stat(path).st_size))

                name = folder.split("/")[-1]
                licenses = ""
                metagenerator = ""
                description = ""
                version = ""
                targetos = ""
                methodtransfer = ""
                try:
                    with open(os.path.join(folder, "conf.json"), "r") as conf_file:
                        conf_json = json.load(conf_file)
                        if "licenses" in conf_json:
                            licenses = conf_json["licenses"]
                except BaseException:
                    pass

                try:
                    with open(
                        os.path.join(folder, "xmppdeploy.json"), "r"
                    ) as deploy_file:
                        deploy_json = json.load(deploy_file)
                        if "metagenerator" in deploy_json["info"]:
                            metagenerator = deploy_json["info"]["metagenerator"]
                        if "name" in deploy_json["info"]:
                            name = deploy_json["info"]["name"]
                        if "description" in deploy_json["info"]:
                            description = deploy_json["info"]["description"]
                        if "version" in deploy_json["info"]:
                            version = deploy_json["info"]["version"]
                        if "methodtransfer" in deploy_json["info"]:
                            methodtransfer = deploy_json["info"]["methodetransfert"]
                        if "os" in deploy_json["metaparameter"]:
                            targetos = ", ".join(deploy_json["metaparameter"]["os"])
                except BaseException:
                    pass
                packages_list["datas"].append(
                    {
                        "uuid": folder,
                        "size": size_bytes,
                        "targetos": targetos,
                        "version": version,
                        "description": description,
                        "metagenerator": metagenerator,
                        "licenses": licenses,
                        "name": name,
                        "methodtransfer": methodtransfer,
                        "files": _files,
                        "count_files": count_files,
                    }
                )

        packages_list["total"] = total
        return json.dumps(packages_list, indent=4)
