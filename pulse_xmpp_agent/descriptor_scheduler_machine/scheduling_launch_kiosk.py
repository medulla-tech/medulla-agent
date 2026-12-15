# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2017-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

"""
This plugin processes inventory from crontab descriptor time.
"""

import logging
import os
import sys
import platform
import psutil
import subprocess
from pulse_xmpp_agent.lib.utils import file_put_contents, simplecommand
from lib.agentconffile import directoryconffile
import configparser

logger = logging.getLogger()
plugin = {"VERSION": "1.9", "NAME": "scheduling_launch_kiosk", "TYPE": "machine", "SCHEDULED": True}  # fmt: skip

SCHEDULE = {"schedule": "*/5 * * * *", "nb": -1}  # fmt: skip


def schedule_main(objectxmpp):
    cleanup_old_kiosk()

    # Read the configuration on the first call
    num_compteur = getattr(objectxmpp, f'num_call_{plugin["NAME"]}')
    if num_compteur == 0:
        read_config_plugin_agent(objectxmpp)

    # Check if enable_kiosk is set to True in the configuration
    system = platform.system().lower()
    if not getattr(objectxmpp, "enable_kiosk", False):
        reason = "it is disabled in the configuration"
    elif system == "windows":
        reason = launch_kiosk_windows()
    elif system == "linux":
        reason = launch_kiosk_linux()
    elif system == "darwin":
        reason = launch_kiosk_macos()
    else:
        reason = "platform %s is not supported" % system

    # Written when the reason changes, not on every run
    if reason and reason != getattr(objectxmpp, "kiosk_not_started_reason", None):
        logger.debug("Kiosk not started, %s", reason)
    objectxmpp.kiosk_not_started_reason = reason


def launch_kiosk_windows():
    """Start the Kiosk on Windows by injecting it into the interactive session."""
    pid_file = "C:\\Program Files\\Medulla\\bin\\kiosk.pid"

    # Verify if Kiosk is already running using the PID file
    if os.path.exists(pid_file):
        with open(pid_file, "r") as f:
            pid = int(f.read().strip())
        try:
            # Check if the process is still active
            p = psutil.Process(pid)
            if p.is_running() and p.status() != psutil.STATUS_ZOMBIE:
                return
        except psutil.NoSuchProcess:
            logger.debug(
                "Kiosk process is gone, removing its PID file, PID %s", pid
            )
            os.remove(pid_file)

    session_id = get_session_id()
    if not session_id:
        return "no user session is open"

    # Command to launch Kiosk if the process is not active
    # No PAExec (flagged by EDRs): native launch in the user session.
    # The PID file now holds the kiosk PID itself (it used to hold the
    # cmd.exe/paexec PID, which caused duplicate launches).
    # This scheduler and the agent code (lib) are not updated at the same
    # time: without lib/winsession.py, keep the former PAExec launch.
    try:
        from lib.winsession import run_in_session, gui_python
    except ImportError:
        command = f"""C:\\progra~1\\Medulla\\bin\\paexec.exe -accepteula -s -i {session_id} -d "C:\\Program Files\\Python3\\pythonw.exe" -m kiosk_interface"""
        logger.debug("Starting the kiosk with PAExec (agent without winsession)")
        process = subprocess.Popen(command, shell=True)
        with open(pid_file, "w") as f:
            f.write(str(process.pid))
        return

    res = run_in_session(
        [gui_python(), "-m", "kiosk_interface"], session_id=int(session_id), wait=False
    )
    if res["pid"] is None:
        return "the kiosk could not be started: %s" % res["result"]

    # Create the PID file with the PID of the new process
    with open(pid_file, "w") as f:
        f.write(str(res["pid"]))
    logger.info(
        "Kiosk started in the user session %s, PID %d", session_id, res["pid"]
    )


def launch_kiosk_linux():
    """Start the Kiosk on Linux inside the active graphical user session.

    The agent runs as root (system service), but a Qt GUI must run inside the
    user's graphical session (DISPLAY/Wayland, XDG_RUNTIME_DIR, session D-Bus).
    This is the Linux equivalent of the Windows ``paexec -i <session>`` trick:
    we detect the active graphical session and launch the kiosk as that user
    with the relevant environment, using ``runuser`` (no password as root).
    """
    pid_file = "/tmp/kiosk.pid"

    # The kiosk writes its own PID to /tmp/kiosk.pid at startup (see
    # kiosk_interface/__main__.py), so we just rely on it here.
    if is_kiosk_running(pid_file):
        return

    session = get_linux_graphical_session()
    if not session:
        return "no graphical user session is open"

    user = session["user"]
    uid = session["uid"]
    runtime_dir = "/run/user/%s" % uid

    # The most reliable way to attach a GUI to the user's graphical session is
    # to reuse the very environment its own processes run with (DISPLAY,
    # XAUTHORITY, WAYLAND_DISPLAY...). XAUTHORITY in particular is mandatory:
    # without it XWayland/X11 rejects the connection ("Authorization required").
    # This works for both X11 and Wayland (where Qt falls back to XWayland when
    # the native wayland plugin is absent).
    genv = get_user_graphical_env(uid)

    env_vars = {
        "XDG_RUNTIME_DIR": genv.get("XDG_RUNTIME_DIR", runtime_dir),
        "DBUS_SESSION_BUS_ADDRESS": genv.get(
            "DBUS_SESSION_BUS_ADDRESS", "unix:path=%s/bus" % runtime_dir
        ),
    }
    for key in ("DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "XDG_SESSION_TYPE"):
        if key in genv:
            env_vars[key] = genv[key]

    # Last-resort fallback if no display variable could be discovered.
    if "DISPLAY" not in env_vars and "WAYLAND_DISPLAY" not in env_vars:
        env_vars["DISPLAY"] = ":0"

    # Use the agent's own Python interpreter (the venv where the kiosk is
    # installed, e.g. /opt/medulla/bin/python3.11 on Linux), so the kiosk runs
    # with the same interpreter/site-packages as the agent - no hard-coded path.
    command = (
        ["runuser", "-u", user, "--", "env"]
        + ["%s=%s" % (k, v) for k, v in env_vars.items()]
        + [sys.executable, "-m", "kiosk_interface"]
    )

    try:
        subprocess.Popen(
            command,
            close_fds=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        logger.info("Kiosk started in the graphical session of user %s", user)
    except Exception:
        logger.exception("Kiosk start for user %s failed", user)


def launch_kiosk_macos():
    """Start the Kiosk on macOS inside the logged-in user's Aqua session.

    The agent runs as root (LaunchDaemon), but a Qt GUI must run inside the
    console user's graphical (Aqua/WindowServer) session. The macOS equivalent
    of the Windows ``paexec -i <session>`` / Linux ``runuser`` trick is
    ``launchctl asuser <uid> sudo -u <user> ...``: it places the process in the
    per-user GUI launchd domain (gui/<uid>), which is what grants access to
    WindowServer. No DISPLAY/XAUTHORITY juggling is needed (that is X11/Linux).
    """
    pid_file = "/tmp/kiosk.pid"

    # The kiosk writes its own PID to /tmp/kiosk.pid at startup (see
    # kiosk_interface/__main__.py), so we just rely on it here.
    if is_kiosk_running(pid_file):
        return

    user = get_macos_console_user()
    if not user:
        return "no user is logged in on the console"

    uid = _uid_of(user)
    if not uid:
        logger.warning("Kiosk not started, uid of console user %s is unknown", user)
        return

    give_macos_kiosk_log_to(user)

    # Lance python -m kiosk_interface directement (evite Gatekeeper qui refuse
    # le bundle .app non signe). Le bundle /Applications/Medulla Kiosk.app est
    # conserve pour son icone visible dans /Applications, mais le scheduler ne
    # passe pas par `open` pour eviter la validation LaunchServices/Gatekeeper.
    command = [
        "launchctl", "asuser", uid,
        "sudo", "-u", user,
        sys.executable, "-m", "kiosk_interface",
    ]

    try:
        subprocess.Popen(
            command,
            close_fds=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        logger.info("Kiosk started in the graphical session of user %s", user)
    except Exception:
        logger.exception("Kiosk start for user %s failed", user)


def give_macos_kiosk_log_to(user):
    """Make the kiosk log file writable by the user the kiosk is started for.

    On macOS the kiosk logs to a single file, /var/log/medulla/kiosk-interface.log,
    created by the first user who ran the kiosk and writable by him only. Started
    for another user of the same Mac, the kiosk cannot open it and exits at once,
    without any message. The agent runs as root: hand the file over to the user
    the kiosk is about to be started for.
    """
    logfile = "/var/log/medulla/kiosk-interface.log"
    try:
        import pwd

        account = pwd.getpwnam(user)
        if os.path.exists(logfile) and os.stat(logfile).st_uid != account.pw_uid:
            os.chown(logfile, account.pw_uid, account.pw_gid)
            logger.debug("Kiosk log file %s handed over to user %s", logfile, user)
    except Exception as e:
        logger.warning(
            "Kiosk log file %s could not be handed over to user %s: %s",
            logfile,
            user,
            e,
        )


def get_macos_console_user():
    """Return the logged-in GUI (console) user on macOS, or None.

    Uses ``stat -f %Su /dev/console`` (same method as the macOS installer).
    Filters out root / loginwindow / setup users, which mean no real GUI user
    is logged in (login screen, fast-user-switch transition...).
    """
    try:
        res = simplecommand('stat -f "%Su" /dev/console')
        result = res.get("result", [])
        if not result:
            return None
        user = result[0].strip()
        if not user or user in ("root", "loginwindow", "_mbsetupuser"):
            return None
        return user
    except Exception as e:
        logger.warning("Kiosk could not detect the macOS console user: %s", e)
        return None


def is_kiosk_running(pid_file):
    """Return True if a live kiosk process is referenced by ``pid_file``.

    Stale PID files (process gone or zombie) are removed and treated as 'not
    running'.
    """
    if not os.path.exists(pid_file):
        return False
    try:
        with open(pid_file, "r") as f:
            pid = int(f.read().strip())
        p = psutil.Process(pid)
        if p.is_running() and p.status() != psutil.STATUS_ZOMBIE:
            return True
    except (psutil.NoSuchProcess, ValueError, FileNotFoundError):
        pass
    # Stale PID file: clean it up.
    try:
        os.remove(pid_file)
        logger.debug("Stale kiosk PID file %s removed", pid_file)
    except OSError:
        pass
    return False


def get_linux_graphical_session():
    """Detect the active graphical session on Linux.

    Returns a dict ``{user, uid, display, type}`` for the first active x11 or
    wayland session, or ``None`` if none is found. Tries ``loginctl`` first,
    then falls back to parsing ``who``.
    """
    # Preferred path: loginctl (systemd-logind).
    try:
        res = simplecommand("loginctl list-sessions --no-legend")
        for line in res.get("result", []):
            parts = line.split()
            if not parts:
                continue
            session_id = parts[0]
            props = _loginctl_session_props(session_id)
            if props.get("State") == "active" and props.get("Class") == "user" and props.get("Type") in (
                "x11",
                "wayland",
            ):
                user = props.get("Name")
                uid = props.get("User")
                if user and uid:
                    return {
                        "user": user,
                        "uid": uid,
                        "display": props.get("Display", ""),
                        "type": props.get("Type", ""),
                    }
    except Exception as e:
        logger.debug(
            "Kiosk could not detect the graphical session with loginctl: %s", e
        )

    # Fallback: parse `who` output, looking for an X display in parentheses.
    try:
        res = simplecommand("who")
        for line in res.get("result", []):
            if "(:" not in line:
                continue
            cols = line.split()
            if not cols:
                continue
            user = cols[0]
            display = line[line.find("(") + 1 : line.find(")")]
            uid = _uid_of(user)
            if uid:
                return {
                    "user": user,
                    "uid": uid,
                    "display": display,
                    "type": "x11",
                }
    except Exception as e:
        logger.debug("Kiosk could not detect the graphical session with who: %s", e)

    return None


def _loginctl_session_props(session_id):
    """Return the loginctl properties of a session as a dict."""
    props = {}
    res = simplecommand(
        "loginctl show-session %s -p Name -p User -p State -p Type -p Display -p Class"
        % session_id
    )
    for line in res.get("result", []):
        if "=" in line:
            key, value = line.split("=", 1)
            props[key.strip()] = value.strip()
    return props


def get_user_graphical_env(uid):
    """Return the graphical environment of the user's session.

    Scans the processes owned by ``uid`` and reads ``/proc/<pid>/environ`` to
    pick up the graphical-session variables (DISPLAY, XAUTHORITY,
    WAYLAND_DISPLAY, XDG_RUNTIME_DIR, DBUS_SESSION_BUS_ADDRESS...). Returns the
    first candidate exposing both DISPLAY and XAUTHORITY (the usable X case),
    otherwise the richest candidate found, or an empty dict.
    """
    wanted = (
        "DISPLAY",
        "XAUTHORITY",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_SESSION_TYPE",
    )
    try:
        uid = int(uid)
    except (TypeError, ValueError):
        return {}

    best = {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        proc = "/proc/%s" % pid
        try:
            if os.stat(proc).st_uid != uid:
                continue
            with open(os.path.join(proc, "environ"), "rb") as f:
                raw = f.read()
        except (OSError, IOError):
            continue

        env = {}
        for chunk in raw.split(b"\x00"):
            if b"=" not in chunk:
                continue
            key, _, value = chunk.partition(b"=")
            try:
                env[key.decode()] = value.decode()
            except UnicodeDecodeError:
                continue

        candidate = {k: env[k] for k in wanted if k in env}
        # Best case: a process that has both a display and its X cookie.
        if "DISPLAY" in candidate and "XAUTHORITY" in candidate:
            return candidate
        if len(candidate) > len(best):
            best = candidate
    return best


def _uid_of(username):
    """Return the uid (as str) of a username, or None if unknown."""
    try:
        import pwd

        return str(pwd.getpwnam(username).pw_uid)
    except Exception:
        return None


def read_config_plugin_agent(objectxmpp):
    configfilename = os.path.join(directoryconffile(), f'{plugin["NAME"]}.ini')

    # Create the config file if it does not exist
    if not os.path.isfile(configfilename):
        logger.warning(
            "Kiosk launcher configuration file %s is missing, creating it",
            configfilename,
        )
        file_put_contents(
            configfilename,
            "[scheduling_launch_kiosk]\n"
            "# Enable execution of kiosk\n"
            "# enable_kiosk = True\n",
        )

    # Read the configuration file
    Config = configparser.ConfigParser()
    Config.read(configfilename)

    # Set enable_kiosk based on the configuration file
    try:
        objectxmpp.enable_kiosk = Config.getboolean(
            "scheduling_launch_kiosk", "enable_kiosk"
        )
    except (configparser.NoOptionError, configparser.NoSectionError):
        objectxmpp.enable_kiosk = True
    except ValueError:
        logger.warning(
            "Invalid value %s for option enable_kiosk in %s, kiosk considered enabled",
            Config.get("scheduling_launch_kiosk", "enable_kiosk", raw=True),
            configfilename,
        )
        objectxmpp.enable_kiosk = True


def get_session_id():
    try:
        if sys.platform.startswith("win"):
            # Native API rather than "query user" through cmd.exe
            # (repli sur "query user" tant que l'agent n'a pas lib/winsession.py)
            try:
                from lib.winsession import active_session_id
            except ImportError:
                active_session_id = None
            if active_session_id is not None:
                sid = active_session_id()
                if sid is not None:
                    logger.debug(f"Session ID: {sid}")
                    return sid
        re = simplecommand("query user")
        if len(re.get("result", [])) >= 2:
            userdata = [x.strip("> ") for x in re["result"][1].split(" ") if x != ""]
            user_id = userdata[2]
            return user_id
        else:
            return None
    except Exception:
        logger.exception("Kiosk not started, the user session could not be read")
        return None


def cleanup_old_kiosk():
    """Terminate any old Kiosk process, remove old PID file, and delete old startup script."""
    old_pid_file = "C:\\Windows\\Temp\\kiosk.pid"
    startup_script = "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\RunMedullaKiosk.bat"

    # Finish the Kiosk process if the PID file exists
    if os.path.exists(old_pid_file):
        try:
            with open(old_pid_file, "r") as f:
                pid = int(f.read().strip())
            psutil.Process(pid).terminate()
            logger.debug("Old kiosk process terminated, PID %s", pid)
        except (psutil.NoSuchProcess, ValueError):
            pass
        finally:
            os.remove(old_pid_file)

    # Remove the old starter script if there is
    if os.path.exists(startup_script):
        try:
            os.remove(startup_script)
            logger.debug("Old kiosk startup script %s deleted", startup_script)
        except Exception as e:
            logger.error(
                "Old kiosk startup script %s could not be deleted: %s",
                startup_script,
                e,
            )
