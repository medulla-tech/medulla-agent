# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2026 Medulla, http://www.medulla-tech.io
# SPDX-License-Identifier: GPL-3.0-or-later

"""
Removes the agent files and system leftovers Medulla no longer ships: the
distribution never deletes anything.

One _clean_<feature>(objectxmpp) function per removed feature; the name alone makes it
run. Raise VERSION when adding one, or it never reaches the machines.
"""

import logging
import os
import shutil
import sys

from lib.agentconffile import medullaPath
from lib.utils import simplecommand

plugin = {"VERSION": "1.4", "NAME": "scheduling_medulla_clean", "TYPE": "all", "SCHEDULED": True}  # fmt: skip

# Random time per machine, in working hours: desktops are off at night.
SCHEDULE = {"schedule": "$[0,59] $[8,17] * * *", "nb": -1}

logger = logging.getLogger()

# Plugin directories, relative to the agent root.
PLUGIN_DIRS = [
    "pluginsmachine",
    "pluginsrelay",
    os.path.join("agentrescue", "pluginsmachine"),
    "descriptor_scheduler_machine",
    "descriptor_scheduler_relay",
]

# Agent working directory.
STATE_DIR = "INFOSTMP"


def _root():
    """Agent root, deduced from this file."""
    return os.path.dirname(os.path.dirname(os.path.realpath(__file__)))


def _remove(path):
    """Delete one file and its compiled form. Never raises."""
    try:
        os.remove(path)
    except OSError as error:
        logger.warning("Obsolete file %s could not be removed: %s", path, error)
        return 0
    logger.debug("Obsolete file %s removed", path)

    directory, name = os.path.split(path)
    cache = os.path.join(directory, "__pycache__")
    if not os.path.isdir(cache):
        return 1
    stem = os.path.splitext(name)[0] + "."
    for compiled in os.listdir(cache):
        if compiled.startswith(stem) and compiled.endswith(".pyc"):
            try:
                os.remove(os.path.join(cache, compiled))
            except OSError:
                pass
    return 1


def _remove_plugins(names):
    """Delete these plugins, by exact name, from every plugin directory."""
    root = _root()
    removed = 0
    for relative in PLUGIN_DIRS:
        directory = os.path.join(root, relative)
        if not os.path.isdir(directory):
            continue
        for name in names:
            path = os.path.join(directory, name)
            # Never follow a name out of the directory.
            if os.path.dirname(os.path.realpath(path)) != os.path.realpath(directory):
                continue
            if os.path.isfile(path):
                removed += _remove(path)
    return removed


def _remove_state_files(prefix, suffix):
    """Delete the working files named <prefix>...<suffix>. Both are required."""
    workdir = os.path.join(_root(), STATE_DIR)
    if not prefix or not suffix or not os.path.isdir(workdir):
        return 0
    removed = 0
    for name in os.listdir(workdir):
        if name.startswith(prefix) and name.endswith(suffix):
            removed += _remove(os.path.join(workdir, name))
    return removed


def _remove_system_item(label, check, delete):
    """Delete one system item when the check command finds it, return 0 or 1."""
    if simplecommand(check)["code"] != 0:
        return 0
    result = simplecommand(delete, strimresult=True)
    if result["code"] != 0:
        logger.warning(
            "Obsolete %s could not be removed: %s",
            label,
            " ".join(result["result"]),
        )
        return 0
    logger.debug("Obsolete %s removed", label)
    return 1


def _clean_old_monitoring(objectxmpp):
    """Old monitoring, dropped in 2026: plugins and per-service state files."""
    removed = _remove_plugins(
        [
            "plugin_remote_script_monitoring.py",
            "plugin_installconfmonitoring.py",
        ]
    )
    removed += _remove_state_files("mon_", "_alert.json")
    return removed


def _clean_old_filebrowser(objectxmpp):
    """File browser, removed in 2026: its three update plugins."""
    return _remove_plugins(
        [
            "plugin_updatecherrypy.py",
            "plugin_updatefiletreegenerator.py",
            "plugin_updatefileviewer.py",
        ]
    )


def _clean_old_linux_update_command(objectxmpp):
    """Linux update command, replaced by updates_linux: left on non-Linux machines."""
    return _remove_plugins(["plugin_update_linux_command.py"])


def _clean_old_fusioninventory(objectxmpp):
    """FusionInventory, replaced by GLPI Agent: its update plugin."""
    return _remove_plugins(["plugin_updatefusion.py"])


def _clean_old_notification(objectxmpp):
    """Old Windows notification window, replaced in 2026: its script."""
    if not sys.platform.startswith("win"):
        return 0
    if not os.path.isfile(os.path.join(_root(), "script", "medulla_notification.py")):
        return 0
    install = medullaPath()
    if not install:
        return 0
    path = os.path.join(install, "bin", "pulse2_update_notification.py")
    return _remove(path) if os.path.isfile(path) else 0


def _clean_old_vim(objectxmpp):
    """Portable Vim for Windows, dropped in 2026: plugin, binary and program entry."""
    removed = _remove_plugins(["plugin_updatevim.py"])
    if not sys.platform.startswith("win"):
        return removed
    install = medullaPath()
    if not install:
        return removed
    path = os.path.join(install, "bin", "vim.exe")
    if os.path.isfile(path):
        removed += _remove(path)
    key = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Medulla Vim"
    removed += _remove_system_item(
        "installed program entry Medulla Vim",
        f'reg query "{key}"',
        f'reg delete "{key}" /f',
    )
    return removed


def _remove_windows_syncthing():
    """Syncthing on a Windows machine only served the P2P deployment: binaries,
    configuration, log, installed program entry and firewall rule."""
    if not sys.platform.startswith("win"):
        return 0
    install = medullaPath()
    if not install:
        return 0
    removed = 0
    for relative in (
        ("bin", "syncthing.exe"),
        ("bin", "syncthing.exe.old"),
        ("etc", "syncthing.ini"),
        ("var", "log", "syncthing.log"),
    ):
        path = os.path.join(install, *relative)
        if os.path.lexists(path) and not os.path.isdir(path):
            removed += _remove(path)

    config = os.path.join(install, "etc", "syncthing")
    if os.path.isdir(config) and not os.path.islink(config):
        shutil.rmtree(config, ignore_errors=True)
        if os.path.isdir(config):
            logger.warning("Obsolete folder %s could not be removed", config)
        else:
            logger.debug("Obsolete folder %s removed", config)
            removed += 1

    key = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Pulse Syncthing"
    rule = "Syncthing for Pulse"
    for label, check, delete in (
        (
            "installed program entry Pulse Syncthing",
            f'reg query "{key}"',
            f'reg delete "{key}" /f',
        ),
        (
            f"firewall rule {rule}",
            f'netsh advfirewall firewall show rule name="{rule}"',
            f'netsh advfirewall firewall delete rule name="{rule}"',
        ),
    ):
        removed += _remove_system_item(label, check, delete)
    return removed


def _clean_old_syncthing_deploy(objectxmpp):
    """Syncthing (P2P) deployment, dropped in 2026: plugins, relay service and user."""
    home = "/var/lib/syncthing-depl"
    removed = _remove_plugins(
        [
            "plugin_deploysyncthing.py",
            "plugin_updatesyncthing.py",
        ]
    )
    removed += _remove_windows_syncthing()
    if objectxmpp.config.agenttype not in ["relayserver"] or not os.path.isdir(home):
        return removed
    for command in (
        "systemctl disable --now syncthing@syncthing-depl.service",
        "userdel -r syncthing-depl",
    ):
        result = simplecommand(command, strimresult=True)
        if result["code"] != 0:
            logger.warning(
                "Cleanup command %s failed: %s", command, " ".join(result["result"])
            )
    if os.path.isdir(home):
        return removed
    logger.debug("Obsolete syncthing-depl service and user removed")
    return removed + 1


def sweep(objectxmpp):
    """Run every _clean_* function, return the number of items removed."""
    removed = 0
    for name, function in sorted(globals().items()):
        if not (name.startswith("_clean_") and callable(function)):
            continue
        try:
            removed += function(objectxmpp)
        except Exception as error:
            logger.exception("Cleanup step %s failed", name)
    return removed


def schedule_main(objectxmpp):
    removed = sweep(objectxmpp)
    if removed:
        logger.info("Cleanup removed %d obsolete items from the agent", removed)
