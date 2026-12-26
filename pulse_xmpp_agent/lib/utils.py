#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later
"""
This file contains shared functions use in pulse client/server agents.
"""

import asyncio
import base64
import binascii
import fnmatch
import hashlib
import importlib.util
import ipaddress
import json
import logging
import os
import pickle
import platform
import random
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import traceback
import urllib.request as urllib2
from configparser import ConfigParser
from datetime import datetime, timedelta, timezone
from pprint import pprint
from xml.dom.minidom import parseString

try:
    import netifaces
except ImportError:  # netifaces_plus absent (ex. Python récent sans wheel)
    from . import netifaces_compat as netifaces
import psutil
import requests

from .agentconffile import (
    conffilename,
    medullaPath,
    pulseTempDir,
)

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

import zlib
from concurrent.futures import ThreadPoolExecutor

from requests.exceptions import Timeout

try:
    from Cryptodome import Random
    from Cryptodome.Cipher import AES
except:
    from Crypto import Random
    from Crypto.Cipher import AES
import gzip
import string
import tarfile
import urllib
import urllib.parse
import xml.etree.ElementTree as ET
from collections import OrderedDict
from functools import wraps

import yaml

logger = logging.getLogger()

DEBUGPULSE = 25


if sys.platform.startswith("win"):
    import ctypes
    import winreg
    import winreg as wr
    from ctypes.wintypes import LPCSTR, LPCWSTR

    import ntsecuritycon
    import win32api
    import win32com.client
    import win32net
    import win32security
    from win32com.client import GetObject

if sys.platform.startswith("linux"):
    import grp
    import pwd

    import distro
    import posix_ipc
    import xmltodict

if sys.platform.startswith("darwin"):
    import grp
    import pwd


import inspect


def set_logging_level(func):
    """
    Décorateur pour ajuster le niveau de journalisation (logging level) dans les plugins exécutés par Windows.

    Le décorateur doit être inclus dans les plugins exécutés par les agents machines.

    Parameters:
        func (callable): Fonction à décorer. Le premier paramètre doit être un objet xmppobject.

    Returns:
        callable: Fonction décorée.

    Usage:
        @set_logging_level
        def action(xmppobject, action, sessionid, data, message, dataerreur):
            ...

    Example:

    @set_logging_level
    def action(xmppobject, action, sessionid, data, message, dataerreur):
        ...

    Notes:
        Ce décorateur ajuste le niveau de journalisation uniquement sur les systèmes Windows. Sur les autres plateformes,
        ce décorateur ne modifie pas le niveau de journalisation et laisse la fonction inchangée.
    """

    def wrapper(*args, **kwargs):
        if platform.system() == "Windows":
            if args:
                arg = args[0]
                if hasattr(arg, "config"):
                    if hasattr(arg.config, "levellog"):
                        import logging

                        logging.getLogger().setLevel(logging.DEBUG)
                else:
                    import logging

                    logging.warning(
                        "Log level not adjusted for %s: its first argument has no config",
                        func.__name__,
                    )
            return func(*args, **kwargs)
        else:
            return func(
                *args, **kwargs
            )  # Ne fait rien sur les autres plateformes, retourne simplement le résultat de la fonction

    return wrapper


class Env:
    agenttype = None  # global runtime context

    @staticmethod
    def user_dir():
        """Get the user folder for linux OS."""
        if Env.agenttype is None:
            raise NotImplementedError(
                "Env.agenttype must be initialized "
                "(eg: Env.agenttype = 'machine' or 'relayserver')"
            )

        if Env.agenttype == "relayserver":
            return os.path.join("/", "var", "lib", "pulse2")

        if sys.platform.startswith("darwin"):
            return os.path.expanduser("~medullauser")
        return os.path.expanduser("~pulseuser")


class PythonVersionInfo:
    def __init__(self):
        """
        Initialise la classe PythonVersionInfo en extrayant les informations sur la version et le chemin de la bibliothèque standard.
        """
        (
            self.version_major,
            self.version_minor,
            self.version_revision,
        ) = self._extract_version_parts()
        self.version = self.version_major + self.version_minor
        self.path_lib = self._get_path_lib()

    def _extract_version_parts(self):
        """
        Extrait les parties majeure, mineure et de révision de la version de Python.
        """
        # Obtenir le numéro de version complet
        numero_version_complet = sys.version.split(" ")[0]

        # Extraire les parties de la version sous le format "3.11.3"
        numeros_version = numero_version_complet.split(".")
        if len(numeros_version) >= 3:
            version_majeur = numeros_version[0]
            version_mineur = numeros_version[1]
            version_revision = numeros_version[2]
            return version_majeur, version_mineur, version_revision
        else:
            return None, None, None

    def _get_path_lib(self):
        """
        Obtient le chemin de la bibliothèque standard en fonction du système d'exploitation.
        """
        if sys.platform.startswith("win"):
            return os.path.join(sys.prefix, "Lib")
        elif sys.platform.startswith("darwin"):
            return os.path.join(sys.prefix, "lib", "python" + sys.version[:3])
        else:
            return os.path.join(sys.prefix, "lib", "python" + sys.version[:3])

    def get_version(self):
        """
        Renvoie la version majeure et mineure combinée en une seule chaîne.
        """
        return self.version

    def get_major_version(self):
        """
        Renvoie le numéro de version majeure.
        """
        return self.version_major

    def get_minor_version(self):
        """
        Renvoie le numéro de version mineure.
        """
        return self.version_minor

    def get_revision(self):
        """
        Renvoie le numéro de révision de la version.
        """
        return self.version_revision

    def get_path_lib(self):
        """
        Renvoie le chemin de la bibliothèque standard.
        """
        return self.path_lib

    def get_path_root_files_python(self):
        """
        Renvoie le chemin racine des fichiers python
        """
        return os.path.dirname(self._get_path_lib())

    def get_path_packages_python(self):
        """
        Renvoie le chemin des packages python
        """
        if os.path.exists(os.path.join(self._get_path_lib(), "dist-packages")):
            return os.path.join(self._get_path_lib(), "dist-packages")
        else:
            return os.path.join(self._get_path_lib(), "site-packages")


def get_python_executable_console():
    """
    Renvoie le chemin absolu de l'exécutable Python en cours d'exécution.
    """
    executable_path = sys.executable
    if executable_path.lower().endswith("w.exe"):
        return executable_path[:-5] + ".exe"
    return executable_path


def get_python_exec():
    """
    Renvoie le chemin absolu de l'exécutable Python en cours d'exécution.
    """
    return sys.executable


def os_version(brelease_windows=1, bbuild_windows=0):
    """
    Version Get-CimInstance (CIM).
    Retourne le nom complet du système d'exploitation avec sa version détaillée.

    La fonction détecte automatiquement le système d'exploitation et
    construit une chaîne descriptive incluant, selon le système et les paramètres :
      - Windows : nom complet, DisplayVersion (ex: 21H2), numéro de build
      - Linux : PRETTY_NAME ou NAME depuis /etc/os-release
      - macOS : nom et version via sw_vers et platform.mac_ver()
      - Autres systèmes : fallback sur platform.platform()

    Paramètres :
        brelease_windows (int) : Inclut l'identifiant de version Windows (ex : 21H2).
                                 1 = activé, 0 = désactivé.
        bbuild_windows (int)   : Inclut le numéro de build Windows.
                                 1 = activé, 0 = désactivé.

    Retour :
        str : Description complète et lisible du système d’exploitation.

    Exemple :
        >>> print(os_version())
        Microsoft Windows 10 Pro (21H2 - build 19044)

    Notes :
        - Sous Windows, utilise PowerShell CIM (Get-CimInstance) et la base de registre
          pour DisplayVersion.
        - Sous Linux, lit les informations depuis /etc/os-release si disponible.
        - Sous macOS, combine la sortie de `sw_vers` et platform.mac_ver().
        - En cas d’échec ou pour systèmes non standard, fallback sur platform.platform().
    """

    try:
        # ----- WINDOWS -----
        if sys.platform.startswith("win"):
            # Récupération via CIM (PowerShell)
            ps_cmd = [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-CimInstance -ClassName Win32_OperatingSystem | "
                "Select-Object Caption, Version, BuildNumber | ConvertTo-Json",
            ]

            try:
                output = subprocess.check_output(ps_cmd, text=True, encoding="utf-8")
                os_data = json.loads(output)
            except Exception:
                return platform.platform()

            name = os_data.get("Caption", "").strip()
            build = os_data.get("BuildNumber")
            version = os_data.get("Version")

            # Lecture du DisplayVersion (21H2, 22H2, etc.)
            release_id = None
            if brelease_windows:
                try:
                    import winreg

                    key = winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE,
                        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                    )
                    release_id, _ = winreg.QueryValueEx(key, "DisplayVersion")
                    winreg.CloseKey(key)
                except Exception:
                    pass

            # Construction de la chaîne finale
            parts = []
            if release_id:
                parts.append(release_id)
            if bbuild_windows:
                parts.append(f"build {build}")

            if parts:
                return f"{name} ({' - '.join(parts)})"
            else:
                return name

        # ----- LINUX -----
        elif sys.platform.startswith("linux"):
            os_release = "/etc/os-release"
            if os.path.exists(os_release):
                with open(os_release, "r") as f:
                    info = {}
                    for line in f:
                        if "=" in line:
                            k, v = line.strip().split("=", 1)
                            info[k] = v.strip('"')
                    name = info.get("PRETTY_NAME") or info.get("NAME", "Linux")
                    if "linux" not in name.lower():
                        name += " linux"
                    return name
            else:
                return platform.platform()

        # ----- MACOS -----
        elif sys.platform == "darwin":
            try:
                version, _, _ = platform.mac_ver()
                name = os.popen("sw_vers -productName").read().strip()
                return f"{name} {version}"
            except Exception:
                return "macOS (version inconnue)"

        # ----- AUTRES -----
        else:
            return platform.platform()

    except Exception:
        return platform.platform()


# debug decorator


def minimum_runtime(t):
    """
    Function decorator constrains the minimum execution time of the function
    """

    def decorated(f):
        def wrapper(*args, **kwargs):
            start = time.time()
            result = f(*args, **kwargs)
            runtime = time.time() - start
            if runtime < t:
                time.sleep(t - runtime)
            return result

        return wrapper

    return decorated


def dump_parameter(para=True, out=True, timeprocess=True):
    """
    Function decorator logging in and out function.
    """

    def decorated(decorated_function):
        @wraps(decorated_function)
        def wrapper(*dec_fn_args, **dec_fn_kwargs):
            # Log function entry
            start = time.time()
            func_name = decorated_function.__name__
            log = logging.getLogger(func_name)

            filepath = os.path.basename(__file__)
            # get function params (args and kwargs)
            if para:
                arg_names = decorated_function.__code__.co_varnames
                params = dict(
                    args=dict(list(zip(arg_names, dec_fn_args))), kwargs=dec_fn_kwargs
                )
                result = ", ".join([f"{k!s}={v!r}" for k, v in list(params.items())])
                log.debug("Function %s called with %s", func_name, result)
            else:
                log.debug("Function %s called", func_name)
            # Execute wrapped (decorated) function:
            outfunction = decorated_function(*dec_fn_args, **dec_fn_kwargs)
            timeruntime = time.time() - start
            if out:
                if timeprocess:
                    log.debug(
                        "Function %s returned %r in %.3f s",
                        func_name,
                        outfunction,
                        timeruntime,
                    )
                else:
                    log.debug("Function %s returned %r", func_name, outfunction)
            else:
                if timeprocess:
                    log.debug("Function %s ended in %.3f s", func_name, timeruntime)
                else:
                    log.debug("Function %s ended", func_name)
            return outfunction

        return wrapper

    return decorated


def Setdirectorytempinfo():
    """
    This function is used to obtain the path to the temporary directory used
    by the agent to store informations like network or configuration fingerprints.


    Returns:
        It returns the path to the temporary directory.

    """
    dirtempinfo = os.path.join(os.path.dirname(os.path.realpath(__file__)), "INFOSTMP")
    if not os.path.exists(dirtempinfo):
        os.makedirs(dirtempinfo, mode=0o007)
    return dirtempinfo


def cleanbacktodeploy(objectxmpp):
    delsession = [
        session
        for session in objectxmpp.back_to_deploy
        if not objectxmpp.session.isexist(session)
    ]
    for session in delsession:
        del objectxmpp.back_to_deploy[session]
    if delsession:
        logger.debug(
            "Ended deployment sessions %s removed from pending dependencies",
            delsession,
        )
        save_back_to_deploy(objectxmpp.back_to_deploy)


def networkinfoexist():
    """
    This function checks if the fingerprintnetwork file exists.

    Returns:
        it returns True if the file exists. False otherwise
    """
    filenetworkinfo = os.path.join(Setdirectorytempinfo(), "fingerprintnetwork")
    return bool(os.path.exists(filenetworkinfo))


def save_count_start():
    filecount = os.path.join(Setdirectorytempinfo(), "countstart")
    if not os.path.exists(filecount):
        file_put_contents(filecount, "1")
        return 1
    countstart = file_get_contents(filecount)
    try:
        countstart = int(countstart.strip()) + 1 if countstart != "" else 1
    except ValueError:
        countstart = 1
    file_put_contents(filecount, str(countstart))
    return countstart


def unregister_agent(user, domain, resource):
    """
    This function is used to know if we need to unregister an old jid.
    Args:
        domain: the domain of the ejabberd.
        resource: The ressource used in the ejabberd jid.
    Returns:
        It returns True if we need to unregister the old jid. False otherwise.
    """
    jidinfo = {"user": user, "domain": domain, "resource": resource}
    filejid = os.path.join(Setdirectorytempinfo(), "jid")
    if not os.path.exists(filejid):
        savejsonfile(filejid, jidinfo)
        return False, jidinfo
    oldjid = loadjsonfile(filejid)

    if oldjid["user"] != user or oldjid["domain"] != domain:
        savejsonfile(filejid, jidinfo)
        return True, {
            "user": oldjid["user"],
            "domain": oldjid["domain"],
            "resource": oldjid["resource"],
        }
    if oldjid["resource"] != resource:
        savejsonfile(filejid, jidinfo)
    return False, jidinfo


def unregister_subscribe(user, domain, resource):
    """
    This function is used to know if we need to unregister an old jid.
    Args:
        domain: the domain of the ejabberd.
        resource: The ressource used in the ejabberd jid.
    Returns:
        It returns True if we need to unregister the old jid. False otherwise.
    """
    jidinfosubscribe = {"user": user, "domain": domain, "resource": resource}
    filejidsubscribe = os.path.join(Setdirectorytempinfo(), "subscribe")
    if not os.path.exists(filejidsubscribe):
        savejsonfile(filejidsubscribe, jidinfosubscribe)
        return False, jidinfosubscribe
    oldjidsubscribe = loadjsonfile(filejidsubscribe)
    if oldjidsubscribe["user"] != user or oldjidsubscribe["domain"] != domain:
        savejsonfile(filejidsubscribe, jidinfosubscribe)
        return True, jidinfosubscribe
    if oldjidsubscribe["resource"] != resource:
        savejsonfile(filejidsubscribe, jidinfosubscribe)
    return False, jidinfosubscribe


def save_back_to_deploy(obj):
    fileback_to_deploy = os.path.join(Setdirectorytempinfo(), "back_to_deploy")
    save_obj(obj, fileback_to_deploy)


def load_back_to_deploy():
    fileback_to_deploy = os.path.join(Setdirectorytempinfo(), "back_to_deploy")
    return load_obj(fileback_to_deploy)


def listback_to_deploy(objectxmpp):
    if len(objectxmpp.back_to_deploy) != 0:
        logger.debug(
            "Deployment sessions waiting for dependencies: %s",
            list(objectxmpp.back_to_deploy),
        )


def testagentconf(typeconf):
    """
    Test the configuration file to see if it is completly configured and working.
    Args:
        typeconf: Type of the agent (machine, relayserver)

    Returns:
        It returns True if this is a relayserver or a valid config file.
    """
    if typeconf == "relayserver":
        return True
    Config = ConfigParser()
    namefileconfig = conffilename(typeconf)
    Config.read(namefileconfig)
    return bool(
        Config.has_option("type", "guacamole_baseurl")
        and Config.has_option("connection", "port")
        and Config.has_option("connection", "server")
        and Config.has_option("global", "relayserver_agent")
        and Config.get("type", "guacamole_baseurl") != ""
        and Config.get("connection", "port") != ""
        and Config.get("connection", "server") != ""
        and Config.get("global", "relayserver_agent") != ""
    )


def isTemplateConfFile(typeconf):
    """
    Test the configuration file to see if this is a valid template file.
    Args:
        typeconf: Type of the agent (machine, relayserver)

    Returns:
        It returns True if this is a relayserver or a valid template file.
    """
    if typeconf == "relayserver":
        return True
    Config = ConfigParser.ConfigParser()
    namefileconfig = conffilename(typeconf)
    Config.read(namefileconfig)
    return bool(
        Config.has_option("configuration_server", "confserver")
        and Config.has_option("configuration_server", "confport")
        and Config.has_option("configuration_server", "confpassword")
        and Config.has_option("configuration_server", "confdomain")
        and Config.get("configuration_server", "keyAES32") != ""
    )


def createfingerprintnetwork():
    """
    Create a fingerprint of the network configuration based on the platform.

    Returns:
        str: MD5 hash of the network configuration.
    """
    md5network = ""
    command_mapping = {
        "win32": "ipconfig",
        "linux": "LANG=C ip addr | egrep '.*(inet|HWaddr).*' | grep -v inet6",
        # macOS: IPv4 addresses only. The "ether" lines include addresses that
        # macOS rotates by itself (awdl0, llw0...), which gave false network changes.
        "darwin": "LANG=C ifconfig | grep 'inet '",
    }

    platform = sys.platform
    command = command_mapping.get(platform)

    if not command:
        logger.error(
            "Cannot compute the network fingerprint: platform %s is not supported",
            platform,
        )
        return md5network

    obj = simplecommandstr(command)

    if obj["code"] != 0 or obj["result"] == "":
        logger.error(
            "Cannot compute the network fingerprint: command %s failed with code %s",
            command,
            obj["code"],
        )
    else:
        md5network = hashlib.md5(obj["result"].encode("utf-8")).hexdigest()

    return md5network


def createfingerprintconf(typeconf):
    namefileconfig = conffilename(typeconf)
    return hashlib.md5(file_get_binarycontents(namefileconfig)).hexdigest()


def confinfoexist():
    filenetworkinfo = os.path.join(Setdirectorytempinfo(), "fingerprintconf")
    return bool(os.path.exists(filenetworkinfo))


def confchanged(typeconf):
    """
    This function is used to know if the configuration changed.

    If the checked file does not exist or if the fingerprint have
    changed we consider that the configuration changed.

    We check the fingerprint between the old saved configuration
    which is stored in the `fingerprintconf` variable.

    Returns:
        True if we consider that the configuration changed
        False if we consider that the configuration has not changed
    """
    if confinfoexist():
        fingerprintconf = file_get_contents(
            os.path.join(Setdirectorytempinfo(), "fingerprintconf")
        )
        newfingerprintconf = createfingerprintconf(typeconf)
        if newfingerprintconf == fingerprintconf:
            return False
    return True


def refreshfingerprintconf(typeconf):
    fp = createfingerprintconf(typeconf)
    file_put_contents(os.path.join(Setdirectorytempinfo(), "fingerprintconf"), fp)
    return fp


def networkchanged():
    """
    This function is used to know if the network changed.

    If the checked file does not exist or if the fingerprint have
    changed we consider that the network changed.

    A network change means that the interfaces changed ( new or deleted )

    Returns:
        True if we consider that the network changed
        False if we consider that the network has not changed
    """
    if networkinfoexist():
        fingerprintnetwork = file_get_contents(
            os.path.join(Setdirectorytempinfo(), "fingerprintnetwork")
        )
        newfingerprint = createfingerprintnetwork()
        if fingerprintnetwork == newfingerprint:
            return False

    return True


def refreshfingerprint():
    fp = createfingerprintnetwork()
    file_put_contents(os.path.join(Setdirectorytempinfo(), "fingerprintnetwork"), fp)
    return fp


def file_get_contents(
    filename, use_include_path=0, context=None, offset=-1, maxlen=-1, encoding=None
):
    if "://" in filename:
        ret = urllib.request.urlopen(filename).read()
        if offset > 0:
            ret = ret[offset:]
        if maxlen > 0:
            ret = ret[:maxlen]
        return ret
    else:
        if encoding:
            fp = open(filename, "r", encoding=encoding)
        else:
            fp = open(filename, "r")
        try:
            if offset > 0:
                fp.seek(offset)
            return fp.read(maxlen)
        finally:
            fp.close()


def file_get_binarycontents(filename, offset=-1, maxlen=-1):
    fp = open(filename, "rb")
    try:
        if offset > 0:
            fp.seek(offset)
        return fp.read(maxlen)
    finally:
        fp.close()


def file_put_contents(filename, data):
    if not os.path.exists(os.path.dirname(filename)):
        os.makedirs(os.path.dirname(filename))
    with open(filename, "w") as f:
        f.write(data)


def file_put_contents_w_a(filename, data, option="w"):
    if not os.path.exists(os.path.dirname(filename)):
        os.makedirs(os.path.dirname(filename))
    if option in ["a", "w"]:
        with open(filename, option) as f:
            f.write(data)


def save_obj(obj, name):
    """
    funct save serialised object
    """
    with open(f"{name}.pkl", "wb") as f:
        pickle.dump(obj, f, pickle.HIGHEST_PROTOCOL)


def load_obj(name):
    """
    function load serialized object
    """
    with open(f"{name}.pkl", "rb") as f:
        return pickle.load(f)


def getCurrentWorkingDirectory():
    return os.path.abspath(os.getcwd())


def getScriptPath():
    return os.path.abspath(os.path.join(getCurrentWorkingDirectory(), "script"))


def getPluginsPath():
    return os.path.abspath(os.path.join(getCurrentWorkingDirectory(), "plugins"))


def getLibPath():
    return os.path.abspath(os.path.join(getCurrentWorkingDirectory(), "lib"))


def getPerlScriptPath(name):
    return os.path.abspath(
        os.path.join(getCurrentWorkingDirectory(), "script", "perl", name)
    )


def showJSONData(jsondata):
    pp = pprint.PrettyPrinter(indent=4)
    pp.pprint(jsondata)


class StreamToLogger:
    """
    Fake file-like stream object that redirects writes to a logger instance.
    """

    def __init__(self, logger, debug=logging.INFO):
        self.logger = logger
        self.debug = debug
        self.linebuf = ""

    def write(self, buf):
        for line in buf.rstrip().splitlines():
            self.logger.log(self.debug, line.rstrip())


# windows


def get_connection_name_from_guid(iface_guids):
    iface_names = ["(unknown)" for _ in range(len(iface_guids))]
    reg = wr.ConnectRegistry(None, wr.HKEY_LOCAL_MACHINE)
    reg_key = wr.OpenKey(
        reg,
        r"SYSTEM\CurrentControlSet\Control\Network\{4d36e972-e325-11ce-bfc1-08002be10318}",
    )
    for i in range(len(iface_guids)):
        try:
            reg_subkey = wr.OpenKey(reg_key, iface_guids[i] + r"\Connection")
            iface_names[i] = wr.QueryValueEx(reg_subkey, "Name")[0]
        except BaseException:
            pass
    return iface_names


def isWinUserAdmin():
    if os.name == "nt":
        import ctypes

        # WARNING: requires Windows XP SP2 or higher!
        try:
            return ctypes.windll.shell32.IsUserAnAdmin()
        except BaseException:
            logger.exception(
                "Windows administrator check failed, assuming the user is not an administrator"
            )
            return False
    elif os.name == "posix":
        # Check for root on Posix
        return os.getuid() == 0
    else:
        raise RuntimeError(f"Unsupported operating system for this module: {os.name}")


def isMacOsUserAdmin():
    # pour linux "cat /etc/shadow")
    obj = simplecommand("cat /etc/master.passwd")
    return int(obj["code"]) == 0


def getRandomName(nb, pref=""):
    a = "abcdefghijklnmopqrstuvwxyz0123456789"
    d = pref
    for _ in range(nb):
        d = d + a[random.randint(0, 35)]
    return d


def md5(fname):
    hash = hashlib.md5()
    with open(fname, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            hash.update(chunk)
    return hash.hexdigest()


def loadModule(filename):
    """
    Charge un module Python à partir d'un fichier spécifié.

    :param filename: Le chemin d'accès au fichier du module à charger.
    :type filename: str
    :return: Le module chargé ou None en cas d'échec.
    :rtype: module
    """
    module = None
    try:
        if filename == "":
            raise RuntimeError("Empty filename cannot be loaded")
        search_path, file = os.path.split(filename)
        if search_path not in sys.path:
            sys.path.append(search_path)
            sys.path.append(os.path.normpath(f"{search_path}/../"))
        module_name, ext = os.path.splitext(file)

        try:
            spec = importlib.util.spec_from_file_location(module_name, filename)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        except Exception:
            logging.getLogger().exception("Failed to load Python module %s", filename)
            return None
    except:
        logging.getLogger().exception("Failed to load Python module %s", filename)
    return module


def get_asyncio_loop():
    """
    Boucle asyncio courante, compatible avec toutes les versions de Python 3.

    asyncio.get_event_loop() lève une erreur depuis Python 3.14 quand aucune
    boucle n'est définie ; on crée alors la boucle comme le faisaient les
    versions précédentes.
    """
    try:
        return asyncio.get_running_loop()
    except RuntimeError:
        pass
    try:
        return asyncio.get_event_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        return loop


def xmpp_tls_compat(xmpp_client):
    """
    Contexte TLS du client XMPP identique d'une version de Python à l'autre.

    - Depuis Python 3.13, ssl.create_default_context() active
      VERIFY_X509_STRICT, qui refuse des certificats d'autorité sans certaines
      extensions (Basic Constraints critique, Authority Key Identifier...).
    - L'agent se connecte par adresse IP : slixmpp passe alors un
      server_hostname vide à STARTTLS. Les versions récentes de Python
      (3.13.x, 3.14.x) refusent désormais check_hostname sans server_hostname,
      alors que les précédentes ignoraient le contrôle du nom dans ce cas.

    On garde la vérification de la chaîne de confiance (CERT_REQUIRED) et on
    reproduit le comportement des anciennes versions pour le reste.
    """
    try:
        ctx = xmpp_client.ssl_context
        ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
    except Exception:
        logging.getLogger().debug("TLS context unchanged", exc_info=True)


def call_plugin_separate(name, *args, **kwargs):
    """
    Exécute un plugin spécifié de manière sécurisée et dans un thread séparé.

    Cette fonction détermine dynamiquement le script du plugin à exécuter en fonction des
    arguments fournis et des paramètres de configuration. Elle vérifie si les actions des
    plugins sont activées et si le plugin spécifié n'est pas exclu de l'exécution. Si ces
    conditions sont remplies, la fonction charge et exécute l'action du plugin dans la boucle
    d'événements, tout en suivant le nombre de fois que chaque plugin est appelé.

    Args:
        name (str): Le nom de base du plugin.
        *args: Liste d'arguments de longueur variable où :
            - args[0]: Un objet contenant la configuration et le chemin des modules.
            - args[1]: L'identifiant spécifique du plugin.
        **kwargs: Arguments nommés arbitraires à passer à l'action du plugin.

    Raises:
        None: Les erreurs et les informations de débogage sont enregistrées au lieu d'être levées.
    """

    try:
        nameplugin = name
        if args[0].config.plugin_action:
            if args[1] not in args[0].config.excludedplugins:
                nameplugin = os.path.join(args[0].modulepath, f"plugin_{args[1]}.py")
                if not os.path.exists(nameplugin):
                    logging.getLogger().error(
                        "Plugin %s cannot be called: file %s is missing",
                        args[1],
                        nameplugin,
                    )
                    return
                # add compteur appel plugins
                loop = get_asyncio_loop()
                count = 0
                try:
                    count = getattr(args[0], f"num_call{args[1]}")
                    setattr(args[0], f"num_call{args[1]}", count + 1)
                except AttributeError:
                    count = 0
                    setattr(args[0], f"num_call{args[1]}", count)
                pluginaction = loadModule(nameplugin)
                if pluginaction is None or not hasattr(pluginaction, "action"):
                    logging.getLogger().error(
                        "Plugin %s cannot be called: no action function loaded from %s",
                        args[1],
                        nameplugin,
                    )
                    return
                logger.debug(
                    "Plugin %s (version %s) called by %s",
                    args[1],
                    getattr(pluginaction, "plugin", {}).get("VERSION"),
                    args[4]["from"] if len(args) > 4 else "the agent",
                )
                loop.call_soon_threadsafe(pluginaction.action, *args, **kwargs)
            else:
                logging.getLogger().debug(
                    "Plugin %s not called: it is excluded by the configuration", args[1]
                )
        else:
            logging.getLogger().debug(
                "Plugin %s not called: plugin_action is disabled in the configuration",
                args[1],
            )
    except:
        logging.getLogger().exception("Call of plugin %s failed", name)


def wait_until_msiexec_finishes():
    """
    Windows Msiexec can only be run one by one.

    Here if it is already running we keep the function in use
    and only release when it is available again.

    We check for more than one process because when we start msiexec.exe
    once it creates 2 processes but after the use it keeps one.
    This is the normal msiexec behaviour
    """
    while True:
        msiexec_count = 0

        # Iterate over all running processes
        for proc in psutil.process_iter(["name"]):
            try:
                # Check if the process name is msiexec.exe
                if proc.info["name"] == "msiexec.exe":
                    msiexec_count += 1
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass

        if (
            msiexec_count < 2
        ):  # Assuming less than 2 means no installation is in progress
            break

        logger.debug(
            "Another MSI installation is running (%s msiexec processes), waiting 10 s",
            msiexec_count,
        )
        time.sleep(10)  # Wait for 10 seconds before checking again


class FunctionThread(threading.Thread):
    def __init__(self, function, *args, **kwargs):
        threading.Thread.__init__(self)
        self.function = function
        self.args = args
        self.kwargs = kwargs
        self.timeout = 900  # 15 minutes

    def run(self):
        # Exécution de la fonction dans le thread
        self.result = self.function(*self.args, **self.kwargs)

    def start(self):
        threading.Thread.start(self)
        self.join(self.timeout)  # Attendre jusqu'à la fin du thread ou le timeout
        if not self.is_alive():
            return self.result
        # Si le thread n'est pas terminé dans le délai imparti, on le termine de force
        self._stop()
        raise TimeoutError("Le thread a dépassé le temps d'exécution maximal.")


def call_mon_plugin(name, *args, **kwargs):
    """
    Exécute un plugin spécifié de manière sécurisée et dans un thread séparé.

    Cette fonction détermine dynamiquement le script du plugin à exécuter en fonction des
    arguments fournis et des paramètres de configuration. Elle vérifie si les actions des
    plugins sont activées et si le plugin spécifié n'est pas exclu de l'exécution. Si ces
    conditions sont remplies, la fonction charge et exécute l'action du plugin dans une
    nouvelle boucle d'événements, tout en suivant le nombre de fois que chaque plugin est
    appelé.

    Args:
        name (str): Le nom de base du plugin.
        *args: Liste d'arguments de longueur variable où :
            - args[0]: Un objet contenant la configuration et le chemin des modules.
            - args[1]: L'identifiant spécifique du plugin.
        **kwargs: Arguments nommés arbitraires à passer à l'action du plugin.

    Raises:
        None: Les erreurs et les informations de débogage sont enregistrées au lieu d'être levées.

    """
    try:
        nameplugin = name
        if args[0].config.plugin_action:
            if args[1] not in args[0].config.excludedplugins:
                nameplugin = os.path.join(args[0].modulepath, f"plugin_{args[1]}.py")
                if not os.path.exists(nameplugin):
                    logging.getLogger().error(
                        "Plugin %s cannot be called: file %s is missing",
                        args[1],
                        nameplugin,
                    )
                    return
                loop = asyncio.new_event_loop()
                count = 0
                try:
                    count = getattr(args[0], f"num_call{args[1]}")
                    setattr(args[0], f"num_call{args[1]}", count + 1)
                except AttributeError:
                    count = 0
                    setattr(args[0], f"num_call{args[1]}", count)
                pluginaction = loadModule(nameplugin)
                if pluginaction is None or not hasattr(pluginaction, "action"):
                    logging.getLogger().error(
                        "Plugin %s cannot be called: no action function loaded from %s",
                        args[1],
                        nameplugin,
                    )
                    return
                logger.debug(
                    "Plugin %s (version %s) called by %s",
                    args[1],
                    getattr(pluginaction, "plugin", {}).get("VERSION"),
                    args[4]["from"] if len(args) > 4 else "the agent",
                )
                executor = ThreadPoolExecutor()
                thread = FunctionThread(pluginaction.action, *args, **kwargs)
                result = loop.run_in_executor(executor, thread.start)
            else:
                logging.getLogger().debug(
                    "Plugin %s not called: it is excluded by the configuration", args[1]
                )
        else:
            logging.getLogger().debug(
                "Plugin %s not called: plugin_action is disabled in the configuration",
                args[1],
            )
    except:
        logging.getLogger().exception("Call of plugin %s failed", name)


def call_plugin(name, *args, **kwargs):
    """
    Appelle la fonction d'action d'un plugin spécifié par son nom.

    Cette fonction crée un nouveau compteur d'appels pour chaque plugin appelé et
    l'enregistre dans l'objet passé en premier argument. Le compteur est stocké
    dans un attribut nommé "num_call<nom_du_plugin>", où <nom_du_plugin> est le
    nom du plugin passé en argument.

    Cette fonction utilise un thread indépendant pour exécuter la fonction
    d'action du plugin, ce qui permet de ne pas bloquer la boucle d'événements
    asyncio en cours.

    :param name: Le nom du plugin à appeler.
    :type name: str
    :param args: Les arguments à passer à la fonction d'action du plugin.
    :type args: tuple
    :param kwargs: Les arguments nommés à passer à la fonction d'action du plugin.
    :type kwargs: dict
    :return: Le résultat de l'appel à la fonction d'action du plugin.
    :rtype: Any
    """
    try:
        nameplugin = name
        if args[0].config.plugin_action:
            if args[1] not in args[0].config.excludedplugins:
                nameplugin = os.path.join(args[0].modulepath, f"plugin_{args[1]}.py")
                if not os.path.exists(nameplugin):
                    logging.getLogger().error(
                        "Plugin %s cannot be called: file %s is missing",
                        args[1],
                        nameplugin,
                    )
                    return
                loop = asyncio.new_event_loop()
                time.sleep(0.0002)  # 0,2 milliseconde permet au thread de monter
                count = 0
                try:
                    count = getattr(args[0], f"num_call{args[1]}")
                    setattr(args[0], f"num_call{args[1]}", count + 1)
                except AttributeError:
                    setattr(args[0], f"num_call{args[1]}", 0)
                pluginaction = loadModule(nameplugin)
                if pluginaction is None or not hasattr(pluginaction, "action"):
                    logging.getLogger().error(
                        "Plugin %s cannot be called: no action function loaded from %s",
                        args[1],
                        nameplugin,
                    )
                    return
                logger.debug(
                    "Plugin %s (version %s) called by %s",
                    args[1],
                    getattr(pluginaction, "plugin", {}).get("VERSION"),
                    args[4]["from"] if len(args) > 4 else "the agent",
                )
                def logged_action():
                    # Nobody reads the result of the thread: a failure is written here or lost
                    try:
                        return pluginaction.action(*args, **kwargs)
                    except Exception:
                        logging.getLogger().exception("Plugin %s failed", args[1])
                        raise

                result = loop.run_in_executor(None, logged_action)
                return result
            else:
                logging.getLogger().debug(
                    "Plugin %s not called: it is excluded by the configuration", args[1]
                )
        else:
            logging.getLogger().debug(
                "Plugin %s not called: plugin_action is disabled in the configuration",
                args[1],
            )
    except:
        logging.getLogger().exception("Call of plugin %s failed", name)


def call_plugin_sequentially(name, *args, **kwargs):
    """
    Exécute un plugin spécifié de manière séquentielle.

    Cette fonction détermine dynamiquement le script du plugin à exécuter en fonction des
    arguments fournis et des paramètres de configuration. Elle vérifie si les actions des
    plugins sont activées et si le plugin spécifié n'est pas exclu de l'exécution. Si ces
    conditions sont remplies, la fonction charge et exécute l'action du plugin de manière
    séquentielle, tout en suivant le nombre de fois que chaque plugin est appelé.

    Args:
        name (str): Le nom de base du plugin.
        *args: Liste d'arguments de longueur variable où :
            - args[0]: Un objet contenant la configuration et le chemin des modules.
            - args[1]: L'identifiant spécifique du plugin.
        **kwargs: Arguments nommés arbitraires à passer à l'action du plugin.

    Raises:
        None: Les erreurs et les informations de débogage sont enregistrées au lieu d'être levées.
    """
    try:
        nameplugin = name
        if args[0].config.plugin_action:
            if args[1] not in args[0].config.excludedplugins:
                nameplugin = os.path.join(args[0].modulepath, f"plugin_{args[1]}.py")
                if not os.path.exists(nameplugin):
                    logging.getLogger().error(
                        "Plugin %s cannot be called: file %s is missing",
                        args[1],
                        nameplugin,
                    )
                    return
                # add compteur appel plugins
                count = 0
                try:
                    count = getattr(args[0], f"num_call{args[1]}")
                    setattr(args[0], f"num_call{args[1]}", count + 1)
                except AttributeError:
                    count = 0
                    setattr(args[0], f"num_call{args[1]}", count)
                pluginaction = loadModule(nameplugin)
                if pluginaction is None or not hasattr(pluginaction, "action"):
                    logging.getLogger().error(
                        "Plugin %s cannot be called: no action function loaded from %s",
                        args[1],
                        nameplugin,
                    )
                    return
                logger.debug(
                    "Plugin %s (version %s) called by %s",
                    args[1],
                    getattr(pluginaction, "plugin", {}).get("VERSION"),
                    args[4]["from"] if len(args) > 4 else "the agent",
                )
                return pluginaction.action(*args, **kwargs)
            else:
                logging.getLogger().debug(
                    "Plugin %s not called: it is excluded by the configuration", args[1]
                )
        else:
            logging.getLogger().debug(
                "Plugin %s not called: plugin_action is disabled in the configuration",
                args[1],
            )
    except:
        logging.getLogger().exception("Call of plugin %s failed", name)


def getshortenedmacaddress():
    listmacadress = {}
    for _ in range(20):
        for i in netifaces.interfaces():
            if i == "":
                continue
            addrs = netifaces.ifaddresses(i)
            try:
                if_mac = reduction_mac(addrs[netifaces.AF_LINK][0]["addr"])
                addrs[netifaces.AF_INET][0]["addr"]
                address = int(if_mac, 16)
                if address != 0:
                    listmacadress[address] = if_mac
            except BaseException:
                pass
        if listmacadress:
            break
        else:
            time.sleep(1)
    return listmacadress


def getMacAdressList():
    listmacadress = []
    for interfacenet in netifaces.interfaces():
        try:
            macadress = netifaces.ifaddresses(interfacenet)[netifaces.AF_LINK][0][
                "addr"
            ]
            if macadress != "00:00:00:00:00:00":
                listmacadress.append(macadress)
        except BaseException:
            pass
    return listmacadress


def getIPAdressList():
    ip_list = []
    for interface in netifaces.interfaces():
        try:
            ip_list.extend(
                link["addr"]
                for link in netifaces.ifaddresses(interface)[netifaces.AF_INET]
                if link["addr"] != "127.0.0.1"
            )
        except BaseException:
            pass
    return ip_list


def MacAdressToIp(ip):
    """
    This function permit to find a macaddress based on the IP address

    Args:
        ip: the ip address used to find the macaddress
    Return:
        Returns a MAC for interfaces that have given IP, returns None if not found
    """
    for i in netifaces.interfaces():
        if i == "":
            continue
        addrs = netifaces.ifaddresses(i)
        try:
            if_mac = addrs[netifaces.AF_LINK][0]["addr"]
            if_ip = addrs[netifaces.AF_INET][0]["addr"]
        except (
            BaseException
        ):  # IndexError, KeyError: #ignore ifaces that dont have MAC or IP
            if_mac = if_ip = None
        if if_ip == ip:
            return if_mac
    return None


def name_jid():
    shortmacaddress = getshortenedmacaddress()
    sorted_macaddress = sorted(shortmacaddress.keys())
    return shortmacaddress[sorted_macaddress[0]]


def reduction_mac(mac):
    """
    This function reduce the format of the provided mac address by removing some caracteres.

    Args:
        mac: mac address to reduce
    Return:
        Returns a string which is the reduced mac address
    """
    mac = mac.lower()
    mac = mac.replace(":", "")
    mac = mac.replace("-", "")
    mac = mac.replace(" ", "")
    return mac


def is_valid_ipv4(ip):
    """
    Validates IPv4 addresses.
    """
    pattern = re.compile(
        r"""
        ^
        (?:
          # Dotted variants:
          (?:
            # Decimal 1-255 (no leading 0's)
            [3-9]\d?|2(?:5[0-5]|[0-4]?\d)?|1\d{0,2}
          |
            0x0*[0-9a-f]{1,2}  # Hexadecimal 0x0 - 0xFF (possible leading 0's)
          |
            0+[1-3]?[0-7]{0,2} # Octal 0 - 0377 (possible leading 0's)
          )
          (?:                  # Repeat 0-3 times, separated by a dot
            \.
            (?:
              [3-9]\d?|2(?:5[0-5]|[0-4]?\d)?|1\d{0,2}
            |
              0x0*[0-9a-f]{1,2}
            |
              0+[1-3]?[0-7]{0,2}
            )
          ){0,3}
        |
          0x0*[0-9a-f]{1,8}    # Hexadecimal notation, 0x0 - 0xffffffff
        |
          0+[0-3]?[0-7]{0,10}  # Octal notation, 0 - 037777777777
        |
          # Decimal notation, 1-4294967295:
          429496729[0-5]|42949672[0-8]\d|4294967[01]\d\d|429496[0-6]\d{3}|
          42949[0-5]\d{4}|4294[0-8]\d{5}|429[0-3]\d{6}|42[0-8]\d{7}|
          4[01]\d{8}|[1-3]\d{0,9}|[4-9]\d{0,8}
        )
        $
    """,
        re.VERBOSE | re.IGNORECASE,
    )
    return pattern.match(ip) is not None


def is_valid_ipv6(ip):
    """
    Validates IPv6 addresses
    """
    pattern = re.compile(
        r"""
        ^
        \s*                         # Leading whitespace
        (?!.*::.*::)                # Only a single whildcard allowed
        (?:(?!:)|:(?=:))            # Colon iff it would be part of a wildcard
        (?:                         # Repeat 6 times:
            [0-9a-f]{0,4}           #   A group of at most four hexadecimal digits
            (?:(?<=::)|(?<!::):)    #   Colon unless preceeded by wildcard
        ){6}                        #
        (?:                         # Either
            [0-9a-f]{0,4}           #   Another group
            (?:(?<=::)|(?<!::):)    #   Colon unless preceeded by wildcard
            [0-9a-f]{0,4}           #   Last group
            (?: (?<=::)             #   Colon iff preceeded by exacly one colon
             |  (?<!:)              #
             |  (?<=:) (?<!::) :    #
             )                      # OR
         |                          #   A v4 address with NO leading zeros
            (?:25[0-4]|2[0-4]\d|1\d\d|[1-9]?\d)
            (?: \.
                (?:25[0-4]|2[0-4]\d|1\d\d|[1-9]?\d)
            ){3}
        )
        \s*                         # Trailing whitespace
        $
    """,
        re.VERBOSE | re.IGNORECASE | re.DOTALL,
    )
    return pattern.match(ip) is not None


def typelinux():
    """
    This function is used to tell which init system is used on the server.

    Returns:
        Return the used init system between init.d or systemd
    """
    p = subprocess.Popen(
        "cat /proc/1/comm", shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    result = p.stdout.readlines()
    return result[0].rstrip("\n")


def isprogramme(name):
    """
    Get the absolute path of the specified program, then try to execute it.
    If the execution is successfull : it is a program

    Test if the program `name` exists or not

    Args:
        name: string of the name of the tested program

    Returns:
        It returns True if `name` exists on the system.
                   False otherwise
    """
    p = subprocess.Popen(
        f"which {name}",
        shell=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    result = p.stdout.readlines()
    obj = {"code": p.wait()}
    if sys.version_info[0] == 3:
        result = [binascii.b2a_qp(x) for x in result]
    obj["result"] = result
    return obj["result"] != ""


def simplecommand(cmd, strimresult=False):
    """
    Execute the command and return its result

    Param:
        cmd string of the executed command

    Returns:
        dict of the result and code.
        {
            "code": int command execution code,
            "result": list of string of the command result
        }
    """
    if isinstance(cmd, bytes):
        cmd = decode_strconsole(cmd)
    p = subprocess.Popen(
        cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    result = p.stdout.readlines()
    obj = {"result": "", "code": p.wait()}
    if sys.version_info[0] == 3:
        obj["result"] = (
            [decode_strconsole(x).strip() for x in result]
            if strimresult
            else [decode_strconsole(x) for x in result]
        )
    elif strimresult:
        obj["result"] = [x.strip() for x in result]
    else:
        obj["result"] = list(result)
    return obj


def simplecommandstr(cmd):
    """
    Execute the command and return its result

    Param:
        cmd string of the executed command

    Returns:
        dict of the result and code.
        {
            "code": int command execution code,
            "result": string of the command result (instead of list of string for
                simplecommand function)
        }
    """
    if isinstance(cmd, bytes):
        cmd = decode_strconsole(cmd)
    p = subprocess.Popen(
        cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    obj = {"result": "", "code": p.wait()}
    result = p.stdout.readlines()
    if sys.version_info[0] == 3:
        result = [decode_strconsole(x) for x in result]
    else:
        result = list(result)
    obj["result"] = "".join(result)
    return obj


def windowspath(namescript):
    return f'"{namescript}"' if sys.platform.startswith("win") else namescript


def powerschellscriptps1(namescript):
    namescript = windowspath(namescript)
    logger.debug("Running PowerShell script %s", namescript)
    return simplecommandstr(
        encode_strconsole(f"powershell -ExecutionPolicy Bypass -File {namescript}")
    )


class shellcommandtimeout:
    """
    Classe pour exécuter une commande shell sur Linux, Windows ou macOS.

    Attributes:
        cmd (bytes, bytearray, str): La commande à exécuter (encodée selon l'OS).
        timeout (int): Le temps maximal en secondes pour attendre que la commande se termine.
        strimresult (bool): Indique si les lignes vides doivent être omises et si les espaces doivent être supprimés.

    Returns:
        dict: Un dictionnaire contenant le code d'erreur et le résultat de la commande.

    Raises:
        OSError: En cas d'erreur lors de l'exécution de la commande.
    """

    def __init__(self, cmd, timeout=15, strimresult=False):
        """
        Initialise un objet ShellCommandExecutor.

        Args:
            cmd (bytes, bytearray, str): La commande à exécuter (encodée selon l'OS).
            timeout (int, optional): Le temps maximal en secondes pour attendre que la commande se termine. Par défaut, 15 secondes.
            strimresult (bool, optional): Indique si les lignes vides doivent être omises et si les espaces doivent être supprimés. Par défaut, False.
        """
        if isinstance(cmd, str):
            self.cmd = cmd
        elif isinstance(cmd, (bytes, bytearray)):
            self.cmd = cmd.decode("utf-8")
        else:
            raise ValueError(
                "Le paramètre cmd doit être de type str, bytes ou bytearray."
            )

        self.timeout = timeout
        self.strimresult = strimresult
        self.obj = {
            "code": 255,
            "result": "result undefined",
            "separateurline": os.linesep,
            "cmd": self.cmd,
            "timeout": timeout,
        }

    def run_command(self):
        """
        Exécute la commande shell.

        Returns:
            dict: Un dictionnaire contenant le code d'erreur et le résultat de la commande.
        """
        try:
            if sys.platform == "win32":
                # Windows console uses CP850 encoding for command output
                self.process = subprocess.Popen(
                    self.cmd,
                    shell=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    encoding="cp850",
                )
            else:
                # Linux ou macOS
                self.process = subprocess.Popen(
                    self.cmd,
                    shell=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    encoding="utf-8",
                )

            self.obj["result"], _ = self.process.communicate(timeout=self.timeout)
            self.obj["result"] = self.obj["result"].splitlines()
            if self.strimresult:
                self.obj["result"] = [
                    line.strip() for line in self.obj["result"] if line != ""
                ]
            else:
                self.obj["result"] = [
                    line.replace(os.linesep, "\n")
                    for line in self.obj["result"]
                    if line != ""
                ]

            self.obj["code"] = self.process.returncode

        except subprocess.TimeoutExpired:
            self.obj["code"] = -15  # Timeout
            self.process.terminate()
            self.obj["result"] = "error timeout"
        except Exception as e:
            self.obj["code"] = 1
            self.obj["result"] = str(e)

    def run(self):
        """
        Exécute la commande shell avec le timeout spécifié.

        Returns:
            dict: Un dictionnaire contenant le code d'erreur et le résultat de la commande.
        """
        self.run_command()
        return self.obj


def servicelinuxinit(name, action):
    """
    This function allow to send actions to old linux init system

    Args:
        name: The name of the service
        action: The action we want to perform (stop, start, restart, reload)

    Returns:
        The return code of the command
    """
    p = subprocess.Popen(
        f"/etc/init.d/{name} {action}",
        shell=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    result = p.stdout.readlines()
    obj = {"code": p.wait()}
    obj["result"] = result
    return obj


#
# def service(name, action):
#     """
#     This function allow to send actions to the system init.
#
#     Windows, MacOS and linux are supported
#
#     Args:
#         name: The name of the service
#         action: The action we want to perform (stop, start, restart, reload)
#
#     Returns:
#         The return code of the command
#     """
#
#     obj = {}
#     if sys.platform.startswith("linux"):
#         system = ""
#         p = subprocess.Popen(
#             "cat /proc/1/comm",
#             shell=True,
#             stdout=subprocess.PIPE,
#             stderr=subprocess.STDOUT,
#         )
#         result = p.stdout.readlines()
#         system = result[0].rstrip("\n")
#         if system == "init":
#             p = subprocess.Popen(
#                 f"/etc/init.d/{name} {action}",
#                 shell=True,
#                 stdout=subprocess.PIPE,
#                 stderr=subprocess.STDOUT,
#             )
#             result = p.stdout.readlines()
#             obj["code"] = p.wait()
#             obj["result"] = result
#         elif system == "systemd":
#             p = subprocess.Popen(
#                 f"systemctl {action} {name}",
#                 shell=True,
#                 stdout=subprocess.PIPE,
#                 stderr=subprocess.STDOUT,
#             )
#             result = p.stdout.readlines()
#             obj["code"] = p.wait()
#             obj["result"] = result
#     elif sys.platform.startswith("win"):
#         pythoncom.CoInitialize()
#         try:
#             wmi_obj = wmi.WMI()
#             wmi_sql = f"select * from Win32_Service Where Name ='{name}'"
#             wmi_out = wmi_obj.query(wmi_sql)
#         finally:
#             pythoncom.CoUninitialize()
#         for dev in wmi_out:
#             print(dev.Caption)
#     return obj
#


def service(name, action):
    """
    Perform actions on a system service (start, stop, restart, reload).
    Works on Windows, Linux (systemd/init), and macOS.

    Args:
        name: Service name
        action: 'start', 'stop', 'restart', 'reload'

    Returns:
        dict: {
            "code": return code (0 = success, -1 = error),
            "result": list of output lines or error message
        }
    """
    obj = {"code": -1, "result": []}

    try:
        if sys.platform.startswith("linux"):
            # Detect init system
            p = subprocess.Popen(
                "cat /proc/1/comm",
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            system = p.stdout.read().decode().strip()

            if system == "init":
                cmd = f"/etc/init.d/{name} {action}"
            elif system == "systemd":
                cmd = f"systemctl {action} {name}"
            else:
                obj["result"] = [f"Unsupported init system: {system}"]
                return obj

            p = subprocess.Popen(
                cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
            )
            output = p.stdout.readlines()
            obj["code"] = p.wait()
            obj["result"] = [line.decode().strip() for line in output]

        elif sys.platform.startswith("win"):
            # Map restart -> Stop+Start
            ps_action = action.lower()
            if ps_action == "restart":
                cmd = f"powershell -Command \"Stop-Service -Name '{name}' -Force; Start-Service -Name '{name}'\""
            elif ps_action in ("start", "stop"):
                cmd = f"powershell -Command \"{ps_action.capitalize()}-Service -Name '{name}' -ErrorAction Stop\""
            else:
                obj["result"] = [f"Unsupported action: {action}"]
                return obj

            p = subprocess.Popen(
                cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
            )
            output = p.stdout.read().decode()
            obj["code"] = 0 if p.wait() == 0 else -1
            obj["result"] = output.splitlines()

        elif sys.platform.startswith("darwin"):
            # macOS
            if action.lower() == "start":
                cmd = f"launchctl start {name}"
            elif action.lower() == "stop":
                cmd = f"launchctl stop {name}"
            elif action.lower() == "restart":
                cmd = f"launchctl stop {name}; launchctl start {name}"
            else:
                obj["result"] = [f"Unsupported action: {action}"]
                return obj

            p = subprocess.Popen(
                cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
            )
            output = p.stdout.readlines()
            obj["code"] = p.wait()
            obj["result"] = [line.decode().strip() for line in output]

        else:
            obj["result"] = [f"Unsupported OS: {sys.platform}"]

    except Exception as e:
        obj["code"] = -1
        obj["result"] = [str(e)]

    return obj


def listservice():
    """
    This function lists the available windows services using PowerShell
    (WMI is obsolete on Windows 11, replaced with modern WMI via PowerShell).
    """
    if not sys.platform.startswith("win"):
        logger.warning("Windows services cannot be listed on platform %s", sys.platform)
        return []

    try:
        ps_command = (
            "powershell -Command "
            "Get-Service | Select-Object @{Name='Caption';Expression={$_.DisplayName}}, "
            "@{Name='DisplayName';Expression={$_.Name}} | "
            "ConvertTo-Json -Compress"
        )
        result = subprocess.run(
            ps_command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode == 0 and result.stdout.strip():
            services = json.loads(result.stdout)
            if not isinstance(services, list):
                services = [services]
            return services
        else:
            logger.warning("Failed to list the Windows services: %s", result.stderr)
            return []
    except Exception as e:
        logger.error("Failed to list the Windows services: %s", e)
        return []


def joint_compteAD(domain, username, password, ou=None, restart=True):
    """
    Join the current Windows computer to an Active Directory domain
    using PowerShell Add-Computer

    Args:
        domain (str): Domain to join
        username (str): Domain user with privileges
        password (str): Password of the user
        ou (str): Optional OU (DistinguishedName) to place computer
        restart (bool): Restart after join (default True)

    Returns:
        dict: {
            "code": 0 if success, -1 if error,
            "result": list of output lines or error
        }
    """
    obj = {"code": -1, "result": []}

    try:
        # Build the PowerShell command
        ps_cmd = [
            "powershell",
            "-Command",
            f"$pass = ConvertTo-SecureString '{password}' -AsPlainText -Force;"
            f"$cred = New-Object System.Management.Automation.PSCredential('{username}', $pass);"
            f"Add-Computer -DomainName '{domain}' -Credential $cred",
        ]

        if ou:
            ps_cmd[-1] += f" -OUPath '{ou}'"
        if restart:
            ps_cmd[-1] += " -Restart"

        # Execute
        p = subprocess.Popen(ps_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        output = p.stdout.read().decode()
        code = p.wait()

        obj["code"] = 0 if code == 0 else -1
        obj["result"] = output.splitlines()

    except Exception as e:
        obj["code"] = -1
        obj["result"] = [str(e)]

    return obj


def windowsservice(name, action):
    """
    Legacy wrapper for controlling Windows services.
    Now delegates to the modern cross-platform service_control function.

    Args:
        name (str): service name
        action (str): 'start', 'stop', 'restart'

    Returns:
        dict: same as service_control
    """

    if not platform.system().lower() == "windows":
        return {"code": -1, "result": ["windowsservice can only run on Windows"]}

    # Delegate to service_control
    return service_control(name, action)


def methodservice_modern(service_name=None):
    """
    List available methods/actions for Windows services .
    If service_name is given, lists methods for that service.
    Otherwise, lists generic service methods.

    Returns:
        dict: {
            "code": 0 if success, -1 if error,
            "methods": list of method names
        }
    """
    obj = {"code": -1, "methods": []}

    try:
        # PowerShell command to list methods of the ServiceController object
        if service_name:
            ps_cmd = (
                f"powershell -Command "
                f"$svc = Get-Service -Name '{service_name}'; "
                f"$svc | Get-Member -MemberType Method | Select-Object -ExpandProperty Name"
            )
        else:
            # Generic: get methods of one service (first found)
            ps_cmd = (
                "powershell -Command "
                "$svc = Get-Service | Select-Object -First 1; "
                "$svc | Get-Member -MemberType Method | Select-Object -ExpandProperty Name"
            )

        p = subprocess.Popen(
            ps_cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        )
        output = p.stdout.read().decode()
        code = p.wait()

        obj["code"] = 0 if code == 0 else -1
        obj["methods"] = [line.strip() for line in output.splitlines() if line.strip()]

    except Exception as e:
        obj["code"] = -1
        obj["methods"] = [str(e)]

    return obj


def file_get_content(path):
    with open(path, "r") as inputFile:
        content = inputFile.read()
    return content


def file_put_content(filename, contents, mode="w"):
    with open(filename, mode) as fh:
        fh.write(contents)


# windows
# def listusergroup():
# import wmi
# c = wmi.WMI()
# for group in c.Win32_Group():
# print group.Caption
# for user in group.associators("Win32_GroupUser"):
# print "  ", user.Caption

# decorateur pour simplifier les plugins


def pluginprocess(func):
    def wrapper(objetxmpp, action, sessionid, data, message, dataerreur):
        resultaction = f"result{action}"
        result = {}
        result["action"] = resultaction
        result["ret"] = 0
        result["sessionid"] = sessionid
        result["base64"] = False
        result["data"] = {}
        dataerreur["action"] = resultaction
        dataerreur["data"]["msg"] = f"ERROR : {action}"
        dataerreur["sessionid"] = sessionid
        try:
            response = func(
                objetxmpp, action, sessionid, data, message, dataerreur, result
            )
            if result["base64"] is True:
                result["data"] = base64.b64encode(json.dumps(result["data"]))
            objetxmpp.send_message(
                mto=message["from"], mbody=json.dumps(result), mtype="chat"
            )
        except BaseException:
            logger.exception(
                "Plugin %s failed, error message sent to %s", action, message["from"]
            )
            objetxmpp.send_message(
                mto=message["from"], mbody=json.dumps(dataerreur), mtype="chat"
            )
            return
        return response

    return wrapper


# decorateur pour simplifier les plugins
def pulgindeploy(func):
    def wrapper(objetxmpp, action, sessionid, data, message, dataerreur):
        resultaction = action
        result = {}
        result["action"] = resultaction
        result["ret"] = 0
        result["sessionid"] = sessionid
        result["base64"] = False
        result["data"] = {}
        dataerreur["action"] = resultaction
        dataerreur["data"]["msg"] = f"ERROR : {action}"
        dataerreur["sessionid"] = sessionid
        try:
            response = func(
                objetxmpp, action, sessionid, data, message, dataerreur, result
            )
            if result["data"] != "end":
                if result["base64"] is True:
                    result["data"] = base64.b64encode(json.dumps(result["data"]))
                objetxmpp.send_message(
                    mto=message["from"], mbody=json.dumps(result), mtype="chat"
                )
        except BaseException:
            if result["data"] != "end":
                objetxmpp.send_message(
                    mto=message["from"], mbody=json.dumps(dataerreur), mtype="chat"
                )
            return
        return response

    return wrapper


# decorateur pour simplifier les plugins


def pulgindeploy1(func):
    def wrapper(objetxmpp, action, sessionid, data, message, dataerreur):
        result = {}
        result["action"] = action
        result["ret"] = 0
        result["sessionid"] = sessionid
        result["base64"] = False
        result["data"] = {}
        dataerreur["action"] = action
        dataerreur["data"]["msg"] = f"ERROR : {action}"
        dataerreur["sessionid"] = sessionid
        try:
            response = func(
                objetxmpp, action, sessionid, data, message, dataerreur, result
            )

            if "end" not in result["data"]:
                result["data"]["end"] = False

            if not result["data"]["end"]:
                if result["base64"] is True:
                    result["data"] = base64.b64encode(json.dumps(result["data"]))
                objetxmpp.send_message(
                    mto=message["from"], mbody=json.dumps(result), mtype="chat"
                )
        except BaseException:
            logger.exception("Plugin %s failed for session %s", action, sessionid)
            if not result["data"]["end"]:
                objetxmpp.send_message(
                    mto=message["from"], mbody=json.dumps(dataerreur), mtype="chat"
                )
            return
        return response

    return wrapper


def getIpXmppInterface(xmpp_client):
    """
    Récupère l'IP locale utilisée par la connexion XMPP active via la socket transport.

    Args:
        xmpp_client: instance de ClientXMPP ou équivalent avec transport asyncio.

    Returns:
        str ou None: IP locale réellement utilisée.
    """
    try:
        sock = xmpp_client.transport.get_extra_info("socket")
        if sock:
            local_ip = sock.getsockname()[0]
            return local_ip
    except Exception as e:
        logging.getLogger().error(
            "Failed to read the local IP address of the XMPP connection: %s", e
        )
    return None


# 3 functions used for subnet network
def ipV4toDecimal(ipv4):
    d = ipv4.split(".")
    return (
        (int(d[0]) * 256 * 256 * 256)
        + (int(d[1]) * 256 * 256)
        + (int(d[2]) * 256)
        + int(d[3])
    )


def decimaltoIpV4(ipdecimal):
    a = float(ipdecimal) / (256 * 256 * 256)
    b = (a - int(a)) * 256
    c = (b - int(b)) * 256
    d = (c - int(c)) * 256
    return f"{int(a)}.{int(b)}.{int(c)}.{int(d)}"


def subnetnetwork(adressmachine, mask):
    adressmachine = adressmachine.split(":")[0]
    reseaumachine = ipV4toDecimal(adressmachine) & ipV4toDecimal(mask)
    return decimaltoIpV4(reseaumachine)


def searchippublic(site=1):
    if site == 1:
        try:
            objip = json.loads(urllib.urlopen("http://if.medulla-tech.io/json"))
            return objip["ip"] if is_valid_ipv4(objip["ip"]) else searchippublic(2)
        except BaseException:
            return searchippublic(2)
    elif site == 2:
        try:
            page = urllib.urlopen("http://www.monip.org/").read()
            ip = page.split("IP : ")[1].split("<br>")[0]
            return ip if is_valid_ipv4(ip) else searchippublic(3)
        except Exception:
            return searchippublic(3)
    elif site == 3:
        try:
            ip = urllib.urlopen("http://ip.42.pl/raw").read()
            return ip if is_valid_ipv4(ip) else searchippublic(4)
        except Exception:
            searchippublic(4)
    elif site == 4:
        return find_ip()
    return None


def find_ip():
    candidates = []
    for test_ip in ["192.0.2.0", "192.51.100.0", "203.0.113.0"]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((test_ip, 80))
            ip_adrss = s.getsockname()[0]
            if ip_adrss in candidates:
                return ip_adrss
            candidates.append(ip_adrss)
        except Exception:
            pass
        finally:
            s.close()
    return candidates[0] if candidates else None


# decorateur pour simplifier les plugins
# verify session exist.
# pas de session end


def pulginmaster(func):
    def wrapper(objetxmpp, action, sessionid, data, message, ret):
        if action.startswith("result"):
            action = action[:6]
        if objetxmpp.session.isexist(sessionid):
            objsessiondata = objetxmpp.session.sessionfromsessiondata(sessionid)
        else:
            objsessiondata = None
        response = func(
            objetxmpp, action, sessionid, data, message, ret, objsessiondata
        )
        return response

    return wrapper


def pulginmastersessionaction(sessionaction, timeminute=10):
    def decorateur(func):
        def wrapper(objetxmpp, action, sessionid, data, message, ret, dataobj):
            # avant
            action = action.removeprefix("result")
            if objetxmpp.session.isexist(sessionid):
                if sessionaction == "actualise":
                    objetxmpp.session.reactualisesession(sessionid, 10)
                objsessiondata = objetxmpp.session.sessionfromsessiondata(sessionid)
            else:
                objsessiondata = None
            response = func(
                objetxmpp,
                action,
                sessionid,
                data,
                message,
                ret,
                dataobj,
                objsessiondata,
            )
            if sessionaction == "clear" and objsessiondata is not None:
                objetxmpp.session.clear(sessionid)
            elif sessionaction == "actualise":
                objetxmpp.session.reactualisesession(sessionid, 10)
            return response

        return wrapper

    return decorateur


def merge_dicts(*dict_args):
    result = {}
    for dictionary in dict_args:
        result |= dictionary
    return result


def portline(result):
    column = [x.strip() for x in result.split(" ") if x != ""]
    return column[-2:-1][0].split(":")[1]


class protodef:
    def __init__(self):
        self.fileprotoinfo = os.path.join(Setdirectorytempinfo(), "fingerprintproto")
        self.boolchangerproto, self.proto = self.protochanged()

    def protoinfoexist(self):
        return bool(os.path.exists(self.fileprotoinfo))

    def protochanged(self):
        if self.protoinfoexist():
            fproto = protodef.protoandport()
            self.fingerprintproto = file_get_binarycontents(self.fileprotoinfo)
            newfingerprint = pickle.dumps(fproto)  # on recalcule le proto
            if self.fingerprintproto == newfingerprint:
                self.proto = fproto
                return False, self.proto
        self.refreshfingerprintproto()
        self.fingerprintproto = file_get_binarycontents(self.fileprotoinfo)
        self.proto = pickle.loads(self.fingerprintproto)
        return True, self.proto

    def refreshfingerprintproto(self):
        fproto = protodef.protoandport()
        with open(self.fileprotoinfo, "wb") as handle:
            pickle.dump(fproto, handle)
        return fproto

    @staticmethod
    def protoandport():
        protport = {}
        if sys.platform.startswith("win"):
            for process in psutil.process_iter():
                if "tvnserver.exe" in process.name():
                    process_handler = psutil.Process(process.pid)
                    for cux in process_handler.connections():
                        if cux.status == psutil.CONN_LISTEN:
                            protport["vnc"] = cux.laddr.port
                elif "sshd.exe" in process.name():
                    process_handler = psutil.Process(process.pid)
                    for cux in process_handler.connections():
                        if cux.status == psutil.CONN_LISTEN:
                            protport["ssh"] = cux.laddr.port
            for services in psutil.win_service_iter():
                if "TermService" in services.name():
                    service_handler = psutil.win_service_get("TermService")
                    if service_handler.status() == "running":
                        pid = service_handler.pid()
                        process_handler = psutil.Process(pid)
                        for cux in process_handler.connections():
                            if cux.status == psutil.CONN_LISTEN:
                                protport["rdp"] = cux.laddr.port

        elif sys.platform.startswith("linux"):
            for process in psutil.process_iter():
                if process.name() == "x11vnc":
                    process_handler = psutil.Process(process.pid)
                    for cux in process_handler.connections():
                        try:
                            ip = cux.laddr[0]
                            port = cux.laddr[1]
                        except Exception:
                            ip = cux.laddr.ip
                            port = cux.laddr.port
                        if cux.status == psutil.CONN_LISTEN and ip == "0.0.0.0":
                            protport["vnc"] = port
                elif process.name() == "sshd":
                    process_handler = psutil.Process(process.pid)
                    for cux in process_handler.connections():
                        try:
                            ip = cux.laddr[0]
                            port = cux.laddr[1]
                        except Exception:
                            ip = cux.laddr.ip
                            port = cux.laddr.port
                        if cux.status == psutil.CONN_LISTEN and ip == "0.0.0.0":
                            protport["ssh"] = port
                elif (
                    process.name() == "xrdp"
                    or process.name() == "gnome-remote-desktop-daemon"
                ):
                    process_handler = psutil.Process(process.pid)
                    for cux in process_handler.connections():
                        try:
                            ip = cux.laddr[0]
                            port = cux.laddr[1]
                        except Exception:
                            ip = cux.laddr.ip
                            port = cux.laddr.port
                        if cux.status == psutil.CONN_LISTEN and ip in [
                            "0.0.0.0",
                            "::",
                        ]:
                            protport["rdp"] = port

        elif sys.platform.startswith("darwin"):
            # Detect VNC (Screen Sharing or ARD) on port 5900
            for cux in psutil.net_connections():
                if cux.laddr.port == 5900 and cux.status == psutil.CONN_LISTEN:
                    protport["vnc"] = "5900"
                if cux.laddr.port == 22 and cux.status == psutil.CONN_LISTEN:
                    protport["ssh"] = "22"

        return protport


def protoandport():
    return protodef.protoandport()


def ipfromdns(name_domaine_or_ip):
    """This function converts a dns to ipv4
    If not find return ""
    function tester on OS:
    MAcOs, linux (debian, redhat, ubuntu), windows
    eg : print ipfromdns("sfr.fr")
    80.125.163.172
    """
    if name_domaine_or_ip != "" and name_domaine_or_ip is not None:
        if is_valid_ipv4(name_domaine_or_ip):
            return name_domaine_or_ip
        try:
            return socket.gethostbyname(name_domaine_or_ip)
        except socket.gaierror:
            logger.error(
                "Host name %s cannot be resolved", name_domaine_or_ip
            )
            return ""
        except Exception:
            return ""
    return ""


def data_struct_message(action, data={}, ret=0, base64=False, sessionid=None):
    if sessionid is None or sessionid == "" or not isinstance(sessionid, str):
        sessionid = action.strip().replace(" ", "")
    return {
        "action": action,
        "data": data,
        "ret": 0,
        "base64": False,
        "sessionid": getRandomName(4, sessionid),
    }


def check_exist_ip_port(name_domaine_or_ip, port):
    """This function check if socket valid for connection
    return True or False
    """
    ip = ipfromdns(name_domaine_or_ip)

    try:
        socket.getaddrinfo(ip, int(port))
        return True
    except socket.gaierror:
        logger.error(
            "Address %s port %s cannot be resolved", name_domaine_or_ip, port
        )
        return False
    except Exception:
        return False


if sys.platform.startswith("win"):

    def set_reg(name, value, subkey, key=wr.HKEY_LOCAL_MACHINE, type=wr.REG_SZ):
        try:
            wr.CreateKey(key, subkey)
            registry_key = wr.OpenKey(wr.HKEY_CURRENT_USER, subkey, 0, wr.KEY_WRITE)
            wr.SetValueEx(registry_key, name, 0, type, value)
            wr.CloseKey(registry_key)
            return True
        except OSError:  # skipcq: PYL-E0602
            return False

    def get_reg(name, subkey, key=wr.HKEY_LOCAL_MACHINE):
        try:
            registry_key = wr.OpenKey(key, subkey, 0, wr.KEY_READ)
            value, regtype = wr.QueryValueEx(registry_key, name)
            wr.CloseKey(registry_key)
            return value
        except OSError:  # skipcq: PYL-E0602
            return None


def shutdown_command():
    """
    This function allows to shutdown a machine
    """
    if sys.platform.startswith("linux"):
        if distro.id().lower() in [
            "ubuntu",
            "zorin",
            "linuxmint",
            "debian",
        ]:
            cmd = "systemctl poweroff -i"
        else:
            cmd = "shutdown -P now"
    elif sys.platform.startswith("win"):
        cmd = "shutdown /p"
    elif sys.platform.startswith("darwin"):
        cmd = "shutdown -h now"
    logging.debug("Shutting down the computer with %s", cmd)
    os.system(cmd)


def vnc_set_permission(askpermission=1):
    """
    This function allows to change the setting of VNC to ask for
    permission from user before connecting to Windows machines

    Args:
        askpermission: 0 or 1

    """
    if sys.platform.startswith("linux"):
        return
    if sys.platform.startswith("win"):
        if askpermission == 0:
            cmd = 'reg add "HKLM\\SOFTWARE\\TightVNC\\Server" /f /v QueryAcceptOnTimeout /t REG_DWORD /d 1 && reg add "HKLM\\SOFTWARE\\TightVNC\\Server" /f /v QueryTimeout /t REG_DWORD /d 1 && net stop tvnserver && net start tvnserver'
        else:
            cmd = 'reg add "HKLM\\SOFTWARE\\TightVNC\\Server" /f /v QueryAcceptOnTimeout /t REG_DWORD /d 0 && reg add "HKLM\\SOFTWARE\\TightVNC\\Server" /f /v QueryTimeout /t REG_DWORD /d 20 && net stop tvnserver && net start tvnserver'
        logging.debug(
            "Setting the TightVNC connection prompt to %s and restarting tvnserver",
            askpermission,
        )
        os.system(cmd)


def reboot_command():
    """
    This function allow to reboot a machine.
    """
    if sys.platform.startswith("linux"):
        if distro.id().lower() in [
            "ubuntu",
            "zorin",
            "linuxmint",
            "debian",
        ]:
            os.system("systemctl reboot -i")
        else:
            os.system("shutdown -r now")
    elif sys.platform.startswith("win"):
        os.system("shutdown /r")
    elif sys.platform.startswith("darwin"):
        os.system("shutdown -r now")


def isBase64(s):
    """
    Vérifie si la chaîne donnée est en base64.
    La fonction fait une vérification supplémentaire pour s'assurer que les données décodées peuvent être converties en une chaîne UTF-8.

    Args:
        s (str/bytes/bytearray): La chaîne à vérifier.

    Returns:
        bool: True si la chaîne est en base64, False sinon.
    """
    try:
        if isinstance(s, str):
            s = s.encode("utf-8")
        # Vérification si les caractères appartiennent au jeu de caractères Base64
        # (echoue a chaque message non-base64, ex: JSON -> on ne logge pas, bruit)
        if not re.match(b"^[A-Za-z0-9+/]*={0,2}$", s):
            return False

        decoded = base64.b64decode(s, validate=True)
        decoded.decode("utf-8")
        return True
    except base64.binascii.Error as e:
        return False
    except UnicodeDecodeError as e:
        return False
    except Exception as e:
        logger.error("Unexpected error while testing a base64 string: %s", e)
        return False


def isBase64tostring(s):
    """
    Vérifie si la chaîne donnée est en base64. Si c'est le cas, la fonction la décode en utf-8.

    Args:
        s (str/bytes/bytearray): La chaîne à vérifier et potentiellement décoder.

    Returns:
        str: La chaîne décodée en utf-8 si elle était en base64, sinon la chaîne convertie en utf-8.
    """
    try:
        # Vérifier si la chaîne est en base64 en essayant de la décoder
        decoded = base64.b64decode(s)
        decoded_str = decoded.decode("utf-8")
        return decoded_str
    except (base64.binascii.Error, UnicodeDecodeError):
        # Si une erreur se produit, cela signifie que ce n'est pas du base64, donc on renvoie simplement la chaîne en utf-8
        return str(s, "utf-8")


def decode_strconsole(string_bytes):
    """
    Decode strings into the format used on the OS.
    Supported OS are: linux, windows and darwin

    Args:
       string_bytes : the stringin bytes type we want to encode

    Returns:
        The decoded `x` string
    """
    if isinstance(string_bytes, bytes):
        if sys.platform.startswith("linux"):
            return string_bytes.decode("utf-8", "ignore")
        if sys.platform.startswith("win"):
            return string_bytes.decode("cp850", "ignore")

        if sys.platform.startswith("darwin"):
            return string_bytes.decode("utf-8", "ignore")
    return string_bytes


def encode_strconsole(string_str):
    """
    Encode strings into the format used on the OS.
    Supported OS are: linux, windows and darwin

    Args:
        string_str : the string type str we want to encode

    Returns:
        The encoded `string_str` string type bytes
    """
    if isinstance(string_str, str):
        if sys.platform.startswith("linux"):
            return string_str.encode("utf-8")

        if sys.platform.startswith("win"):
            return string_str.encode("cp850")

        if sys.platform.startswith("darwin"):
            return string_str.encode("utf-8")
    return string_str


def savejsonfile(filename, data, indent=4):
    with open(filename, "w") as outfile:
        json.dump(data, outfile)


def loadjsonfile(filename):
    if os.path.isfile(filename):
        try:
            with open(filename, "r") as info:
                dd = info.read()
            return json.loads(decode_strconsole(dd))
        except Exception as e:
            logger.error("Failed to read JSON file %s: %s", filename, e)
    else:
        logger.error("JSON file %s is missing", filename)
    return None


def save_user_current(name=None):
    loginuser = os.path.join(Setdirectorytempinfo(), "loginuser")
    if name is None:
        if userlist := list({users[0] for users in psutil.users()}):
            name = userlist[0]
    else:
        name = "system"

    if not os.path.exists(loginuser):
        result = {name: 1, "suite": [name], "curent": name}
        savejsonfile(loginuser, result)
        return result["curent"]

    datauseruser = loadjsonfile(loginuser)
    if name in datauseruser:
        datauseruser[name] = datauseruser[name] + 1
        datauseruser["suite"].insert(0, name)
    else:
        datauseruser[name] = 1

    datauseruser["suite"].insert(0, name)
    datauseruser["suite"] = datauseruser["suite"][:15]

    element = set(datauseruser["suite"])
    max = 0
    for t in element:
        valcount = datauseruser["suite"].count(t)
        if valcount > max:
            datauseruser["curent"] = t
    savejsonfile(loginuser, datauseruser)
    return datauseruser["curent"]


def test_kiosk_presence():
    """
    Test if the kiosk is installed in the machine.
    Returns:
        string "True" if the kiosk package is found
        or
        string "False" if it is not found
    """
    try:
        found = importlib.util.find_spec("kiosk_interface") is not None
    except (ImportError, ValueError):
        found = False
    return "True" if found else "False"


def utc2local(utc):
    """
    utc2local transform a utc datetime object to local object.

    Param:
        utc datetime which is not naive (the utc timezone must be precised)
    Returns:
        datetime in local timezone
    """
    epoch = time.mktime(utc.timetuple())
    offset = datetime.fromtimestamp(epoch) - datetime.fromtimestamp(
        epoch, timezone.utc
    ).replace(tzinfo=None)
    return utc + offset


def openssh_tool(name):
    """Path of an OpenSSH client tool (ssh.exe, scp.exe, ssh-keygen.exe) on Windows.

    The Medulla OpenSSH (zip or MSI) is in Program Files; the one shipped with
    Windows is in System32 (Sysnative seen from a 32-bit process).
    """
    windir = os.environ.get("SystemRoot", "C:\\Windows")
    for folder in (
        os.path.join(os.environ.get("ProgramFiles", "C:\\Program Files"), "OpenSSH"),
        os.path.join(windir, "System32", "OpenSSH"),
        os.path.join(windir, "Sysnative", "OpenSSH"),
    ):
        path = os.path.join(folder, name)
        if os.path.isfile(path):
            return path
    return os.path.join(os.environ.get("ProgramFiles", "C:\\Program Files"), "OpenSSH", name)


def getHomedrive(username="pulseuser"):
    """
    Retrieve the path to the home of the user `username`
    Args:
        username: The username of the user for which we are searching the homepath

    Returns:
        It returns the path to the home of `username`
    """
    if sys.platform.startswith("win"):
        homedrive = os.path.join("c:\\", "Users", "pulseuser")
        usersid = get_user_sid(username)

        try:
            regquery = (
                r'REG QUERY "HKLM\Software\Microsoft\Windows NT\CurrentVersion\ProfileList\%s" /v "ProfileImagePath" /s'
                % usersid
            )
            resultquery = simplecommand(encode_strconsole(regquery))

        except Exception as e:
            logger.error(
                "Failed to read the home folder of pulseuser from the registry: %s", e
            )

        if resultquery["code"] == 0:
            homedrive = resultquery["result"][-3].split("    ")[-1].replace("\r\n", "")

        return homedrive.lower()


def keypub():
    keypubstring = ""
    if sys.platform.startswith("linux"):
        if not os.path.isfile("/root/.ssh/id_rsa"):
            obj = simplecommand(
                'ssh-keygen -b 2048 -t rsa -f /root/.ssh/id_rsa -q -N ""'
            )
        return file_get_contents("/root/.ssh/id_rsa.pub")
    elif sys.platform.startswith("win"):
        try:
            win32net.NetUserGetInfo("", "pulseuser", 0)
            pathkey = os.path.join(getHomedrive(), ".ssh")
        except:
            pathkey = os.path.join(medullaPath(), ".ssh")
        if not os.path.isfile(os.path.join(pathkey, "id_rsa")):
            obj = simplecommand(
                '"%s" -b 2048 -t rsa -f "%s" -q -N ""'
                % (openssh_tool("ssh-keygen.exe"), os.path.join(pathkey, "id_rsa"))
            )
        return file_get_contents(os.path.join(pathkey, "id_rsa.pub"))
    elif sys.platform.startswith("darwin"):
        if not os.path.isfile("/var/root/.ssh/id_rsa"):
            obj = simplecommand(
                'ssh-keygen -b 2048 -t rsa -f /var/root/.ssh/id_rsa -q -N ""'
            )
        return file_get_contents("/var/root/.ssh/id_rsa.pub")


# use function for relayserver


def deletekey(file, key, back=True):
    if os.path.isfile(file):
        if back:
            simplecommand(f"sed -i.bak '/{key}/d' {file}")
        else:
            simplecommand(f"sed -i '/{key}/d' {file}")


def installkey(file, key, back=True):
    deletekey(file, key, back=back)
    simplecommand(f'echo "{key}" >> {file}')


def connection_established(Port):
    """verify connection etablish
    return true if etablish
    """
    if sys.platform.startswith("linux"):
        obj = simplecommandstr(
            f"netstat -an |grep {Port} | grep ESTABLISHED | grep -v tcp6"
        )
    elif sys.platform.startswith("win"):
        obj = simplecommandstr(f"netstat -an | findstr {Port} | findstr ESTABLISHED")
    elif sys.platform.startswith("darwin"):
        obj = simplecommandstr(f"netstat -an |grep {Port} | grep ESTABLISHED")
    if "ESTABLISHED" in obj["result"]:
        return True
    logger.warning("No established TCP connection found on XMPP port %s", Port)
    return False


def showlinelog(nbline=200, logfile=None):
    obj = {"result": ""}
    if logfile is not None:
        na = logfile
    if sys.platform.startswith("win"):
        if logfile is None:
            na = os.path.join(
                medullaPath(),
                "var",
                "log",
                "xmpp-agent-machine.log",
            )
        if os.path.isfile(na):
            obj = simplecommandstr(
                encode_strconsole(
                    "powershell \"Get-Content '%s' | select -last %s\"" % (na, nbline)
                )
            )
    elif sys.platform.startswith("linux"):
        if logfile is None:
            na = os.path.join("/", "var", "log", "pulse", "xmpp-agent-machine.log")
        if os.path.isfile(na):
            obj = simplecommandstr(f"cat {na} | tail -n {nbline}")
    return obj["result"]


def is_findHostfromHostname(hostname):
    try:
        host = socket.gethostbyname(hostname)
        return True
    except BaseException:
        pass
    return False


def is_findHostfromIp(ip):
    try:
        host = socket.gethostbyaddr(ip)
        return True
    except BaseException:
        pass
    return False


def is_connectedServer(ip, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5.0)
    port = int(port)
    try:
        sock.connect((ip, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def check_socket_status(port):
    """
    Vérifie l'état d'un port socket.

    Cette fonction utilise la commande `netstat` pour vérifier l'état d'un port
    spécifié sur Windows, Linux ou macOS.

    Args:
        port (int): Le port à vérifier.

    Returns:
        str: Le statut du port (e.g., 'LISTEN', 'ESTABLISHED').
        None: Si le port n'est pas trouvé.

    Raises:
        OSError: Si le système d'exploitation n'est pas supporté.
    """
    # Déterminer la commande appropriée pour le système d'exploitation
    system = platform.system().lower()
    if system in ["windows", "linux", "darwin"]:
        # Commande netstat pour les systèmes Windows, Linux et macOS
        if system == "windows":
            result = subprocess.run(["netstat", "-an"], capture_output=True, text=True)
        else:
            result = subprocess.run(["netstat", "-tan"], capture_output=True, text=True)

        # Filtrer les lignes contenant le port
        lines = result.stdout.splitlines()
        port_line = [line for line in lines if f":{port} " in line]

        if port_line:
            # Extraire le statut de la ligne
            status = port_line[0].split()[-1]
            return status
        else:
            return None
    else:
        raise OSError(f"Système d'exploitation non supporté : {system}")


def get_process_using_port(port):
    """
    Obtient le processus utilisant un port spécifié.

    Cette fonction utilise `lsof` sur Unix-like et `netstat` sur Windows
    pour trouver le processus qui utilise un port donné.

    Args:
        port (int): Le port à vérifier.

    Returns:
        str: Les informations du processus utilisant le port ou un message d'erreur.
    """
    system = platform.system()

    if system in ["Linux", "Darwin"]:
        command = ["lsof", "-i", f":{port}"]
    elif system == "Windows":
        command = ["netstat", "-ano"]
    else:
        return f"Système d'exploitation non supporté : {system}"

    try:
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        if system == "Windows":
            # Filtrer la sortie pour trouver le port spécifique
            lines = result.stdout.splitlines()
            for line in lines:
                if (
                    f":{port} " in line
                ):  # espace après le port pour éviter les mauvaises correspondances
                    return line
            return f"Aucun processus n'utilise le port {port}."
        else:
            return result.stdout
    except subprocess.CalledProcessError as e:
        return f"Erreur : {e}"


def process_exists(pid):
    """
    Vérifie si un processus existe.

    Args:
        pid (int): L'identifiant du processus à vérifier.

    Returns:
        bool: True si le processus existe, False sinon.
    """
    try:
        process = psutil.Process(pid)
    except psutil.NoSuchProcess:
        return False
    else:
        return True


def kill_process(pid):
    """
    Tue un processus par son PID.

    Cette fonction tente de tuer un processus donné par son PID sur Windows,
    Linux et macOS.

    Args:
        pid (int): L'identifiant du processus à tuer.

    Returns:
        bool: True si le processus a été tué avec succès, False sinon.
    """
    system = platform.system()
    if system == "Windows":
        try:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], check=True)
            logger.debug("Process killed, PID %s", pid)
            return True
        except subprocess.CalledProcessError as e:
            logger.error("Failed to kill the process: %s, PID %s", e, pid)
            return False
    elif system in ["Linux", "Darwin"]:
        try:
            subprocess.run(["kill", "-9", str(pid)], check=True)
            logger.debug("Process killed, PID %s", pid)
            return True
        except subprocess.CalledProcessError as e:
            logger.error("Failed to kill the process: %s, PID %s", e, pid)
            return False
    else:
        logger.error(
            "Cannot kill the process: system %s is not supported, PID %s", system, pid
        )
        return False


def kill_process_tree(pid, parentprocess=False):
    """
    Tue un processus et tous ses processus enfants.

    Args:
        pid (int): L'identifiant du processus parent à tuer.
        parentprocess (bool): Indique si le processus parent doit également être tué.

    Returns:
        None
    """
    try:
        # Trouver tous les processus enfants du processus parent donné
        parent = psutil.Process(pid)
        children = parent.children(recursive=True)

        # Tuer chaque processus enfant récursivement
        for child in children:
            kill_process_tree(child.pid)

        # Tuer le processus enfant lui-même
        for child in children:
            child.terminate()
            child.wait(timeout=5)  # Attendre que le processus soit terminé
        if parentprocess:
            # Tuer le processus parent lui-même
            parent.terminate()
            parent.wait(timeout=5)  # Attendre que le processus soit terminé
    except psutil.NoSuchProcess:
        pass
    except psutil.AccessDenied:
        logger.error(
            "Permission denied to terminate the process and its children, PID %s", pid
        )
    except psutil.TimeoutExpired:
        logger.error("Process did not terminate within the timeout, PID %s", pid)


class AESCipher:
    def __init__(self, key, BS=32):
        self.key = key.encode("utf-8") if isinstance(key, str) else key
        self.BS = BS

    def _bchr(self, s):
        return bytes([s])

    def bord(self, s):
        return s

    def pad(self, data_to_pad):
        padding_len = self.BS - len(data_to_pad) % self.BS
        padding = self._bchr(padding_len) * padding_len
        return data_to_pad + padding

    def encrypt_base64_byte(self, raw):
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        iv = Random.new().read(AES.block_size)
        cipher = AES.new(self.key, AES.MODE_CBC, iv)
        result = iv + cipher.encrypt(self.pad(raw))
        return base64.b64encode(result)

    def encrypt(self, raw):
        return self.encrypt_base64_byte(raw).decode("utf-8")

    def decrypt(self, enc):
        if isinstance(enc, str):
            enc = enc.encode("utf-8")
        enc = base64.b64decode(enc)
        iv = enc[: AES.block_size]
        cipher = AES.new(self.key, AES.MODE_CBC, iv)
        return self._unpad(cipher.decrypt(enc[AES.block_size :]))

    def decrypt_base64_byte(self, enc):
        return self.decrypt_base64_str(enc).encode("utf-8")

    def _unpad(self, s):
        dtrdata = s[: -ord(s[-1:])]
        return dtrdata.decode("utf-8")


def setgetcountcycle(data=None):
    chemin = os.path.join(
        os.path.dirname(os.path.realpath(__file__)),
        "..",
        "cycle",
        "countcyclealternatif",
    )
    try:
        countcyclealternatif = int(file_get_contents(chemin).strip(" \n\t"))
    except Exception:
        countcyclealternatif = 0
        data = None
    if data is None:
        file_put_contents(chemin, "0")
        return 0
    elif data == -1:
        return countcyclealternatif
    elif data >= 0:
        countcyclealternatif += data
        file_put_contents(chemin, str(countcyclealternatif))
        return countcyclealternatif


def setgetrestart(data=None):
    chemin = os.path.join(
        os.path.dirname(os.path.realpath(__file__)), "..", "cycle", "restart"
    )
    try:
        restart = int(file_get_contents(chemin).strip(" \n\t"))
    except Exception:
        restart = 0
        data = None
    if data is None or data != -1 and data == 0:
        file_put_contents(chemin, "0")
        return 0
    elif data == -1:
        return restart
    elif data == 1:
        file_put_contents(chemin, "1")
        return 1


def detectantivirus():
    def SECURITY_PROVIDER(keyobject, data):
        str = data[:2]
        if str == "00":
            return "NONE"
        elif str == "01":
            return "FIREWALL"
        elif str == "02":
            return "AUTOUPDATE_SETTINGS"
        elif str == "04":
            return "ANTIVIRUS"
        elif str == "08":
            return "ANTISPYWARE"
        elif str == "16":
            return "INTERNET_SETTINGS"
        elif str == "32":
            return "USER_ACCOUNT_CONTROL"
        elif str == "64":
            return "SERVICE"
        else:
            return keyobject.upper()

    def SECURITY_PRODUCT_STATE(data):
        str = data[2:4]
        if str == "00":
            return "OFF"
        elif str == "01":
            return "EXPIRED"
        elif str == "10":
            return "ON"
        elif str == "11":
            return "SNOOZED"
        else:
            return "UNKNOWN"

    def SECURITY_SIGNATURE_STATUS(data):
        str = data[4:6]
        if str == "00":
            return "UP_TO_DATE"
        elif str == "10":
            return "OUT_OF_DATE"
        else:
            return "UNKNOWN"

    def elemenstructure():
        return {
            "displayName": "",
            "instanceGuid": "",
            "pathToSignedProductExe": "",
            "pathToSignedReportingExe": "",
            "productState": 0,
            "hex": "000000",
            "SECURITY_PROVIDER": "NONE",
            "SECURITY_PRODUCT_STATE": "UNKNOWN",
            "SECURITY_SIGNATURE_STATUS": "UNKNOWN",
            "timestamp": "",
        }

    if sys.platform.startswith("win"):
        result = {}
        objWMI = {
            "Antivirus": GetObject("winmgmts:\\\\.\\root\\SecurityCenter2").InstancesOf(
                "AntiVirusProduct"
            ),
            "Firewall": GetObject("winmgmts:\\\\.\\root\\SecurityCenter2").InstancesOf(
                "FirewallProduct"
            ),
            "AntiSpyware": GetObject(
                "winmgmts:\\\\.\\root\\SecurityCenter2"
            ).InstancesOf("AntiSpywareProduct"),
        }
        for key in objWMI:
            result[key] = []
            for i in objWMI[key]:
                infoprotection = elemenstructure()
                try:
                    infoprotection["displayName"] = i.displayName.strip()
                except Exception:
                    pass
                try:
                    infoprotection["instanceGuid"] = i.instanceGuid.strip()
                except Exception:
                    pass
                try:
                    infoprotection["pathToSignedProductExe"] = (
                        i.pathToSignedProductExe.strip()
                    )
                except Exception:
                    pass
                try:
                    infoprotection["pathToSignedReportingExe"] = (
                        i.pathToSignedReportingExe.strip()
                    )
                except Exception:
                    pass
                try:
                    infoprotection["productState"] = i.productState
                    infoprotection["hex"] = "%06x" % i.productState
                    infoprotection["SECURITY_PROVIDER"] = SECURITY_PROVIDER(
                        key, infoprotection["hex"]
                    )
                    infoprotection["SECURITY_PRODUCT_STATE"] = SECURITY_PRODUCT_STATE(
                        infoprotection["hex"]
                    )
                    infoprotection["SECURITY_SIGNATURE_STATUS"] = (
                        SECURITY_SIGNATURE_STATUS(infoprotection["hex"])
                    )
                except Exception:
                    pass
                try:
                    infoprotection["timestamp"] = i.timestamp.strip()
                except Exception:
                    pass
                result[key].append(infoprotection)
        return result


def information_machine():
    result = {}

    def WMIDateStringToDate(dtmDate):
        strDateTime = ""
        if dtmDate[4] == 0:
            strDateTime = f"{dtmDate[5]}/"
        else:
            strDateTime = dtmDate[4] + dtmDate[5] + "/"
        if dtmDate[6] == 0:
            strDateTime = strDateTime + dtmDate[7] + "/"
        else:
            strDateTime = strDateTime + dtmDate[6] + dtmDate[7] + "/"
            strDateTime = (
                strDateTime
                + dtmDate[0]
                + dtmDate[1]
                + dtmDate[2]
                + dtmDate[3]
                + " "
                + dtmDate[8]
                + dtmDate[9]
                + ":"
                + dtmDate[10]
                + dtmDate[11]
                + ":"
                + dtmDate[12]
                + dtmDate[13]
            )
        return strDateTime

    if sys.platform.startswith("win"):
        strComputer = "."
        objWMIService = win32com.client.Dispatch("WbemScripting.SWbemLocator")
        objSWbemServices = objWMIService.ConnectServer(strComputer, "root\\cimv2")
        colItems = objSWbemServices.ExecQuery("SELECT * FROM Win32_ComputerSystem")
        for objItem in colItems:
            if objItem.AdminPasswordStatus is not None:
                result["AdminPasswordStatus"] = objItem.AdminPasswordStatus
            if objItem.AutomaticResetBootOption is not None:
                result["AutomaticResetBootOption"] = objItem.AutomaticResetBootOption
            if objItem.AutomaticResetCapability is not None:
                result["AutomaticResetCapability"] = objItem.AutomaticResetCapability
            if objItem.BootOptionOnLimit is not None:
                result["BootOptionOnLimit"] = objItem.BootOptionOnLimit
            if objItem.BootOptionOnWatchDog is not None:
                result["BootOptionOnWatchDog"] = objItem.BootOptionOnWatchDog
            if objItem.BootROMSupported is not None:
                result["BootROMSupported"] = objItem.BootROMSupported
            if objItem.BootupState is not None:
                result["BootupState"] = objItem.BootupState
            if objItem.Caption is not None:
                result["Caption"] = objItem.Caption
            if objItem.ChassisBootupState is not None:
                result["ChassisBootupState"] = objItem.ChassisBootupState
            if objItem.CreationClassName is not None:
                result["CreationClassName"] = objItem.CreationClassName
            if objItem.CurrentTimeZone is not None:
                result["CurrentTimeZone"] = objItem.CurrentTimeZone
            if objItem.DaylightInEffect is not None:
                result["DaylightInEffect"] = objItem.DaylightInEffect
            if objItem.Description is not None:
                result["Description"] = objItem.Description
            if objItem.DNSHostName is not None:
                result["DNSHostName"] = objItem.DNSHostName
            if objItem.Domain is not None:
                result["Domain"] = objItem.Domain
            if objItem.DomainRole is not None:
                result["DomainRole"] = objItem.DomainRole
            if objItem.EnableDaylightSavingsTime is not None:
                result["EnableDaylightSavingsTime"] = objItem.EnableDaylightSavingsTime
            if objItem.FrontPanelResetStatus is not None:
                result["FrontPanelResetStatus"] = objItem.FrontPanelResetStatus
            if objItem.InfraredSupported is not None:
                result["InfraredSupported"] = objItem.InfraredSupported

            strList = "null"
            try:
                strList = ",".join([str(x) for x in objItem.InitialLoadInfo])
            except BaseException:
                pass
            result["InitialLoadInfo"] = strList

            if objItem.InstallDate is not None:
                result["InstallDate"] = WMIDateStringToDate(objItem.InstallDate)
            if objItem.KeyboardPasswordStatus is not None:
                result["KeyboardPasswordStatus"] = objItem.KeyboardPasswordStatus
            if objItem.LastLoadInfo is not None:
                result["LastLoadInfo"] = objItem.LastLoadInfo
            if objItem.Manufacturer is not None:
                result["Manufacturer"] = objItem.Manufacturer
            if objItem.Model is not None:
                result["Model"] = objItem.Model
            if objItem.Name is not None:
                result["Name"] = objItem.Name
            if objItem.NameFormat is not None:
                result["NameFormat"] = objItem.NameFormat
            if objItem.NetworkServerModeEnabled is not None:
                result["NetworkServerModeEnabled"] = objItem.NetworkServerModeEnabled
            if objItem.NumberOfProcessors is not None:
                result["NumberOfProcessors"] = objItem.NumberOfProcessors

            strList = "null"
            try:
                strList = ",".join([str(x) for x in objItem.OEMLogoBitmap])
            except BaseException:
                pass
            result["OEMLogoBitmap"] = strList

            strList = "null"
            try:
                strList = ",".join([str(x) for x in objItem.OEMStringArray])
            except BaseException:
                pass
            result["OEMStringArray"] = strList

            if objItem.PartOfDomain is not None:
                result["PartOfDomain"] = objItem.PartOfDomain
            if objItem.PauseAfterReset is not None:
                result["PauseAfterReset"] = objItem.PauseAfterReset

            strList = "null"
            try:
                strList = ",".join(
                    [str(x) for x in objItem.PowerManagementCapabilities]
                )
            except BaseException:
                pass
            result["PowerManagementCapabilities"] = strList

            if objItem.PowerManagementSupported is not None:
                result["PowerManagementSupported"] = objItem.PowerManagementSupported
            if objItem.PowerOnPasswordStatus is not None:
                result["PowerOnPasswordStatus"] = objItem.PowerOnPasswordStatus
            if objItem.PowerState is not None:
                result["PowerState"] = objItem.PowerState
            if objItem.PowerSupplyState is not None:
                result["PowerSupplyState"] = objItem.PowerSupplyState
            if objItem.PrimaryOwnerContact is not None:
                result["PrimaryOwnerContact"] = objItem.PrimaryOwnerContact
            if objItem.PrimaryOwnerName is not None:
                result["PrimaryOwnerName"] = objItem.PrimaryOwnerName
            if objItem.ResetCapability is not None:
                result["ResetCapability"] = objItem.ResetCapability
            if objItem.ResetCount is not None:
                result["ResetCount"] = objItem.ResetCount
            if objItem.ResetLimit is not None:
                result["ResetLimit"] = objItem.ResetLimit

            strList = "null"
            try:
                strList = ",".join([str(x) for x in objItem.Roles])
            except BaseException:
                pass
            result["Roles"] = strList

            if objItem.Status is not None:
                result["Status"] = objItem.Status

            strList = "null"
            try:
                strList = ",".join([str(x) for x in objItem.SupportContactDescription])
            except BaseException:
                pass
            result["SupportContactDescription"] = strList

            if objItem.SystemStartupDelay is not None:
                result["SystemStartupDelay"] = objItem.SystemStartupDelay

            strList = "null"
            try:
                strList = ",".join([str(x) for x in objItem.SystemStartupOptions])
            except BaseException:
                pass
            result["SystemStartupOptions"] = strList

            if objItem.SystemStartupSetting is not None:
                result["SystemStartupSetting"] = objItem.SystemStartupSetting
            if objItem.SystemType is not None:
                result["SystemType"] = objItem.SystemType
            if objItem.ThermalState is not None:
                result["ThermalState"] = objItem.ThermalState
            if objItem.TotalPhysicalMemory is not None:
                result["TotalPhysicalMemory"] = objItem.TotalPhysicalMemory
            if objItem.UserName is not None:
                result["UserName"] = objItem.UserName
            if objItem.WakeUpType is not None:
                result["WakeUpType"] = objItem.WakeUpType
            if objItem.Workgroup is not None:
                result["Workgroup"] = objItem.Workgroup
    return result


def sshdup():
    if sys.platform.startswith("linux"):
        # verify sshd up
        cmd = "ps aux | grep sshd | grep -v grep | grep -v pts"
        result = simplecommand(cmd)
        return result["code"] == 0
    elif sys.platform.startswith("darwin"):
        cmd = "launchctl list com.openssh.sshd"
        result = simplecommand(cmd)
        return result["code"] == 0
    elif sys.platform.startswith("win"):
        cmd = "TASKLIST | FINDSTR sshd"
        result = simplecommand(cmd)
        if len(result["result"]) > 0:
            return True
    return False


def restartsshd():
    if sys.platform.startswith("linux"):
        # verify sshd up
        if not sshdup():
            cmd = "systemctrl restart sshd"
            result = simplecommand(cmd)
    elif sys.platform.startswith("darwin"):
        if not sshdup():
            cmd = "launchctl restart /System/Library/LaunchDaemons/ssh.plist"
            result = simplecommand(cmd)
    elif sys.platform.startswith("win"):
        if not sshdup():
            # on cherche le nom reel du service pour sshd.
            cmd = 'sc query state= all | findstr "sshd" | findstr "SERVICE_NAME"'
            result = simplecommand(cmd)
            if len(result["result"]) > 0:
                try:
                    nameservice = result["result"][0].split()[1]
                    cmd = f'sc start "{nameservice}"'
                    result = simplecommand(cmd)
                except Exception:
                    pass


def make_tarfile(output_file_gz_bz2, source_dir, compresstype="gz"):
    """
    creation archive tar.gz or tar.bz2
    compresstype "gz" or "bz2"
    """
    try:
        with tarfile.open(output_file_gz_bz2, f"w:{compresstype}") as tar:
            tar.add(source_dir, arcname=os.path.basename(source_dir))
        return True
    except Exception as e:
        logger.error(
            "Failed to create archive %s from %s: %s", output_file_gz_bz2, source_dir, e
        )
        return False


def extract_file(imput_file__gz_bz2, to_directory=".", compresstype="gz"):
    """
    extract archive tar.gz or tar.bz2
    compresstype "gz" or "bz2"
    """
    cwd = os.getcwd()
    absolutepath = os.path.abspath(imput_file__gz_bz2)
    try:
        os.chdir(to_directory)
        with tarfile.open(absolutepath, f"r:{compresstype}") as tar:
            tar.extractall()
        return True
    except Exception as e:
        logger.error("Failed to extract archive %s: %s", imput_file__gz_bz2, e)
        return False
    finally:
        os.chdir(cwd)
    return True


def find_files(directory, pattern):
    """
    use f
    """
    for root, dirs, files in os.walk(directory):
        for basename in files:
            if fnmatch.fnmatch(basename, pattern):
                yield str(os.path.join(root, basename))


def listfile(directory, abspath=True):
    listfile = []
    for root, dirs, files in os.walk(directory):
        for basename in files:
            if abspath:
                listfile.append(os.path.join(root, basename))
            else:
                listfile.append(os.path.join(basename))
    return listfile


def md5folder(directory):
    hash = hashlib.md5()
    strmdr = []
    for root, dirs, files in os.walk(directory):
        for basename in files:
            hash.update(md5(os.path.join(root, basename)))
    return hash.hexdigest()


def _path_package():
    return os.path.join("/", "var", "lib", "pulse2", "packages")


def _path_packagequickaction():
    pathqd = os.path.join("/", "var", "lib", "pulse2", "qpackages")
    if not os.path.isdir(pathqd):
        try:
            os.makedirs(pathqd)
        except OSError as e:
            logger.error(
                "Failed to create quick deployment package folder %s: %s", pathqd, e
            )
    return pathqd


def qdeploy_generate(folder, max_size_stanza_xmpp):
    try:
        namepackage = os.path.basename(folder)
        pathaqpackage = os.path.join(_path_packagequickaction(), namepackage)
        pathxmpppackage = f"{pathaqpackage}.xmpp"

        # if dependency in package do not generate the qpackage
        with open(os.path.join(folder, "xmppdeploy.json")) as json_data:
            data_dict = json.load(json_data)
        if len(data_dict["info"]["Dependency"]) > 0:
            logger.debug(
                "Package %s has dependencies, no quick deployment package", namepackage
            )
            try:
                if "qpackages" in pathaqpackage:
                    simplecommand(f"rm {pathaqpackage}.*")
            except Exception:
                pass
            return 3

        if (
            os.path.exists(pathxmpppackage)
            and int(time.time() - os.stat(pathxmpppackage).st_mtime) < 600
        ):
            logger.debug(
                "Quick deployment package of %s is recent, kept as is", namepackage
            )
            simplecommand(f"touch -c {pathxmpppackage}")
            return 2
        else:
            try:
                if "qpackages" in pathaqpackage:
                    simplecommand(f"rm {pathaqpackage}.*")
            except Exception:
                pass

        result = simplecommand(f"du -b {folder}")
        taillebytefolder = int(result["result"][0].split()[0])
        if taillebytefolder > max_size_stanza_xmpp:
            logger.debug(
                "Package %s is too large for quick deployment (%s bytes, max_size_stanza_xmpp is %s)",
                namepackage,
                taillebytefolder,
                max_size_stanza_xmpp,
            )
            try:
                if "qpackages" in pathaqpackage:
                    simplecommand(f"rm {pathaqpackage}.*")
            except Exception:
                pass
            return 6
            # creation d'un targetos
        calculemd5 = md5folder(pathaqpackage)

        if os.path.exists(f"{pathaqpackage}.md5"):
            content = file_get_contents(f"{pathaqpackage}.md5")
            if content == calculemd5:
                # pas de modifications du package
                # creation only si if fille missing
                create_msg_xmpp_quick_deploy(folder, create=False)
                return 1
        file_put_contents(f"{pathaqpackage}.md5", calculemd5)
        create_msg_xmpp_quick_deploy(folder, create=True)
        return 0
    except Exception:
        logger.exception("Failed to generate the quick deployment package of %s", folder)
        try:
            if "qpackages" in pathaqpackage:
                simplecommand(f"rm {pathaqpackage}.*")
        except Exception:
            pass
        return 100


def get_message_xmpp_quick_deploy(folder, sessionid):
    # read le fichier
    namepackage = os.path.basename(folder)
    pathaqpackage = os.path.join(_path_packagequickaction(), namepackage)
    with open(f"{pathaqpackage}.xmpp", "r") as f:
        data = f.read()
    return data.replace("@-TEMPLSESSQUICKDEPLOY@", sessionid, 1)


def get_template_message_xmpp_quick_deploy(folder):
    # read le fichier
    namepackage = os.path.basename(folder)
    pathaqpackage = os.path.join(_path_packagequickaction(), namepackage)
    with open(f"{pathaqpackage}.xmpp", "r") as f:
        data = f.read()
    return data


def get_xmpp_message_with_sessionid(template_message, sessionid):
    # read le fichier
    return template_message.replace("@-TEMPLSESSQUICKDEPLOY@", sessionid, 1)


def create_msg_xmpp_quick_deploy(folder, create=False):
    namepackage = os.path.basename(folder)
    pathaqpackage = os.path.join(_path_packagequickaction(), namepackage)
    # create compress file folder
    if not os.path.exists(f"{pathaqpackage}.xmpp") or create:
        make_tarfile(f"{pathaqpackage}.gz", folder, compresstype="gz")
        with open(f"{pathaqpackage}.gz", "rb") as f:
            dataraw = base64.b64encode(f.read())
        msgxmpptemplate = """{"sessionid": "@-TEMPLSESSQUICKDEPLOY@",
                              "action": "qdeploy",
                              "data": {"nbpart": 1,
                                       "part": 1,
                                       "namepackage": "%s",
                                       "filebase64": "%s"}}""" % (
            namepackage,
            dataraw,
        )
        try:
            logger.debug("Writing quick deployment package %s.xmpp", pathaqpackage)
            with open(f"{pathaqpackage}.xmpp", "w") as f:
                f.write(msgxmpptemplate)
            # The compressed file is useless
            if os.path.exists(f"{pathaqpackage}.gz"):
                os.remove(f"{pathaqpackage}.gz")
        except Exception:
            logger.exception(
                "Failed to write quick deployment package %s.xmpp", pathaqpackage
            )


def pulseuser_useraccount_mustexist(username="pulseuser"):
    """
    This function checks if the a given user exists.
    Args:
        username: This is the username we need to check ( default is pulseuser )

    Returns:
        It returns True if the account has been correctly created or if the
        account already exists, it return False otherwise.
    """
    Config = ConfigParser()
    namefileconfig = conffilename("machine")
    Config.read(namefileconfig)

    if sys.platform.startswith("linux"):
        try:
            uid = pwd.getpwnam(username).pw_uid
            gid = grp.getgrnam(username).gr_gid
            msg = f"{username} user account already exists. Nothing to do."
            return True, msg
        except Exception:
            adduser_cmd = (
                "adduser --system --quiet --group "
                "--home /var/lib/pulse2 --shell /bin/rbash "
                "--disabled-password %s" % username
            )
    elif sys.platform.startswith("win"):
        try:
            win32net.NetUserGetInfo("", username, 0)
            if Config.has_option("type", "sshuser_isadmin") and Config.getboolean(
                "type", "sshuser_isadmin"
            ):
                adminsgrpsid = win32security.ConvertStringSidToSid("S-1-5-32-544")
                adminsgroup = win32security.LookupAccountSid("", adminsgrpsid)[0]
                simplecommand(
                    encode_strconsole(f'net localgroup {adminsgroup} "{username}" /ADD')
                )
            # User exists
            msg = f"{username} user account already exists. Nothing to do."
            return True, msg
        except Exception:
            passwdchars = f"{string.hexdigits}-$#,_"
            userpassword = "".join(random.sample(list(passwdchars), 14))
            adduser_cmd = (
                'net user "%s" "%s" /ADD /COMMENT:"Pulse '
                'user with admin rights on the system"' % (username, userpassword)
            )
    elif sys.platform.startswith("darwin"):
        try:
            uid = pwd.getpwnam(username).pw_uid
            gid = pwd.getpwnam(username).pw_gid
            msg = f"{username} user account already exists. Nothing to do."
            return True, msg
        except Exception:
            passwdchars = f"{string.hexdigits}-$#,_"
            userpassword = "".join(random.sample(list(passwdchars), 14))
            adduser_cmd = (
                "dscl . -create /Users/%s "
                "UserShell /bin/bash && "
                "dscl . -passwd /Users/%s %s" % (username, username, userpassword)
            )
    # Create the account
    result = simplecommand(encode_strconsole(adduser_cmd))
    if result["code"] == 0:
        msg = f"Creation of {username} user account successful: {result}"
        # Other operations specific to Windows
        if sys.platform.startswith("win"):
            # Désactiver l'expiration du mot de passe avec `net user`
            result = simplecommand(
                encode_strconsole('net user "%s" /passwordchg:no' % username)
            )
            if result["code"] != 0:
                msg = f"Error setting {username} user account to not expire: {result}"
                return False, msg

            # Masquer le compte dans l'écran de connexion
            result = simplecommand(
                encode_strconsole(
                    'REG ADD "HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\SpecialAccounts\\UserList" /v "%s" /t REG_DWORD /d 0 /f'
                    % username
                )
            )
            if result["code"] != 0:
                msg = f"Error hiding {username} account: {result}"
                return False, msg

            # Masquer le dossier utilisateur dans l'explorateur
            user_home = getHomedrive()
            hide_from_explorer = simplecommand(
                encode_strconsole("attrib +h %s" % user_home)
            )
            if hide_from_explorer["code"] != 0:
                msg = "Error hiding %s account: %s" % (username, hide_from_explorer)
                return False, msg
        return True, msg
    else:
        msg = f"Creation of {username} user account failed: {result}"
        return False, msg


def pulseuser_profile_mustexist(username="pulseuser"):
    """
    This function checks if the a given profile exists.
    Args:
        username: This is the username we need to check ( default is pulseuser )

    Returns:
        It returns True if the profile has been correctly created or if the
        profile already exists, it return False otherwise.
    """
    if sys.platform.startswith("win"):
        # We define the sid
        usersid = get_user_sid(username)

        regquery = (
            'REG QUERY "HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\%s.bak" /v "ProfileImagePath" /s'
            % usersid
        )
        resultquery = simplecommand(encode_strconsole(regquery))
        if resultquery["code"] == 0:
            # There a .bak entry, we need to remove the it
            regdel = (
                'REG DELETE "HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\%s.bak" /f'
                % usersid
            )
            resultdel = simplecommand(encode_strconsole(regdel))
            if resultdel["code"] == 0:
                logging.getLogger().debug(
                    "Backup profile entry of %s removed from the registry", username
                )
            else:
                logging.getLogger().error(
                    "Failed to remove the backup profile entry of %s from the registry",
                    username,
                )

        userenvdll = ctypes.WinDLL("userenv.dll")
        # Define profile path that is needed
        defined_profilepath = getHomedrive()
        # Get user profile as created on the machine
        profile_location = os.path.normpath(get_user_profile(username)).strip().lower()
        if not profile_location or profile_location != defined_profilepath:
            delete_profile(username)
            ptr_profilepath = ctypes.create_unicode_buffer(260)
            userenvdll.CreateProfile(
                LPCWSTR(usersid), LPCWSTR(username), ptr_profilepath, 240
            )
            if (
                os.path.normpath(ptr_profilepath.value).strip().lower()
                == defined_profilepath
            ):
                msg = f"{username} profile created successfully at {ptr_profilepath.value}"
                return True, msg
            else:
                msg = f"Error creating {username} profile at {ptr_profilepath.value}"
                return False, msg
        else:
            msg = f"{username} profile already exists at {profile_location}. Nothing to do."
            return True, msg
    elif sys.platform.startswith("linux"):
        try:
            uid = pwd.getpwnam(username).pw_uid
            gid = grp.getgrnam(username).gr_gid
            homedir = os.path.expanduser(f"~{username}")
        except Exception:
            msg = f"Error getting information for creating home folder for user {username}"
            return False, msg
        if not os.path.isdir(homedir):
            os.makedirs(homedir, 0o751)
        os.chmod(homedir, 0o751)
        os.chown(homedir, uid, gid)
        packagedir = os.path.join(homedir, "packages")
        if not os.path.isdir(packagedir):
            os.makedirs(packagedir, 0o764)
        gidroot = grp.getgrnam("root").gr_gid
        os.chmod(packagedir, 0o764)
        os.chown(packagedir, uid, gidroot)
        msg = f"{username} profile created successfully at {homedir}"
        return True, msg
    elif sys.platform.startswith("darwin"):
        try:
            uid = pwd.getpwnam(username).pw_uid
            gid = pwd.getpwnam(username).pw_gid
            homedir = os.path.expanduser(f"~{username}")
        except Exception:
            msg = f"Error getting information for creating home folder for user {username}"
            return False, msg
        if not os.path.isdir(homedir):
            os.makedirs(homedir, 0o751)
        os.chmod(homedir, 0o751)
        os.chown(homedir, uid, gid)
        packagedir = os.path.join(homedir, "packages")
        if not os.path.isdir(packagedir):
            os.makedirs(packagedir, 0o764)
        gidroot = grp.getgrnam("wheel").gr_gid
        os.chmod(packagedir, 0o764)
        os.chown(packagedir, uid, gidroot)
        msg = f"{username} profile created successfully at {homedir}"
        return True, msg


def get_user_profile(username="pulseuser"):
    usersid = get_user_sid(username)
    if not usersid:
        return ""
    check_profile_cmd = (
        'powershell "Get-ItemProperty '
        "-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\*' "
        "| Where-Object { $_.PSChildName -eq '%s' } "
        '| Select -ExpandProperty ProfileImagePath"' % usersid
    )
    result = simplecommand(encode_strconsole(check_profile_cmd))
    return result["result"][0] if result["code"] == 0 and result["result"] else ""


def get_user_sid(username="pulseuser"):
    try:
        return win32security.ConvertSidToStringSid(
            win32security.LookupAccountName(None, username)[0]
        )
    except Exception:
        return False


def get_profile_path_from_registry(sid):
    """
    Retourne le chemin réel du profil utilisateur depuis le registre Windows.

    Cas gérés :
      - Profil standard (SID)
      - Profil temporaire (SID.bak)
      - Absence de profil (retourne None)
      - Expansion des variables (%SystemDrive%)

    :param sid: SID de l'utilisateur
    :return: Chemin absolu du profil (str) ou None
    """
    if not sid:
        return None

    # La "source de vérité" pour les profils Windows
    profilelist_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"

    # On teste d'abord le SID standard, puis le SID.bak
    for sid_key in (sid, sid + ".bak"):
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                f"{profilelist_key}\\{sid_key}",
            ) as key:
                path, _ = winreg.QueryValueEx(key, "ProfileImagePath")
                if not path:
                    continue

                # Expansion de variables d'environnement (%SystemDrive%, etc.)
                path = os.path.expandvars(path)

                return path

        except FileNotFoundError:
            continue
        except OSError:
            continue

    # Aucun profil trouvé
    return None


def delete_profile(username="pulseuser"):
    """
    Supprime complètement un profil Windows quel que soit son emplacement
    (C:\\Users, D:\\Users, etc.).

    - Utilise ProfileImagePath comme source de vérité
    - Supprime profils indexés (.DOMAIN, .000, etc.)
    - Supprime profils temporaires (.bak)
    - Nettoie registre + disque
    """

    if not sys.platform.startswith("win"):
        return True

    usersid = get_user_sid(username)
    profile_paths = set()

    # ------------------------------------------------------------
    # 1) Récupération du chemin réel du profil (registre)
    # ------------------------------------------------------------
    if usersid:
        path = get_profile_path_from_registry(usersid)
        if path:
            profile_paths.add(path)

    # ------------------------------------------------------------
    # 2) Détection profils indexés au même emplacement
    #    Ex: D:\Users\user.DOMAIN
    # ------------------------------------------------------------
    for base_path in list(profile_paths):
        parent = os.path.dirname(base_path)
        base = os.path.basename(base_path).lower()

        if not os.path.isdir(parent):
            continue

        for folder in os.listdir(parent):
            if folder.lower().startswith(base + "."):
                profile_paths.add(os.path.join(parent, folder))

    # ------------------------------------------------------------
    # 3) Fallback si aucun profil trouvé (ancien code)
    # ------------------------------------------------------------
    if not profile_paths:
        fallback = getHomedrive(username)
        if fallback:
            profile_paths.add(fallback)

    # ------------------------------------------------------------
    # 4) Suppression des dossiers profils
    # ------------------------------------------------------------
    for path in profile_paths:
        try:
            delete_folder_cmd = f'rd /s /q "{path}"'
            result = simplecommand(encode_strconsole(delete_folder_cmd))

            if result["code"] == 0:
                logger.debug("Profile folder %s deleted", path)
            else:
                logger.error(
                    "Failed to delete profile folder %s (code %s)", path, result["code"]
                )
        except Exception as e:
            logger.error("Failed to delete profile folder %s: %s", path, e)

    # ------------------------------------------------------------
    # 5) Suppression via l'API Windows (registre + cache)
    # ------------------------------------------------------------
    try:
        if usersid:
            userenvdll = ctypes.WinDLL("userenv.dll")
            res = userenvdll.DeleteProfileA(LPCSTR(usersid), None, None)

            if res == 1:
                logger.debug("Windows profile of %s deleted", username)
            else:
                logger.error(
                    "Failed to delete the Windows profile of %s, DeleteProfile returned %s",
                    username,
                    res,
                )
    except Exception as e:
        logger.error("Failed to delete the Windows profile of %s: %s", username, e)

    return True


def create_idrsa_on_client(username="pulseuser", key=""):
    """
    Used on client machine for connecting to relay server
    """
    if sys.platform.startswith("win"):
        id_rsa_path = os.path.join(getHomedrive(), ".ssh", "id_rsa")
        delete_keyfile_cmd = f'del /f /q "{id_rsa_path}" '
        simplecommand(encode_strconsole(delete_keyfile_cmd))
    else:
        if sys.platform.startswith("darwin"):
            username = "medullauser"
        id_rsa_path = os.path.join(os.path.expanduser(f"~{username}"), ".ssh", "id_rsa")
        if os.path.isfile(id_rsa_path):
            os.remove(id_rsa_path)
    if not os.path.isdir(os.path.dirname(id_rsa_path)):
        os.makedirs(os.path.dirname(id_rsa_path), 0o700)
    file_put_contents(id_rsa_path, key)
    if not os.path.isfile(id_rsa_path):
        msg = f"Error: file_put_contents failed to create {id_rsa_path}"
        logger.error("Failed to write SSH private key file %s", id_rsa_path)
        return False, msg
    result, logs = apply_perms_sshkey(id_rsa_path, True)
    if result is False:
        return False, logs
    msg = f"Key {id_rsa_path} successfully created"
    logger.debug("SSH private key file %s created", id_rsa_path)
    return True, msg


def apply_perms_sshkey(path, private=True):
    """
    Apply permissions on ssh key.
    If private = True, the permissions are based on the user that is executing Medulla Agent
    If private = False, the permissions are based on pulseuser
    """
    if not os.path.isfile(path):
        msg = f"Error: File {path} does not exist"
        return False, msg
    if sys.platform.startswith("win"):
        username = win32api.GetUserName().lower() if private is True else "pulseuser"
        try:
            sd = win32security.GetFileSecurity(
                path, win32security.DACL_SECURITY_INFORMATION
            )
            dacl = win32security.ACL()
            user, domain, type = win32security.LookupAccountName("", username)
            dacl.AddAccessAllowedAce(
                win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS, user
            )
            sd.SetSecurityDescriptorDacl(1, dacl, 0)
            win32security.SetFileSecurity(
                path, win32security.DACL_SECURITY_INFORMATION, sd
            )
            if private is False:
                user, domain, type = win32security.LookupAccountName("", "system")
                dacl.AddAccessAllowedAce(
                    win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS, user
                )
                sd.SetSecurityDescriptorDacl(1, dacl, 0)
                win32security.SetFileSecurity(
                    path, win32security.DACL_SECURITY_INFORMATION, sd
                )
        except Exception as e:
            msg = f"Error setting permissions on {path} for user {user}: {e!s}"
            return False, msg
    else:
        # The owner must be pulseuser (medullauser on macOS)
        username = "medullauser" if sys.platform.startswith("darwin") else "pulseuser"
        uid = pwd.getpwnam(username).pw_uid
        if sys.platform.startswith("darwin"):
            gid = pwd.getpwnam(username).pw_gid
        else:
            gid = grp.getgrnam(username).gr_gid

        try:
            os.chown(os.path.dirname(path), uid, gid)
            os.chown(path, uid, gid)
            os.chmod(os.path.dirname(path), 0o700)
            os.chmod(path, 0o600)
        except Exception as e:
            msg = f"Error setting permissions on {path} for user {pwd.getpwuid(uid).pw_name}: {e!s}"
            return False, msg

    if sys.platform.startswith("win"):
        list_perms_cmd = (
            'powershell "(get-acl %s).access '
            '| ft IdentityReference,FileSystemRights,AccessControlType"' % path
        )
    elif sys.platform.startswith("linux"):
        list_perms_cmd = f"getfacl {path}"
    elif sys.platform.startswith("darwin"):
        list_perms_cmd = f"ls -e -l {path}"
    result = simplecommand(encode_strconsole(list_perms_cmd))
    logger.debug("Permissions set on %s:\n%s", path, "".join(result["result"]))
    msg = f"Success applying permissions to file {path}"
    return True, msg


def add_key_to_authorizedkeys_on_client(username="pulseuser", key=""):
    """
    Used on client machine for allowing connections from relay server

    Args:
        username: username where the key is copied to
        key:      the ssh key copied in the authorized_keys file

    Returns:
        message sent telling if the key have been well copied or not.
    """
    if sys.platform.startswith("win"):
        authorized_keys_path = os.path.join(getHomedrive(), ".ssh", "authorized_keys")
    else:
        authorized_keys_path = os.path.join(
            os.path.expanduser(f"~{username}"), ".ssh", "authorized_keys"
        )

    # Create directory if it doesn't exist
    if not os.path.isdir(os.path.dirname(authorized_keys_path)):
        os.makedirs(os.path.dirname(authorized_keys_path), 0o700)

    # Read existing authorized_keys content
    authorized_keys_content = ""
    if os.path.isfile(authorized_keys_path):
        authorized_keys_content = file_get_contents(authorized_keys_path)

    # Check if the key is already present
    if key.strip(" \t\n\r") in authorized_keys_content:
        logger.debug("SSH key is already present in %s", authorized_keys_path)
        msg = f"Key already present in {authorized_keys_path}"
        return True, msg

    # Append the key to authorized_keys file
    logger.debug("Adding the SSH key to %s", authorized_keys_path)
    file_put_contents_w_a(authorized_keys_path, "\n" + key, "a")

    # Check if key is now present
    authorized_keys_content = file_get_contents(authorized_keys_path)
    if key.strip(" \t\n\r") in authorized_keys_content:
        msg = f"Key successfully present in {authorized_keys_path}"
        result, logs = apply_perms_sshkey(authorized_keys_path, False)
        return (False, logs) if result is False else (True, msg)

    # Function didn't return earlier, meaning the key is not present
    msg = "An error occurred while adding the public key to the authorized_keys file. The id_rsa.pub key is missing"
    return False, msg


def reversessh_useraccount_mustexist_on_relay(username="reversessh"):
    try:
        uid = pwd.getpwnam(username).pw_uid
        msg = f"{username} user account already exists. Nothing to do."
        return True, msg
    except Exception:
        adduser_cmd = (
            "adduser --system --quiet --group "
            "--home /var/lib/pulse2/clients/reversessh "
            "--shell /usr/sbin/nologin --disabled-password %s" % username
        )
    result = simplecommand(encode_strconsole(adduser_cmd))
    if result["code"] == 0:
        msg = f"Creation of {username} user account successful: {result}"
        return True, msg
    else:
        msg = f"Creation of {username} user account failed: {result}"
        return False, msg


def reversessh_keys_mustexist_on_relay(username="reversessh"):
    try:
        uid = pwd.getpwnam(username).pw_uid
        homedir = os.path.expanduser(f"~{username}")
    except Exception:
        msg = f"Error getting information for creating home folder for user {username}"
        return False, msg
    if not os.path.isdir(homedir):
        os.makedirs(homedir, 0o751)
    os.chmod(homedir, 0o751)
    os.chown(homedir, uid, -1)
    # Check keys
    id_rsa_key_path = os.path.join(os.path.expanduser(f"~{username}"), ".ssh", "id_rsa")
    public_key_path = os.path.join(
        os.path.expanduser(f"~{username}"), ".ssh", "id_rsa.pub"
    )
    keycheck_cmd = f"ssh-keygen -y -f {id_rsa_key_path} > {public_key_path}"
    result = simplecommand(encode_strconsole(keycheck_cmd))
    if result["code"] != 0:
        logger.debug("Generating SSH key pair %s", id_rsa_key_path)
        if not os.path.isdir(os.path.dirname(id_rsa_key_path)):
            os.makedirs(os.path.dirname(id_rsa_key_path), 0o700)
        keygen_cmd = f'ssh-keygen -q -N "" -b 2048 -t rsa -f {id_rsa_key_path}'
        result = simplecommand(encode_strconsole(keygen_cmd))
    authorized_keys_path = os.path.join(
        os.path.expanduser(f"~{username}"), ".ssh", "authorized_keys"
    )
    addtoauth_cmd = f'grep -qxF "$(ssh-keygen -y -f {id_rsa_key_path})" {authorized_keys_path} || ssh-keygen -y -f {id_rsa_key_path} >> {authorized_keys_path}'
    simplecommand(encode_strconsole(addtoauth_cmd))
    os.chmod(os.path.dirname(id_rsa_key_path), 0o700)
    os.chown(os.path.dirname(id_rsa_key_path), uid, -1)
    os.chmod(id_rsa_key_path, 0o600)
    os.chown(id_rsa_key_path, uid, -1)
    os.chmod(public_key_path, 0o644)
    os.chown(public_key_path, uid, -1)
    os.chmod(authorized_keys_path, 0o600)
    os.chown(authorized_keys_path, uid, -1)
    return True, "Keys permissions applied on relay"


def get_relayserver_pubkey(username="root"):
    """
    returns relayserver s root public key
    """
    public_key_path = os.path.join(
        os.path.expanduser(f"~{username}"), ".ssh", "id_rsa.pub"
    )
    return file_get_contents(public_key_path)


def get_relayserver_reversessh_idrsa(username="reversessh"):
    """
    returns relayserver s reversessh private key
    """
    idrsa_key_path = os.path.join(os.path.expanduser(f"~{username}"), ".ssh", "id_rsa")
    return file_get_contents(idrsa_key_path)


class geolocalisation_agent:
    def __init__(
        self,
        typeuser="public",
        geolocalisation=False,
        ip_public=None,
        strlistgeoserveur="",
    ):
        self.determination = False
        self.geolocalisation = geolocalisation
        self.ip_public = ip_public
        self.typeuser = typeuser
        self.filegeolocalisation = os.path.join(
            Setdirectorytempinfo(), "filegeolocalisation"
        )
        self.listgeoserver = [
            f"http://{x}/json"
            for x in re.split(
                r"[;,\[\(\]\)\{\}\:\=\+\*\\\?\/\#\+\&\$\|\s]", strlistgeoserveur
            )
            if x.strip() != ""
        ]
        self.localisation = None
        self.getgeolocalisation()
        if self.localisation is None:
            self.localisation = self.getdatafilegeolocalisation()

    def getgeolocalisationobject(self):
        """
        This function is used to return the localisation file.

        Returns:
            It return the localisation file if it exists, None otherwise
        """
        return {} if self.localisation is None else self.localisation

    def getdatafilegeolocalisation(self):
        """
        This function read the geolocalisation file if it exists
        """
        if self.geoinfoexist():
            try:
                with open(self.filegeolocalisation) as json_data:
                    self.localisation = json.load(json_data)
                self.determination = False
                return self.localisation
            except Exception:
                pass
        return None

    def setdatafilegeolocalisation(self):
        """
        This function write the geolocalisation file as a JSON file
        """
        if self.localisation is not None:
            try:
                with open(self.filegeolocalisation, "w") as json_data:
                    json.dump(self.localisation, json_data, indent=4)
                self.determination = True
            except Exception:
                pass

    def geoinfoexist(self):
        """
        This function tests if the geolocalisation file exists

        Returns:
            It returns True if the file exists, False otherwise
        """
        return bool(os.path.exists(self.filegeolocalisation))

    def getgeolocalisation(self):
        """
        This function permit to retrieve geolocalisation informations

        Returns:
            It returns geolocalisation informations if they exists
        """
        if self.typeuser in ["public", "nomade", "both"]:
            # We search for geolocalisation informations each time
            self.localisation = geolocalisation_agent.searchgeolocalisation(
                self.listgeoserver
            )
            self.determination = True
            self.setdatafilegeolocalisation()
        else:
            if self.localisation is not None:
                return self.localisation

            if (
                self.geolocalisation
                and self.geoinfoexist()
                or not self.geolocalisation
                and self.geoinfoexist()
            ):
                self.getdatafilegeolocalisation()
                self.determination = False
            elif self.geolocalisation and not self.geoinfoexist():
                self.localisation = geolocalisation_agent.searchgeolocalisation(
                    self.listgeoserver
                )
                self.setdatafilegeolocalisation()
                self.determination = True
            else:
                return None

        return self.localisation

    def get_ip_public(self):
        """
        This function is used to determine the public IP

        Returns:
            It returns the public IP
        """
        if self.geolocalisation:
            if self.localisation is None:
                self.getgeolocalisation()

            if self.localisation is None or not is_valid_ipv4(self.localisation["ip"]):
                return None
            if not self.determination:
                logger.debug("Public IP address taken from the saved geolocation file")
            self.ip_public = self.localisation["ip"]
            return self.localisation["ip"]
        else:
            if self.localisation is not None:
                return self.localisation["ip"]
            if self.geoinfoexist():
                localisationData = self.getdatafilegeolocalisation()
                if self.localisation is not None:
                    return self.localisation["ip"]
        return self.ip_public

    @staticmethod
    def call_simple_page(url, timeout=20):
        """
        This function makes a GET request to the given URL and returns the JSON response.

        Args:
            url (str): The URL to make the GET request to.
            timeout (int): The timeout value for the request.

        Returns:
            dict: The JSON response if the request is successful and contains 'longitude', None otherwise.
        """
        try:
            r = requests.get(url, timeout=timeout)
            if r.status_code > 299:
                logger.warning(
                    "Geolocation server %s answered with HTTP code %s",
                    url,
                    r.status_code,
                )
                return None
            result = r.json()
            return None if "longitude" not in result else result
        except Timeout:
            logger.warning(
                "Geolocation server %s did not answer within %s s", url, timeout
            )
            return None
        except BaseException as e:
            logger.warning("Request to geolocation server %s failed: %s", url, e)
            return None

    @staticmethod
    def call_simple_page_urllib(url):
        try:
            result = urllib2.urlopen(url, timeout=5)
            objip = json.loads(result)
            if result.getcode() != 200:
                raise
            return objip
        except BaseException:
            return None

    @staticmethod
    def searchgeolocalisation(http_url_list_geo_server):
        """
        return objet
        """
        serveur = ""
        objip = None
        for url in http_url_list_geo_server:
            serveur = url
            try:
                objip = geolocalisation_agent.call_simple_page(url)
                if objip is not None:
                    break
            except BaseException:
                pass
        if objip is not None and logger.isEnabledFor(logging.DEBUG):
            logger.debug(
                "Geolocation answered by %s:\n%s",
                serveur,
                json.dumps(objip, indent=4, sort_keys=True),
            )
        return objip


# Agent used by downloadfile in "ssh" mode (set at agent startup).
_DOWNLOAD_AGENT = None
_SSH_DOWNLOAD_NAME = re.compile(r"^[A-Za-z0-9._+-]+(/[A-Za-z0-9._+-]+)*$")


def register_download_agent(xmppobject):
    """Register the agent whose configuration selects the download method."""
    global _DOWNLOAD_AGENT
    _DOWNLOAD_AGENT = xmppobject


def sha256_of_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fileobj:
        for block in iter(lambda: fileobj.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


# Several update plugins may start their download at the same time: the
# reversessh key is checked and fetched by one of them only.
_SSH_DOWNLOAD_KEY_LOCK = threading.Lock()
# Transient tunnel failures are retried after these delays (seconds).
_SSH_DOWNLOAD_RETRY_DELAYS = (2, 5)


def _ssh_download_user():
    return "medullauser" if sys.platform.startswith("darwin") else "pulseuser"


def _ssh_download_key():
    """Private key of the reversessh account, where create_idrsa_on_client writes it."""
    if sys.platform.startswith("win"):
        try:
            win32net.NetUserGetInfo("", "pulseuser", 0)
            return os.path.join(getHomedrive(), ".ssh", "id_rsa")
        except Exception:
            return os.path.join(medullaPath(), ".ssh", "id_rsa")
    return os.path.join(
        os.path.expanduser("~%s" % _ssh_download_user()), ".ssh", "id_rsa"
    )


def _ensure_ssh_download_key(agent):
    """Make sure the reversessh private key is on the endpoint.

    The relay only pushes this key with a deployment or a remote control
    session, so a freshly installed endpoint does not have it yet: ask the
    relay for it over XMPP (get_id_rsa) and install it like a deployment does.
    Returns (True, path) or (False, error message).
    """
    with _SSH_DOWNLOAD_KEY_LOCK:
        key = _ssh_download_key()
        if os.path.isfile(key) and os.path.getsize(key) > 0:
            return True, key
        username = _ssh_download_user()
        try:
            if sys.platform.startswith("win"):
                pulseuser_useraccount_mustexist(username)
                pulseuser_profile_mustexist(username)
            answer = agent.iqsendpulse(
                str(agent.agentcommand),
                {"action": "get_id_rsa", "data": {}},
                agent.config.downloadsshtimeout,
            )
            if not isinstance(answer, dict):
                answer = json.loads(answer)
            private_key = str(answer.get("private_key_ars", ""))
        except Exception as e:
            return False, f"No reversessh key from relay: {e}"
        if "PRIVATE KEY" not in private_key:
            return False, "No reversessh key from relay"
        result, msg = create_idrsa_on_client(username, private_key)
        if not result:
            return False, f"reversessh key not installed: {msg}"
        key = _ssh_download_key()
        logging.getLogger().info("reversessh key installed in %s for SSH downloads", key)
        return True, key


def _open_loopback(url, timeout):
    """Open an url of the local tunnel entry, never through a proxy."""
    opener = urllib2.build_opener(urllib2.ProxyHandler({}))
    return opener.open(url, None, timeout)


class downloadfile:
    def __init__(self, url, urllocalfile=None):
        """
        Instanciate a downloadfile object.

        Params:
            - url string of the download url
            - urllocalfile string of the dest (i.e.: /tmp/my_file.zip).
                If urllocalfile is None the file is downloaded in the current dir.
        """

        self.url = url
        self.urllocalfile = urllocalfile

    def code_return_html(self, code):
        """
        This function allow to provide userfriendly return messages
        Args:
            code: The return code provided by urllib2

        Returns:
            It returns a userfriendly return message based on the code provided by
            urllib2.
        """
        msghtml = f"error html code {code}"
        if code == 200:
            msghtml = f"[{code} succes]"
        if code == 301:
            msghtml = f"[{code} Moved Permanently]"
        if code == 302:
            msghtml = f"[{code} Moved temporarily]"
        if code == 400:
            msghtml = f"[{code} Bad Request]"
        if code == 401:
            msghtml = f"[{code} Unauthorized]"
        elif code == 403:
            msghtml = f"[{code} Forbidden]"
        elif code == 404:
            msghtml = f"[{code} Not Found]"
        elif code == 408:
            msghtml = f"[{code} Request Timeout]"
        elif code == 500:
            msghtml = f"[{code} Internal Server Error]"
        elif code == 503:
            msghtml = f"[{code} Service Unavailable]"
        elif code == 504:
            msghtml = f"[{code} Gateway Timeout]"
        return msghtml

    def downloadurl(self):
        """
        Download the url specified during instanciation.
        Returns:
            bool success, string return code
        """
        ssh_source = self._ssh_source()
        if ssh_source:
            return self.downloadssh(*ssh_source)
        try:
            f = urllib2.urlopen(self.url)
            if self.urllocalfile is None:
                with open(os.path.basename(self.url), "wb") as local_file:
                    local_file.write(f.read())
            else:
                with open(self.urllocalfile, "wb") as local_file:
                    local_file.write(f.read())
            return True, "Download successful"
        except urllib2.HTTPError as e:
            return (
                False,
                f"HTTP Error {self.code_return_html(e.code)} while downloading {self.url}: {e.reason}",
            )
        except urllib2.URLError as e:
            return False, f"URL Error on {self.url}: {e.reason}"
        except OSError as e:
            return (
                False,
                f"I/O error {e.errno} on file {self.urllocalfile}: {e.strerror}",
            )
        except (
            BaseException
        ):  # handle other exceptions such as attribute errors skipcq: FLK-E722
            # return False, "Unexpected error: %s", sys.exc_info()[0]
            return False, f"Unexpected error: {sys.exc_info()[0]}"

    def _ssh_source(self):
        """(agent, relative path) when this url must be fetched over SSH.

        Only urls of the agent's update server are concerned, and only when
        [updateagent] downloadmethod = ssh.
        """
        agent = _DOWNLOAD_AGENT
        config = getattr(agent, "config", None)
        if getattr(config, "downloadmethod", "http") != "ssh":
            return None
        base = config.update_server.rstrip("/") + "/downloads/"
        if not self.url.startswith(base):
            return None
        return agent, self.url[len(base):]

    def _ssh_fetch(self, config, relpath, localfile, key):
        """One tunnel + HTTP fetch attempt. Returns (ok, message)."""
        if sys.platform.startswith("win"):
            windir = os.environ.get("SystemRoot", "C:\\Windows")
            candidates = [
                os.path.join(
                    os.environ.get("ProgramFiles", "C:\\Program Files"),
                    "OpenSSH", "ssh.exe",
                ),
                os.path.join(windir, "System32", "OpenSSH", "ssh.exe"),
                os.path.join(windir, "Sysnative", "OpenSSH", "ssh.exe"),
            ]
            ssh = next((c for c in candidates if os.path.isfile(c)), candidates[0])
            nullfile = "NUL"
        else:
            ssh = "ssh"
            nullfile = "/dev/null"
        # Free local port for the tunnel entry.
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        localport = sock.getsockname()[1]
        sock.close()

        host = urllib.parse.urlparse(config.update_server).hostname
        forward = "127.0.0.1:%d:%s:%d" % (
            localport,
            config.downloadsshloopbackhost,
            config.downloadsshloopbackport,
        )
        cmd = [
            ssh, "-N", "-T", "-L", forward,
            "-p", str(config.downloadsshport),
            "-o", "IdentityFile=%s" % key,
            "-o", "IdentitiesOnly=yes",
            "-o", "UserKnownHostsFile=%s" % nullfile,
            "-o", "StrictHostKeyChecking=no",
            "-o", "LogLevel=ERROR",
            "-o", "BatchMode=yes",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "ConnectTimeout=20",
            "%s@%s" % (config.downloadsshuser, host),
        ]
        tunnel = None
        try:
            tunnel = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            # Wait for the tunnel to accept connections (max ~25 s).
            deadline = time.time() + 25
            ready = False
            while time.time() < deadline:
                if tunnel.poll() is not None:
                    err = tunnel.stderr.read().decode("utf-8", "replace").strip()
                    err = " | ".join(line for line in err.splitlines() if line.strip())
                    return False, "SSH tunnel for %s failed: %s" % (relpath, err)
                c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                c.settimeout(1)
                try:
                    c.connect(("127.0.0.1", localport))
                    c.close()
                    ready = True
                    break
                except OSError:
                    c.close()
                    time.sleep(0.3)
            if not ready:
                return False, "SSH tunnel for %s not ready in time" % relpath

            # HTTP fetch through the tunnel (the relay's own downloads service).
            url = "http://127.0.0.1:%d/downloads/%s" % (localport, relpath)
            try:
                resp = _open_loopback(url, config.downloadsshtimeout)
                with open(localfile, "wb") as out:
                    while True:
                        chunk = resp.read(1024 * 1024)
                        if not chunk:
                            break
                        out.write(chunk)
            except Exception as e:
                try:
                    os.remove(localfile)
                except OSError:
                    pass
                return False, "SSH download of %s failed: %s" % (relpath, e)
        finally:
            if tunnel is not None and tunnel.poll() is None:
                try:
                    tunnel.terminate()
                    try:
                        tunnel.wait(timeout=5)
                    except Exception:
                        tunnel.kill()
                except Exception:
                    pass
        return True, "fetched"

    def downloadssh(self, agent, relpath):
        """Fetch a file of the relay downloads directory through an SSH -L tunnel.

        The endpoint opens, as the reversessh account, a local port-forward to the
        relay's own downloads HTTP service on loopback, then fetches the file over
        that tunnel. No shell, no scp: this works with a reversessh account kept on
        nologin, and the relay side only needs sshd to allow this single -L target
        (PermitOpen), which blocks any other pivot.

        The relay host key is not verified, so the expected SHA-256 is asked over
        the trusted XMPP channel first; the file is kept only if it matches.
        """
        config = agent.config
        localfile = self.urllocalfile or os.path.basename(relpath)
        if not _SSH_DOWNLOAD_NAME.match(relpath) or ".." in relpath.split("/"):
            return False, f"Invalid file name for SSH download: {relpath}"
        try:
            answer = agent.iqsendpulse(
                str(agent.agentcommand),
                {"action": "sha256file", "data": {"path": relpath}},
                config.downloadsshtimeout,
            )
            if not isinstance(answer, dict):
                answer = json.loads(answer)
            expected = str(answer.get("sha256", "")).lower()
        except Exception as e:
            return False, f"No SHA-256 from relay for {relpath}: {e}"
        if not re.match(r"^[0-9a-f]{64}$", expected):
            return False, f"No SHA-256 from relay for {relpath}: {answer}"

        ok, key = _ensure_ssh_download_key(agent)
        if not ok:
            return False, f"SSH download of {relpath} impossible: {key}"

        # Transient failures (sshd busy, network) are retried a few times.
        for attempt, delay in enumerate((0,) + _SSH_DOWNLOAD_RETRY_DELAYS):
            if delay:
                time.sleep(delay)
            ok, msg = self._ssh_fetch(config, relpath, localfile, key)
            if ok:
                break
            logging.getLogger().warning(
                "SSH download of %s, attempt %d failed: %s", relpath, attempt + 1, msg
            )
        if not ok:
            return False, msg
        try:
            received = sha256_of_file(localfile)
        except OSError as e:
            return False, f"I/O error on {localfile}: {e}"
        if received != expected:
            try:
                os.remove(localfile)
            except OSError:
                pass
            logging.getLogger().error(
                "SSH download of %s rejected: SHA-256 %s, relay expects %s",
                relpath,
                received,
                expected,
            )
            return False, "SHA-256 mismatch for %s (expected %s, received %s)" % (
                relpath,
                expected,
                received,
            )
        logging.getLogger().info(
            "SSH download of %s done, SHA-256 %s verified", relpath, received
        )
        return True, "Download successful (ssh tunnel, sha256 verified)"


def minifyjsonstring(strjson):
    """
    This function minifies the json string in input
        if json has incorrect '' and not "" this function will reformat
    Returns:
        string containining the minified json
    """
    # remove comments (//) and line breaks
    strjson = "".join(
        [row.split("//")[0] for row in strjson.split("\n") if len(row.strip()) != 0]
    )
    # remove tabs, line breaks and end of lines
    regex = re.compile(r"[\n\r\t]")
    strjson = regex.sub("", strjson)
    # protect json strings
    reg = re.compile(r"""(\".*?\n?.*?\")|(\'.*?\n?.*?\')""")
    newjson = re.sub(
        reg,
        lambda x: '"%s"' % str(x.group(0)).strip("\"'").strip().replace(" ", "@@ESP@@"),
        strjson,
    )
    # remove blanks
    newjson = newjson.replace(" ", "")
    # reinsert protected blanks
    newjson = newjson.replace("@@ESP@@", " ")
    # remove errors that are found often in json files
    newjson = newjson.replace(",}", "}")
    newjson = newjson.replace("{,", "{")
    newjson = newjson.replace("[,", "[")
    newjson = newjson.replace(",]", "]")
    return newjson


def serialnumbermachine() -> str:
    """
    Détermine le serial/UUID machine avec la stratégie suivante (Windows/Linux/macOS):

    1. Cache local prioritaire:
       - Lit `INFOSTMP/serialnumberserie.txt`.
       - Si la valeur semble valide, elle est renvoyée immédiatement.

    2. Inventaire XML agent:
       - Si un inventaire XML est disponible (ex: `inventory.txt` ou `inventory.xml`),
         la fonction tente d'extraire un identifiant depuis les balises usuelles
         (`SSN`, `UUID`, `HARDUUID`, `SERIALNUMBER`, `SERIAL`).
       - Si un identifiant valide est trouvé, il est écrit dans
         `INFOSTMP/serialnumberserie.txt` puis renvoyé.

    3. Fallback système (logique historique):
       - Windows: WMI `Win32_ComputerSystemProduct.UUID`.
       - Linux: `/sys/class/dmi/id/product_uuid`, puis `dmidecode -s system-uuid`,
         puis `/etc/machine-id` en dernier recours.
       - macOS: `ioreg` pour `IOPlatformUUID`.

    4. Si une valeur valide est obtenue via fallback, elle est mise en cache dans
       `INFOSTMP/serialnumberserie.txt`.

    Returns:
        str: Le serial/UUID machine, ou une chaîne vide si aucun identifiant fiable n'est trouvé.
    """
    serial_uuid_machine = ""
    serial_cache_file = os.path.join(Setdirectorytempinfo(), "serialnumberserie.txt")

    def _normalize(value):
        return str(value or "").strip()

    def _looks_uuid_like(value):
        txt = _normalize(value)
        if txt == "":
            return False
        return bool(
            re.match(
                r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$",
                txt,
            )
        )

    def _looks_machine_id_like(value):
        txt = _normalize(value)
        return bool(re.match(r"^[0-9a-fA-F]{32}$", txt))

    def _is_valid_serial(value):
        txt = _normalize(value)
        if txt == "":
            return False
        lowered = txt.lower()
        if lowered in (
            "none",
            "unknown",
            "not specified",
            "to be filled by o.e.m.",
            "00000000-0000-0000-0000-000000000000",
        ):
            return False
        return _looks_uuid_like(txt) or _looks_machine_id_like(txt)

    def _read_cached_serial():
        if not os.path.isfile(serial_cache_file):
            return ""
        try:
            value = file_get_contents(serial_cache_file).strip()
            return value if _is_valid_serial(value) else ""
        except Exception:
            return ""

    def _save_cached_serial(value):
        if not _is_valid_serial(value):
            return
        try:
            if not os.path.isdir(os.path.dirname(serial_cache_file)):
                os.makedirs(os.path.dirname(serial_cache_file), 0o751)
            file_put_contents(serial_cache_file, _normalize(value) + "\n")
        except Exception:
            logger.debug(
                "Serial number cache %s not written", serial_cache_file, exc_info=True
            )

    def _read_serial_from_inventory_xml():
        inventory_candidates = []
        if sys.platform.startswith("linux"):
            inventory_candidates.extend(
                [
                    os.path.join("/tmp", "inventory.txt"),
                    os.path.join("/tmp", "inventory.xml"),
                    os.path.join("/tmp", "inventory", "inventory.txt"),
                    os.path.join("/tmp", "inventory", "inventory.xml"),
                ]
            )
        elif sys.platform.startswith("win") or sys.platform.startswith("darwin"):
            inventory_candidates.extend(
                [
                    os.path.join(pulseTempDir(), "inventory.txt"),
                    os.path.join(pulseTempDir(), "inventory.xml"),
                ]
            )

        xml_tag_candidates = ["SSN", "UUID", "HARDUUID", "SERIALNUMBER", "SERIAL"]

        for inventory_path in inventory_candidates:
            if not os.path.isfile(inventory_path):
                continue
            try:
                xml_data = file_get_contents(inventory_path)
            except Exception:
                continue

            # Extraction simple par regex pour rester tolerant aux XML imparfaits.
            for tag in xml_tag_candidates:
                pattern = r"<%s>\s*([^<]+?)\s*</%s>" % (tag, tag)
                matches = re.findall(pattern, xml_data, flags=re.IGNORECASE)
                for candidate in matches:
                    if _is_valid_serial(candidate):
                        return _normalize(candidate)
        return ""

    cached_serial = _read_cached_serial()
    if cached_serial:
        return cached_serial

    xml_serial = _read_serial_from_inventory_xml()
    if xml_serial:
        _save_cached_serial(xml_serial)
        return xml_serial

    def _is_invalid_uuid(value):
        if not value:
            return True
        lowered = str(value).strip().lower()
        return lowered in (
            "",
            "none",
            "unknown",
            "not specified",
            "to be filled by o.e.m.",
            "00000000-0000-0000-0000-000000000000",
        )

    try:
        if sys.platform.startswith("win"):
            result = (
                subprocess.check_output(
                    [
                        "powershell",
                        "-Command",
                        "(Get-CimInstance -ClassName Win32_ComputerSystemProduct).UUID",
                    ],
                    stderr=subprocess.DEVNULL,
                )
                .decode("utf-8")
                .strip()
            )
            serial_uuid_machine = result if not _is_invalid_uuid(result) else ""
        elif sys.platform.startswith("linux"):
            # Source prioritaire sous Linux: lisible sans privilege root.
            sysfs_uuid_path = "/sys/class/dmi/id/product_uuid"
            if os.path.isfile(sysfs_uuid_path):
                try:
                    with open(sysfs_uuid_path, "r", encoding="utf-8") as fh:
                        value = fh.read().strip()
                    if not _is_invalid_uuid(value):
                        serial_uuid_machine = value
                except Exception:
                    pass

            # Fallback historique via dmidecode.
            if _is_invalid_uuid(serial_uuid_machine):
                dmidecode_paths = [
                    "/usr/sbin/dmidecode",
                    "/sbin/dmidecode",
                    "dmidecode",
                ]
                for path in dmidecode_paths:
                    try:
                        result = subprocess.run(
                            [path, "-s", "system-uuid"],
                            capture_output=True,
                            text=True,
                        )
                        if result.returncode == 0 and not _is_invalid_uuid(
                            result.stdout
                        ):
                            serial_uuid_machine = result.stdout.strip()
                            break
                    except FileNotFoundError:
                        continue

            # Dernier recours pour ne pas renvoyer vide sur les environnements limites.
            if _is_invalid_uuid(serial_uuid_machine):
                machine_id_path = "/etc/machine-id"
                if os.path.isfile(machine_id_path):
                    try:
                        with open(machine_id_path, "r", encoding="utf-8") as fh:
                            value = fh.read().strip()
                        if not _is_invalid_uuid(value):
                            serial_uuid_machine = value
                    except Exception:
                        pass
        elif sys.platform.startswith("darwin"):
            cmd = r"""ioreg -d2 -c IOPlatformExpertDevice | awk -F\" '/IOPlatformUUID/{print $(NF-1)}'"""
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            if (
                result.returncode == 0
                and result.stdout
                and not _is_invalid_uuid(result.stdout)
            ):
                serial_uuid_machine = result.stdout.replace("UUID", "").strip()
        else:
            logger.warning(
                "Serial number of the computer cannot be read on platform %s",
                sys.platform,
            )
    except Exception:
        logger.exception("Failed to read the serial number of the computer")

    if _is_valid_serial(serial_uuid_machine):
        _save_cached_serial(serial_uuid_machine)

    return serial_uuid_machine


def base64strencode(data):
    result = ""
    if sys.version_info[0] == 3:
        if isinstance(data, str):
            data = bytes(data, "utf-8")
    elif isinstance(data, bytes):
        data = data.decode("utf-8")
    try:
        result = base64.b64encode(data)
        if sys.version_info[0] == 3:
            result = result.decode()
    except Exception as e:
        logger.error("Failed to encode data to base64: %s", e)
    return result


class Singleton:
    def __new__(cls, *args):
        if "_the_instance" not in cls.__dict__:
            cls._the_instance = object.__new__(cls)
        return cls._the_instance


class base_message_queue_posix(Singleton):
    file_reponse_iq = []
    timeoutmessagequeue = 120

    def __init__(self):
        pass

    def _is_exist(self, name_file):
        return any(
            fmp["name"] == name_file for fmp in base_message_queue_posix.file_reponse_iq
        )

    def _is_exist_file(self, name_file, prefixe=""):
        name_file = self._namefile(name_file, prefixe)
        list_file_name_file = [
            "/" + x for x in os.listdir("/dev/mqueue/") if x.startswith(prefixe)
        ]
        if name_file in list_file_name_file:
            return True
        return False

    def load_file(self, prefixe):
        deltatime = time.time()
        if os.path.isdir("/dev/mqueue/"):
            list_file_name_file = [
                "/" + x for x in os.listdir("/dev/mqueue/") if x.startswith(prefixe)
            ]
        for name_file in list_file_name_file:
            if not self._is_exist(name_file):
                try:
                    mp = posix_ipc.MessageQueue(name_file)
                    ob = {"obj": mp, "name": name_file, "time": deltatime}
                    base_message_queue_posix.file_reponse_iq.append(ob)
                except:
                    pass

    def _namefile(self, name_file, prefixe=""):
        if not name_file.startswith("/"):
            return "/" + prefixe + name_file
        else:
            return name_file

    def __rep__(self):
        try:
            rep = "list message queue for agent :\n%s" % json.dumps(
                base_message_queue_posix.file_reponse_iq
            )
        except:
            rep = "%s" % base_message_queue_posix.file_reponse_iq
        return rep

    def open_file_message(self, name_file, prefixe=""):
        name_file = self._namefile(name_file, prefixe)
        try:
            mp = posix_ipc.MessageQueue(name_file)
        except posix_ipc.ExistentialError:
            pass
        except OSError as e:
            logger.error(
                "Failed to open POSIX message queue %s, check /etc/security/limits.conf and /etc/sysctl.conf: %s",
                name_file,
                e,
            )
        except Exception as e:
            logger.exception("Failed to open POSIX message queue %s", name_file)
        return self

    def create_file_message(
        self,
        name_file,
        prefixe="",
        preservation=False,
        max_message_size=2097152,
        max_messages=1,
    ):
        name_file = self._namefile(name_file, prefixe)
        try:
            mp = posix_ipc.MessageQueue(
                name_file, posix_ipc.O_CREX, max_message_size=max_message_size
            )
            logger.debug("POSIX message queue %s created", name_file)
            base_message_queue_posix.file_reponse_iq.append(
                {
                    "obj": mp,
                    "name": name_file,
                    "time": -1 if preservation else time.time(),
                }
            )
        except posix_ipc.ExistentialError:
            mp = posix_ipc.MessageQueue(name_file)
        except OSError as e:
            logger.error(
                "Failed to create POSIX message queue %s, check /etc/security/limits.conf and /etc/sysctl.conf: %s",
                name_file,
                e,
            )
        except Exception as e:
            logger.exception("Failed to create POSIX message queue %s", name_file)
        return self

    def close_file_message(self, name_file, prefixe=""):
        name_file = self._namefile(name_file, prefixe)
        listqueue = []
        for fmp in base_message_queue_posix.file_reponse_iq:
            if fmp["name"] == name_file:
                try:
                    fmp["obj"].close()
                    posix_ipc.unlink_message_queue(name_file)
                    logger.debug("POSIX message queue %s closed", name_file)
                except:
                    pass
            else:
                listqueue.append(fmp)
        base_message_queue_posix.file_reponse_iq = listqueue

    def clean_file_all_message(self, prefixe=""):
        listqueue = []
        for fmp in base_message_queue_posix.file_reponse_iq:
            if fmp["time"] == -1:
                listqueue.append(fmp)
                continue
            if fmp["name"].startswith("/" + prefixe):
                try:
                    posix_ipc.unlink_message_queue(fmp["name"])
                    continue
                except:
                    pass
            listqueue.append(fmp)
        base_message_queue_posix.file_reponse_iq = listqueue

    def clean_file_message_timeout(self, prefixe="", timeout=None):
        listqueue = []
        deltatime = time.time()
        if timeout is None:
            timeout = self.timeoutmessagequeue

        for fmp in base_message_queue_posix.file_reponse_iq:
            if fmp["time"] == -1:
                listqueue.append(fmp)
                continue
            if fmp["name"].startswith("/" + prefixe):
                if (deltatime - fmp["time"]) >= timeout:
                    try:
                        posix_ipc.unlink_message_queue(fmp["name"])
                        continue
                    except:
                        pass
            listqueue.append(fmp)
        base_message_queue_posix.file_reponse_iq = listqueue

    def sendbytes(self, name_file, msg, prefixe="", timeout=None, priority=9):
        name_file = self._namefile(name_file, prefixe)
        if isinstance(msg, str):
            msg.encode("utf-8")
        if isinstance(msg, bytes):
            for fmp in base_message_queue_posix.file_reponse_iq:
                if fmp["name"] == name_file:
                    fmp["obj"].send(msg, priority)

    def recvbytes(self, name_file, prefixe="", timeout=None, typeoutstr=False):
        if timeout is None:
            timeout = 20
        name_file = self._namefile(name_file, prefixe)
        dd = time.time()
        for fmp in base_message_queue_posix.file_reponse_iq:
            if fmp["name"] == name_file:
                try:
                    msg, priority = fmp["obj"].receive(timeout)
                    if typeoutstr:
                        msg = bytes.decode(msg, "utf-8")
                    return msg, priority
                except posix_ipc.BusyError:
                    logger.error(
                        "No message received on POSIX message queue %s within %s s",
                        name_file,
                        timeout,
                    )
                    ee = dd - time.time()
                    return None, None


class DateTimebytesEncoderjson(json.JSONEncoder):
    """
    Used to handle datetime in json files.
    """

    def default(self, obj):
        if isinstance(obj, datetime):
            encoded_object = obj.isoformat()
        elif isinstance(obj, bytes):
            encoded_object = obj.decode("utf-8")
        else:
            encoded_object = json.JSONEncoder.default(self, obj)
        return encoded_object


class file_message_iq:
    def __init__(self, dev_mod=False):
        self.iqdata = {}
        self.setscrutationtime()
        self.index = 0
        self.base_message = os.path.join(
            os.path.dirname(os.path.realpath(__file__)), "file_message_base"
        )
        self.persitance_file = 3600
        if not os.path.exists(self.base_message):
            os.makedirs(self.base_message)
        self.dev_mod = dev_mod
        self.del_timeout_iq_old()
        if self.dev_mod:
            logger.debug(
                "IQ messages are stored in %s and kept %s seconds",
                self.base_message,
                self.persitance_file,
            )

    def setscrutationtime(self, timescrutation=0.5):
        self.timescrutation = timescrutation

    def create_ref_iq(self, id_iq, time_out_iq):
        """creation demande iq"""
        self.index += 1
        createtime = time.time() + time_out_iq
        item_iq = {"time": createtime, "id_iq": id_iq, "result": None}
        self.iqdata[self.index] = item_iq

    def removekey(self, indexkey):
        """renove key index indexkey"""
        if indexkey in self.iqdata:
            if self.dev_mod:
                logger.debug(
                    "Stored IQ %s removed: %s", indexkey, self.iqdata[indexkey]
                )
            del self.iqdata[indexkey]
        else:
            if self.dev_mod:
                logger.debug("Stored IQ %s not removed: unknown index", indexkey)

    def del_timeout_iq_old(self):
        """delete les items qui sont en timeout"""
        indexdel = []
        nowtime = time.time()
        for indexitem in self.iqdata:
            if nowtime > self.iqdata[indexitem]["time"]:
                indexdel.append(indexitem)
        for deleteitemindexe in indexdel:
            self.removekey(deleteitemindexe)
        filelist = [
            os.path.join(self.base_message, x)
            for x in os.listdir(self.base_message)
            if (x.endswith("result") or x.endswith("send"))
        ]
        delfile = [
            x
            for x in filelist
            if (nowtime - os.path.getmtime(x)) > self.persitance_file
        ]
        if self.dev_mod and delfile:
            logger.debug("Expired IQ files removed: %s", delfile)
        for filefordelname in delfile:
            if os.path.exists(filefordelname):
                os.remove(filefordelname)

    def search_iq(self, id_iq):
        """
        search si 1 iq a renvoyer 1 resultat
        """
        try:
            for indexitem in self.iqdata:
                if self.iqdata[indexitem]["id_iq"] == id_iq:
                    return indexitem, self.iqdata[indexitem]["result"]
            return None, None
        except Exception:
            logger.exception("Failed to search stored IQ %s", id_iq)
            return None, None

    def set_iq_result(self, id_iq, data):
        iqindex, iq_data = self.search_iq(id_iq)
        if iqindex:
            self.iqdata[iqindex]["result"] = data
            if self.dev_mod:
                logger.debug(
                    "Result received for stored IQ %s", self.iqdata[iqindex]["id_iq"]
                )
                # write iq dans file id_iq.result
                # logger.debug("set iq [%s]" % (id_iq))
                filename = os.path.join(self.base_message, "%s.result" % id_iq)
                file_put_contents(
                    filename, json.dumps(data, cls=DateTimebytesEncoderjson, indent=4)
                )


def send_data_tcp(datastrdata, hostaddress="127.0.0.1", port=8766):
    """Send tcp message throught a web socket
    Params:
        datastrdata string of datas sent
        hostaddress string of the destination addresse
        port int is the port on which the data are sent
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_address = (hostaddress, port)
    data = None
    try:
        sock.connect(server_address)
        sock.sendall(datastrdata.encode("ascii"))
        data = sock.recv(2048)
    except Exception as e:
        logger.error("Failed to send data to %s: %s", server_address, e)
        data = None
    finally:
        sock.close()
    return data


class kb_catalogue:
    """
    class for request catalog update site
    eg : utilisation
        print( kb_catalogue().KB_update_exits("KB4586864"))
    """

    URL = "https://www.catalog.update.microsoft.com/Search.aspx"
    filter = "We did not find any results for"

    def __init__(self):
        pass

    def KB_update_exits(self, location):
        """
        return if kb existe in update catalogue
        """
        PARAMS = {"q": location}
        status, textresult = self.__get_requests(kb_catalogue.URL, params=PARAMS)
        if status == 200 and textresult.find(kb_catalogue.filter) == -1:
            return True
        else:
            return False

    def get_iq_result(
        self, id_iq, strmsg=None, timeout=10, delta_time=None, time_max_loop=120
    ):
        """
        boucle attente iq for traitement
        on regarde si 1 iq est a traiter toutes les deltatimes.
        """
        try:
            if strmsg is not None:
                self.dumps_msg_iq_in_file(id_iq, strmsg)

            self.create_ref_iq(id_iq, timeout)
            time_end = time.time() + time_max_loop
            if delta_time is None:
                delta_time = self.timescrutation
            while True:
                if time.time() > time_end:
                    logger.warning(
                        "No result received for IQ %s within %s s",
                        id_iq,
                        time_max_loop,
                    )
                    return None
                # delete les items qui sont en timeout
                self.del_timeout_iq_old()
                time.sleep(delta_time)

                iqindex, iq_data = self.search_iq(id_iq)

                if iqindex:
                    if not iq_data:
                        continue
                    else:
                        # renvoi iq trouver

                        if self.dev_mod:
                            logger.debug("Result of IQ %s: %s", id_iq, iq_data)
                        self.removekey(iqindex)
                        return iq_data
                else:
                    return None
        except Exception:
            logger.exception("Failed to wait for the result of IQ %s", id_iq)
        return None

    def dumps_msg_iq_in_file(self, id_iq, msg):
        if self.dev_mod:
            timestamp = time.time()
            date_time = datetime.fromtimestamp(timestamp).strftime("%c")
            filename = os.path.join(self.base_message, "%s.send" % id_iq)
            msgdump = """%s\n send iq %s\n%s\n\n""" % (date_time, id_iq, msg)
            file_put_contents(filename, msgdump)

    def add_msg_iq_in_file(self, id_iq, textmsg):
        if self.dev_mod:
            timestamp = time.time()
            date_time = datetime.fromtimestamp(timestamp).strftime("%c")
            msgdump = """%s : %s""" % (date_time, textmsg)
            filename = os.path.join(self.base_message, "%s.send" % id_iq)
            file_put_contents_w_a(filename, textmsg, option="a")

    def __get_requests(self, url, params, timeout=5):
        """
        this function send get to url
        return status et content text request
        status 200 correct reponse
        status 408 incorrect reponse content text empty
        """
        status = 408  # error timeout
        text_result = ""
        try:
            r = requests.get(url=url, params=params, timeout=timeout)
            status = r.status_code
            if status == 200:
                text_result = r.text
        except Timeout:
            status = (408,)
        return status, text_result


def powerschellscript1ps1(namescript):
    namescript = windowspath(namescript)
    obj = {"code": -1, "result": ""}
    try:
        obj = simplecommand("powershell -ExecutionPolicy Bypass -File %s" % namescript)
    except Exception:
        logger.exception("Failed to run PowerShell script %s", namescript)
    return obj

    def get_system_locale_linux():
        """
        Renvoie la locale actuelle du système, quelque soit la distribution Linux.

        Returns:
            str: Code de la locale actuelle (ex: 'fr_FR.UTF-8').
                Retourne 'C' ou 'POSIX' si aucune locale n'est définie.
        """
        if sys.platform.startswith("linux"):
            # 1. Vérifier la variable d'environnement LANG
            lang = os.environ.get("LANG")
            if lang:
                return lang

            # 2. Vérifier la variable d'environnement LC_ALL
            lc_all = os.environ.get("LC_ALL")
            if lc_all:
                return lc_all

            # 3. Vérifier les fichiers de configuration des locales
            locale_files = [
                "/etc/default/locale",  # Debian/Ubuntu
                "/etc/locale.conf",  # Arch Linux, CentOS, Fedora, openSUSE
                "/etc/sysconfig/language",  # openSUSE (ancienne méthode)
                "/etc/environment",  # Certaines distributions
            ]

            for file_path in locale_files:
                if os.path.exists(file_path):
                    try:
                        with open(file_path, "r") as file:
                            for line in file:
                                line = line.strip()
                                if line.startswith(("LANG=", "LC_ALL=")):
                                    locale = line.split("=", 1)[1].strip().strip('"')
                                    return locale
                    except Exception:
                        continue

            # 4. Utiliser la commande `locale` pour obtenir la locale
            try:
                result = subprocess.run(
                    ["locale", "LANG"], capture_output=True, text=True, check=True
                )
                lang = result.stdout.strip().split("=")[1].strip('"')
                if lang:
                    return lang
            except (subprocess.CalledProcessError, FileNotFoundError, IndexError):
                pass

            # 5. Utiliser `localectl` si disponible
            try:
                result = subprocess.run(
                    ["localectl", "status"], capture_output=True, text=True, check=True
                )
                for line in result.stdout.splitlines():
                    if "System Locale:" in line:
                        lang = line.split(":")[1].strip()
                        if lang != "n/a":
                            return lang
            except (subprocess.CalledProcessError, FileNotFoundError, IndexError):
                pass

            # Si aucune locale n'est trouvée, retourner 'C' (locale par défaut)
            return "C"


def get_extracted_driver_key():
    """This function check the presence of the key HKEY/SOFTWARE/Microsoft/Windows/CurrentVersion/Uninstall/Medulla Extract Drivers.
    This function is called only on windows machines.
    The key is added by the package Extract Drivers, only if the extraction step succeeded
        - return True if the key is present
        - return False if the key is absent
    """

    cmd = """REG QUERY "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Medulla Extract Drivers" """
    result = simplecommand(encode_strconsole(cmd))
    if result["code"] == 0:
        return True
    return False


def download_file_windows_update(url, connecttimeout=30, outdirname=None):
    """
    Cette function download file dans base windows
    wget system linux is used
    """
    if sys.platform.startswith("linux"):
        regex = re.compile(
            r"^(?:http|ftp)s?://"  # http:// or https://
            r"(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+(?:[A-Z]{2,6}\.?|[A-Z0-9-]{2,}\.?)|"  # domain...
            r"localhost|"  # localhost...
            r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"  # ...or ip
            r"(?::\d+)?"  # optional port
            r"(?:/?|[/?]\S+)$",
            re.IGNORECASE,
        )
        if not re.match(regex, url) is not None:
            # url non conforme
            logging.getLogger().error(
                "Windows update file not downloaded: invalid URL %s", url
            )
            return False
        if outdirname is None:
            base_file = os.path.join("/", "var", "lib", "pulse2", "base_file_update")
        else:
            base_file = os.path.join("/", "var", "lib", "pulse2", outdirname)
        if os.path.dirname(base_file) != os.path.join("/", "var", "lib", "pulse2"):
            # name repertoire non conforme
            logging.getLogger().error(
                "Windows update file not downloaded: folder %s is outside /var/lib/pulse2",
                base_file,
            )
            return False
        try:
            os.makedirs(base_file)
        except OSError:
            if not os.path.isdir(base_file):
                raise
        # os.makedirs(base_file, exist_ok=True)
        res = simplecommand("wget --connect-timeout=20 '%s'" % sys.argv[1])
        if res["code"] == 0:
            # correct download
            logging.getLogger().debug(
                "Windows update file %s downloaded to %s", url, base_file
            )
            return True
        else:
            # incorrect download
            logging.getLogger().error(
                "Failed to download Windows update file %s: %s", url, res["result"]
            )
    else:
        logging.getLogger().error(
            "Windows update files can only be downloaded on Linux, not on %s",
            sys.platform,
        )
    return False


# decorateur mesure temps d'une fonction
def measure_time(func):
    """
    Decorator that measures and prints the execution time of the wrapped function.

    This decorator calculates and prints the execution time of the wrapped function
    and displays the result in seconds.

    Parameters:
        func (callable): The function to be wrapped and for which the execution time will be measured.

    Returns:
        callable: The wrapped function with added execution time measurement.
    """

    def wrapper(*args, **kwargs):
        start_time = time.time()
        result = func(*args, **kwargs)
        end_time = time.time()
        execution_time = end_time - start_time
        print(f"Temps d'exécution de {func.__name__}: {execution_time} secondes")
        return result

    return wrapper


def log_params(func):
    """
    Decorator that logs positional and keyword arguments of the wrapped function.

    This decorator prints the positional and keyword arguments passed to the wrapped
    function, helping to debug and inspect the arguments.

    Parameters:
        func (callable): The function to be wrapped and for which the arguments will be logged.

    Returns:
        callable: The wrapped function with added logging of arguments.
    """

    def wrapper(*args, **kwargs):
        print(f"Paramètres positionnels : {args}")
        print(f"Paramètres nommés : {kwargs}")
        result = func(*args, **kwargs)
        return result

    return wrapper


def log_details(func):
    """
    Decorator that logs detailed information about the wrapped function.

    This decorator prints the name of the wrapped function, the file name, line number,
    positional, and keyword arguments passed to the function.

    Parameters:
        func (callable): The function to be wrapped and for which detailed information will be logged.

    Returns:
        callable: The wrapped function with added logging of details.
    """

    def wrapper(*args, **kwargs):
        frame = inspect.currentframe().f_back
        filename = frame.f_code.co_filename
        line_number = frame.f_lineno
        function_name = func.__name__
        print(f"Nom de la fonction : {function_name}")
        print(f"Fichier : {filename}, ligne : {line_number}")
        print(f"Paramètres positionnels : {args}")
        print(f"Paramètres nommés : {kwargs}")
        result = func(*args, **kwargs)
        return result

    return wrapper


def log_details_debug_info(func):
    """
    Decorator that logs debug information for the wrapped function.

    This decorator adds logging functionality to the wrapped function, providing debug
    information such as function name, line number, positional arguments, and keyword
    arguments to the console.

    Parameters:
        func (callable): The function to be wrapped and enhanced with logging.

    Returns:
        callable: The wrapped function with added logging capabilities.
    """

    def wrapper(*args, **kwargs):
        frame = inspect.currentframe().f_back
        filename = frame.f_code.co_filename
        line_number = frame.f_lineno
        function_name = func.__name__
        # Configuration du logger
        logger = logging.getLogger(function_name)
        logger.setLevel(logging.INFO)
        # Configuration du format de log
        log_format = f"{function_name} - Ligne {line_number} - %(message)s"
        formatter = logging.Formatter(log_format)
        # Configuration du handler de log vers la console
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)
        # Log des paramètres passés à la fonction
        logger.info(f"Paramètres positionnels : {args}")
        logger.info(f"Paramètres nommés : {kwargs}")
        result = func(*args, **kwargs)
        return result

    return wrapper


def generate_log_line(message):
    """
    Generate a log line with the provided message, including the filename and line number.

    This function is used to create a log line in the format:
    "[filename:line_number] - message"

    Parameters:
        message (str): The message to be included in the log line.

    Returns:
        str: A log line string in the format "[filename:line_number] - message".
    """
    frame = inspect.currentframe().f_back
    file_name = inspect.getframeinfo(frame).filename
    line_number = frame.f_lineno
    log_line = f"[{file_name}:{line_number}] - {message}"
    return log_line


def display_message_dev(message):
    """
    Display the given message in the log if the global variable 'DEV' is defined and equal to 1.

    If the global variable 'DEV' is defined and its value is 1, this function will log the provided
    message using the 'logging' module to the console.

    Parameters:
        message (str): The message to be displayed in the log.

    Returns:
        None
    """
    try:
        DEV
    except NameError:
        DEV = 0

    if DEV == 1:
        frame = inspect.currentframe().f_back
        file_name = inspect.getframeinfo(frame).filename
        line_number = frame.f_lineno
        logger = logging.getLogger(file_name)
        logger.setLevel(logging.INFO)
        # Configuration du handler de stream (affichage console)
        stream_handler = logging.StreamHandler()
        stream_handler.setLevel(logging.INFO)
        logger.addHandler(stream_handler)
        log_line = generate_log_line(message)
        logger.info(log_line)


def display_message(message):
    """
    Display the given message in the log.

    Parameters:
        message (str): The message to be displayed in the log.

    Returns:
        None
    """
    frame = inspect.currentframe().f_back
    file_name = inspect.getframeinfo(frame).filename
    line_number = frame.f_lineno
    logger = logging.getLogger(file_name)
    logger.setLevel(logging.INFO)
    # Configuration du handler de stream (affichage console)
    stream_handler = logging.StreamHandler()
    stream_handler.setLevel(logging.INFO)
    logger.addHandler(stream_handler)
    log_line = generate_log_line(message)
    logger.info(log_line)


def generer_mot_de_passe(taille):
    """
    Cette fonction permet de generer 1 mot de passe aléatoire
    le parametre taille precise le nombre de caractere du mot de passe
    renvoi le mot de passe

    eg : mot_de_passe = generer_mot_de_passe(32)
    """
    caracteres = string.ascii_letters + string.digits + string.punctuation
    mot_de_passe = "".join(random.choice(caracteres) for _ in range(taille))
    return mot_de_passe


class MotDePasse:
    def __init__(
        self,
        taille,
        temps_validation=60,
        caracteres_interdits=""""()[],%:|`.{}'><\\/^""",
    ):
        self.taille = taille
        self.caracteres_interdits = [x for x in caracteres_interdits]
        self.temps_validation = temps_validation
        self.mot_de_passe = self.generer_mot_de_passe()
        self.date_expiration = self.calculer_date_expiration()

    def generer_mot_de_passe(self):
        caracteres = string.ascii_letters + string.digits + string.punctuation
        for caractere_interdit in self.caracteres_interdits:
            caracteres = caracteres.replace(caractere_interdit, "")
        mot_de_passe = "".join(random.choice(caracteres) for _ in range(self.taille))
        return mot_de_passe

    def calculer_date_expiration(self):
        return datetime.now() + timedelta(seconds=self.temps_validation)

    def verifier_validite(self):
        temps_restant = (self.date_expiration - datetime.now()).total_seconds()
        return temps_restant

    def est_valide(self):
        return datetime.now() < self.date_expiration


class DateTimebytesEncoderjson(json.JSONEncoder):
    """
    Used to handle datetime in json files.
    """

    def default(self, obj):
        if isinstance(obj, datetime):
            encoded_object = obj.isoformat()
        elif isinstance(obj, bytes):
            encoded_object = obj.decode("utf-8")
        else:
            encoded_object = json.JSONEncoder.default(self, obj)
        return encoded_object


def name_random(nb, pref=""):
    a = "abcdefghijklnmopqrstuvwxyz0123456789"
    d = pref
    for t in range(nb):
        d = d + a[random.randint(0, 35)]
    return d


class convert:
    """
    les packages suivant son obligatoire.
    python3-xmltodict python3-dicttoxml python3-yaml json2xml
    pip3 install dict2xml
    Cette class presente des methodes pour convertir simplement des objects.
    elle expose les fonction suivante
        convert_dict_to_yaml(input_dict)
        convert_yaml_to_dict(yaml_data)
        yaml_string_to_dict(yaml_string)
        check_yaml_conformance(yaml_data)
        compare_yaml(yaml_string1, yaml_string2)
        convert_dict_to_json(input_dict_json, indent=None, sort_keys=False)
        check_json_conformance(json_data)
        convert_json_to_dict(json_str)
        xml_to_dict(xml_string)
        compare_xml(xml_file1, xml_file2)
        convert_xml_to_dict(xml_str)
        convert_json_to_xml(input_json)
        convert_xml_to_json(input_xml)
        convert_dict_to_xml(data_dict)
        convert_bytes_datetime_to_string(data)
        compare_dicts(dict1, dict2)
        compare_json(json1, json2)
        convert_to_bytes(input_data)
        compress_and_encode(string)
        decompress_and_encode(string)
        convert_datetime_to_string(input_date)
        encode_to_string_base64(input_data)
        decode_base64_to_string_(input_data)
        check_base64_encoding(input_string)
        taille_string_in_base64(string)
        string_to_int(s)
        int_to_string(n)
        string_to_float(s)
        float_to_string(f)
        list_to_string(lst, separator=', ')
        string_to_list(s, separator=', ')
        list_to_set(lst)
        set_to_list(s)
        dict_to_list(d)
        list_to_dict(lst)
        char_to_ascii(c)
        ascii_to_char(n)
        convert_rows_to_columns(data)
        convert_columns_to_rows(data)
        convert_to_ordered_dict(dictionary)
        generate_random_text(num_words)
        capitalize_words(text)
        compress_data_to_bytes(data)
        decompress_data_to_bytes(data_bytes_compress
        compress_dict_to_dictbytes(dict_data)
        decompress_dictbytes_to_dict(data_bytes_compress)
    """

    # YAML
    @staticmethod
    def convert_dict_to_yaml(input_dict):
        """
        la fonction suivante Python convertit 1 dict python en json.
        """
        if isinstance(input_dict, dict):
            return yaml.dump(convert.convert_bytes_datetime_to_string(input_dict))
        else:
            raise TypeError("L'entrée doit être de type dict.")

    @staticmethod
    def convert_yaml_to_dict(yaml_string):
        return convert.yaml_string_to_dict(yaml_string)

    @staticmethod
    def yaml_string_to_dict(yaml_string):
        try:
            yaml_data = yaml.safe_load(
                convert.convert_bytes_datetime_to_string(yaml_string)
            )
            if isinstance(yaml_data, (dict, list)):
                return yaml_data
            else:
                raise yaml.YAMLError(
                    "Erreur lors de la conversion de la chaîne YAML en dictionnaire."
                )
        except yaml.YAMLError:
            raise ValueError(
                "Erreur lors de la conversion de la chaîne YAML en dictionnaire."
            )

    @staticmethod
    def check_yaml_conformance(yaml_data):
        try:
            # Chargement du YAML pour vérifier la conformité
            yaml.safe_load(convert.convert_bytes_datetime_to_string(yaml_data))
            return True
        except yaml.YAMLError:
            return False

    @staticmethod
    def compare_yaml(yaml_string1, yaml_string2):
        """
        Dans cette fonction compare_yaml, nous appelons la fonction yaml_string_to_dict pour convertir chaque chaîne YAML en dictionnaire.
        Si une exception ValueError est levée lors de la conversion, nous affichons l'erreur et retournons False.
        nous utilisons la fonction compare_dicts pour comparer les dictionnaires obtenus.
        Si les dictionnaires sont égaux, la fonction compare_yaml retourne True, sinon elle retourne False.
        """
        try:
            dict1 = convert.yaml_string_to_dict(yaml_string1)
            dict2 = convert.yaml_string_to_dict(yaml_string2)
            return convert.compare_dicts(dict1, dict2)
        except ValueError as e:
            logger.warning("YAML documents cannot be compared: %s", e)
            return False

    # JSON
    @staticmethod
    def convert_dict_to_json(input_dict_json, indent=None, sort_keys=False):
        """
        la fonction suivante Python convertit 1 dict python en json.
        """
        if isinstance(input_dict_json, dict):
            return json.dumps(
                convert.convert_bytes_datetime_to_string(input_dict_json), indent=indent
            )
        else:
            raise TypeError("L'entrée doit être de type dict.")

    @staticmethod
    def check_json_conformance(json_data):
        try:
            json.loads(json_data)
            return True
        except json.JSONDecodeError:
            return False

    @staticmethod
    def convert_json_to_dict(json_str):
        if isinstance(json_str, (dict)):
            return json_str

        stringdata = convert.convert_bytes_datetime_to_string(json_str)
        if isinstance(stringdata, (str)):
            try:
                return json.loads(stringdata)
            except json.decoder.JSONDecodeError:
                raise
            except Exception as e:
                # Code de gestion d'autres types d'exceptions
                logger.error("Failed to convert a JSON string to a dictionary: %s", e)
                raise

    @staticmethod
    def xml_to_dict(xml_string):
        def xml_element_to_dict(element):
            if len(element) == 0:
                return element.text
            result = {}
            for child in element:
                child_dict = xml_element_to_dict(child)
                if child.tag in result:
                    if not isinstance(result[child.tag], list):
                        result[child.tag] = [result[child.tag]]
                    result[child.tag].append(child_dict)
                else:
                    result[child.tag] = child_dict
            return result

        try:
            tree = ET.ElementTree(
                ET.fromstring(convert.convert_bytes_datetime_to_string(xml_string))
            )
            root = tree.getroot()
            return xml_element_to_dict(root)
        except ET.ParseError:
            raise ValueError("Erreur lors de la conversion XML en dictionnaire.")

    @staticmethod
    def compare_xml(xml_file1, xml_file2):
        try:
            dict1 = convert.xml_to_dict(xml_file1)
            dict2 = convert.xml_to_dict(xml_file2)
            return convert.compare_dicts(dict1, dict2)
        except ValueError as e:
            logger.warning("XML documents cannot be compared: %s", e)
            return False

    @staticmethod
    def convert_xml_to_dict(xml_string):
        def _element_to_dict(element):
            result = {}
            for child in element:
                if child.tag not in result:
                    result[child.tag] = []
                result[child.tag].append(_element_to_dict(child))
            if not result:
                return element.text
            return result

        root = ET.fromstring(convert.convert_bytes_datetime_to_string(xml_string))
        return _element_to_dict(root)

    @staticmethod
    def convert_json_to_xml(json_data, root_name="root"):
        def _convert(element, parent):
            if isinstance(element, dict):
                for key, value in element.items():
                    if isinstance(value, (dict, list)):
                        sub_element = ET.SubElement(parent, key)
                        _convert(value, sub_element)
                    else:
                        child = ET.SubElement(parent, key)
                        child.text = str(value)
            elif isinstance(element, list):
                for item in element:
                    sub_element = ET.SubElement(parent, parent.tag[:-1])
                    _convert(item, sub_element)

        root = ET.Element(root_name)
        _convert(json.loads(json_data), root)

        xml_data = ET.tostring(root, encoding="unicode", method="xml")
        return xml_data

    # xml
    @staticmethod
    def convert_xml_to_json(input_xml):
        return json.dumps(xmltodict.parse(input_xml), indent=4)

    @staticmethod
    def convert_dict_to_xml(data_dict):
        xml_str = xmltodict.unparse({"root": data_dict}, pretty=True)
        return xml_str

    @staticmethod
    def convert_bytes_datetime_to_string(data):
        """
        la fonction suivante Python parcourt récursivement un dictionnaire,
        convertit les types bytes en str,
        les objets datetime en chaînes de caractères au format "année-mois-jour heure:minute:seconde"
        si les clés sont de type bytes elles sont convertit en str :
        encodage ('utf-8') est utilise pour le decode des bytes.
        Si 1 chaine est utilisée pour definir FALSE ou True alors c'est convertit en boolean True/false
        Si 1 valeur est None, elle est convertit a ""
        Si key ou valeur ne peut pas etre convertit en str alors 1 exception est leve
        renvoi le dictionnaire serializable
        """
        if isinstance(data, (str)):
            compa = data.lower
            if compa == "true":
                return True
            elif compa == "false":
                return False
            elif compa == "none":
                return ""
            return data
        if isinstance(data, (int, float, bool)):
            return data
        elif isinstance(data, dict):
            return {
                convert.convert_bytes_datetime_to_string(
                    key
                ): convert.convert_bytes_datetime_to_string(value)
                for key, value in data.items()
            }
        elif isinstance(data, list):
            return [convert.convert_bytes_datetime_to_string(item) for item in data]
        elif isinstance(data, bytes):
            return data.decode("utf-8")
        elif isinstance(data, datetime):
            return data.strftime("%Y-%m-%d %H:%M:%S")
        elif data is None:
            return ""
        else:
            try:
                str(data)
                return data
            except Exception:
                raise ValueError(
                    "Type %s impossible de convertir en string " % type(data)
                )
        return data

    @staticmethod
    def compare_dicts(dict1, dict2):
        """
        Dans cette fonction, nous commençons par comparer les ensembles des clés des deux dictionnaires (dict1.keys() et dict2.keys()). Si les ensembles des clés sont différents, nous retournons False immédiatement car les dictionnaires ne peuvent pas être égaux.

        Ensuite, nous itérons sur les clés du premier dictionnaire (dict1.keys()) et comparons les valeurs correspondantes dans les deux dictionnaires (value1 et value2).

        Si une valeur est un autre dictionnaire, nous effectuons un appel récursif à la fonction compare_dicts pour comparer les sous-dictionnaires. Si le résultat de l'appel récursif est False, nous retournons False immédiatement.

        Si les valeurs ne sont pas égales et ne sont pas des dictionnaires, nous retournons également False.

        Si toutes les clés et les valeurs correspondent dans les deux dictionnaires, nous retournons True à la fin de la fonction.
        """
        if dict1.keys() != dict2.keys():
            return False

        for key in dict1.keys():
            value1 = dict1[key]
            value2 = dict2[key]

            if isinstance(value1, dict) and isinstance(value2, dict):
                # Si la valeur est un dictionnaire, appel récursif
                if not convert.compare_dicts(value1, value2):
                    return False
            elif value1 != value2:
                # Si les valeurs ne sont pas égales, retourne False
                return False
        return True

    @staticmethod
    def compare_json(json1, json2):
        try:
            dict1 = json.loads(json1)
            dict2 = json.loads(json2)
        except json.JSONDecodeError:
            raise ValueError("Erreur lors de la conversion JSON en dictionnaire.")
        return convert.compare_dicts(dict1, dict2)

    @staticmethod
    def convert_to_bytes(input_data):
        if isinstance(input_data, bytes):
            return input_data
        elif isinstance(input_data, str):
            return input_data.encode("utf-8")
        else:
            raise TypeError("L'entrée doit être de type bytes ou string.")

    # COMPRESS
    @staticmethod
    def compress_and_encode(string):
        # Convert string to bytes
        data = convert.convert_to_bytes(string)
        # Compress the data using zlib
        compressed_data = zlib.compress(data, 9)
        # Encode the compressed data in base64
        encoded_data = base64.b64encode(compressed_data)
        return encoded_data.decode("utf-8")

    @staticmethod
    def decompress_and_encode(string):
        # Convert string to bytes
        data = convert.convert_to_bytes(string)
        decoded_data = base64.b64decode(data)
        # Decompress the data using zlib
        decompressed_data = zlib.decompress(decoded_data)
        # Encode the decompressed data in base64
        return decompressed_data.decode("utf-8")

    # datetime
    @staticmethod
    def convert_datetime_to_string(input_date: datetime):
        if isinstance(input_date, datetime):
            return input_date.strftime("%Y-%m-%d %H:%M:%S")
        else:
            raise TypeError("L'entrée doit être de type datetime.")

    # base64
    @staticmethod
    def encode_to_string_base64(input_data):
        if isinstance(input_data, str):
            input_data_bytes = input_data.encode("utf-8")
        elif isinstance(input_data, bytes):
            input_data_bytes = input_data
        else:
            raise TypeError("L'entrée doit être une chaîne ou un objet bytes.")
        encoded_bytes = base64.b64encode(input_data_bytes)
        encoded_string = encoded_bytes.decode("utf-8")
        return encoded_string

    @staticmethod
    def decode_base64_to_string_(input_data):
        try:
            decoded_bytes = base64.b64decode(input_data)
            decoded_string = decoded_bytes.decode("utf-8")
            return decoded_string
        except base64.binascii.Error:
            raise ValueError("L'entrée n'est pas encodée en base64 valide.")

    @staticmethod
    def check_base64_encoding(input_string):
        try:
            # Décode la chaîne en base64 et vérifie si cela génère une erreur
            base64.b64decode(input_string)
            return True
        except base64.binascii.Error:
            return False

    @staticmethod
    def taille_string_in_base64(string):
        """
        renvoie la taille que prend 1 string en encode en base64.
        """
        taille = len(string)
        return (taille + 2 - ((taille + 2) % 3)) * 4 / 3

    @staticmethod
    def string_to_int(s):
        """
        Conversion de chaînes en entiers
        """
        try:
            return int(s)
        except ValueError:
            return None

    @staticmethod
    def int_to_string(n):
        """
        Conversion d'entiers en chaînes
        """
        return str(n)

    @staticmethod
    def string_to_float(s):
        """
        Conversion de chaînes en nombres à virgule flottante
        """
        try:
            return float(s)
        except ValueError:
            return None

    @staticmethod
    def float_to_string(f):
        """
        Conversion de nombres à virgule flottante en chaînes
        """
        return str(f)

    @staticmethod
    def list_to_string(lst, separator=", "):
        """
        Conversion d'une liste de chaînes en une seule chaîne avec un séparateur
        """
        return separator.join(lst)

    @staticmethod
    def string_to_list(s, separator=", "):
        """
        Conversion d'une chaîne en une liste en utilisant un séparateur
        """
        return s.split(separator)

    @staticmethod
    def list_to_set(lst):
        """
        Conversion d'une liste en un ensemble (élimine les doublons)
        """
        return set(lst)

    @staticmethod
    def set_to_list(s):
        """
        Conversion d'un ensemble en une liste en conservant l'ordre
        """
        return [item for item in s]

    @staticmethod
    def dict_to_list(d):
        """
        Conversion d'un dictionnaire en une liste de tuples clé-valeur
        """
        return list(d.items())

    @staticmethod
    def list_to_dict(lst):
        """
        Conversion d'une liste de tuples clé-valeur en un dictionnaire
        """
        return dict(lst)

    @staticmethod
    def char_to_ascii(c):
        """
        Conversion de caractères en code ASCII
        """
        return ord(c)

    @staticmethod
    def ascii_to_char(n):
        """
        Conversion de code ASCII en caractère :
        """
        return chr(n)

    @staticmethod
    def convert_rows_to_columns(data):
        """
        cette fonction fait la convertion depuis 1 list de dict representant des lignes
        en
        1 list de colonne

        data = [{"id": 1, "name": "mac1", "age": 30},
                {"id": 2, "name": "mac2", "age": 25}]
        to
        [{'age': [30, 25]}, {'name': ['mac1', 'mac2']}, {'id': [1, 2]}]
        """
        # Obtenez les noms de colonnes
        column_names = set()
        for row in data:
            column_names.update(row.keys())
        # Créez un dictionnaire vide pour chaque colonne
        columns = {name: [] for name in column_names}
        # Remplissez les colonnes avec les valeurs correspondantes
        for row in data:
            for column, value in row.items():
                columns[column].append(value)
        # Convertissez les dictionnaires de colonnes en une liste de colonnes
        columns_list = [{name: values} for name, values in columns.items()]
        return columns_list

    @staticmethod
    def convert_columns_to_rows(data):
        """
        Cette fonction fait l'inverse de la conversion réalisée par la fonction convert_rows_to_columns.

        data = [{'age': [30, 25]}, {'name': ['mac1', 'mac2']}, {'id': [1, 2]}]
        to
        [{"id": 1, "name": "mac1", "age": 30},
        {"id": 2, "name": "mac2", "age": 25}]
        """
        # Obtenez tous les noms de colonnes
        rows = []
        s = [list(x.keys())[0] for x in data]
        nbligne = len(data[0][s[0]])
        for t in range(nbligne):
            result = {}
            for z in range(len(s)):
                result[s[z]] = data[z][s[z]][t]
            rows.append(result)
        return rows

    @staticmethod
    def convert_to_ordered_dict(dictionary):
        ordered_dict = OrderedDict()
        for key, value in dictionary.items():
            ordered_dict[key] = value
        return ordered_dict

    @staticmethod
    def generate_random_text(num_words):
        words = []
        for _ in range(num_words):
            word = "".join(
                random.choice(string.ascii_letters) for _ in range(random.randint(3, 8))
            )
            words.append(word)
        return " ".join(words)

    @staticmethod
    def capitalize_words(text):
        """
        renvoi la chaine avec chaque mot commencant par une majuscule et les autres lettres sont en minuscules
        """
        words = text.split()
        capitalized_words = [word.capitalize() for word in words]
        capitalized_text = " ".join(capitalized_words)
        return capitalized_text

    # Fonction de compression gzip
    @staticmethod
    def compress_data_to_bytes(data_string_or_bytes):
        return gzip.compress(convert.convert_to_bytes(data_string_or_bytes))

    # Fonction de décompression gzip
    @staticmethod
    def decompress_data_to_bytes(data_bytes_compress):
        return convert.convert_to_bytes(gzip.decompress(data_bytes_compress))

    @staticmethod
    def serialized_dict_to_compressdictbytes(dict_data):
        json_bytes = json.dumps(
            dict_data, indent=4, cls=DateTimebytesEncoderjson
        ).encode("utf-8")
        return convert.compress_data_to_bytes(json_bytes)

    @staticmethod
    def unserialized_compressdictbytes_to_dict(serialized_dict_bytes_compress):
        json_bytes = gzip.decompress(
            convert.convert_to_bytes(serialized_dict_bytes_compress)
        )
        return json.loads(json_bytes)

    @staticmethod
    def is_multiple_of(s, multiple=4):
        return len(s) % multiple == 0

    @staticmethod
    def is_base64(s):
        if not convert.is_multiple_of(s, multiple=4):
            return False
        decoded = None
        try:
            # Tente de décoder la chaîne en base64
            decoded = base64.b64decode(s)
            # Vérifie si la chaîne d'origine est égale à la chaîne encodée puis décodée
            if base64.b64encode(decoded) == s.encode():
                return decoded
            else:
                return False
        except:
            return False

    @staticmethod
    def header_body(xml_string):
        """
        on supprime l'entete xml
        """
        body = header = ""
        index = xml_string.find("?>")
        if index != -1:
            # Supprimer l'en-tête XML
            body = xml_string[index + 2 :]
            header = xml_string[: index + 2]
        return header, body

    @staticmethod
    def format_xml(xml_string):
        dom = parseString(xml_string)
        formatted_xml = dom.toprettyxml(indent="  ")
        return formatted_xml


class NetworkInfoxmpp:
    """
    Classe pour récupérer les informations réseau d'une machine, notamment l'adresse IP, les détails de l'interface,
    la passerelle, et l'adresse MAC.

    Cette classe peut être initialisée avec un port ou une socket pour récupérer les informations réseau associées.

    Attributes:
        port (int | None): Le port utilisé pour la connexion réseau.
        socket (socket.socket | None): La socket utilisée pour la connexion réseau.
        ip_address (str | None): L'adresse IP locale obtenue.
        details (dict | None): Les détails de l'interface réseau (adresse IP, masque, passerelle, etc.).
    """

    def __init__(self, port: int | None = None, sock: socket.socket | None = None):
        """
        Initialise une instance de NetworkInfoxmpp avec un port ou une socket.

        Args:
            port (int | None): Le port réseau à utiliser pour récupérer les informations.
            sock (socket.socket | None): La socket réseau à utiliser pour récupérer les informations.

        Raises:
            ValueError: Si ni le port ni la socket ne sont fournis.
        """
        if not port and not sock:
            logger.error("Neither port nor socket provided to read the network connection")
            raise ValueError("You must provide either a port or a socket")

        self.port = int(port) if port else None
        self.socket = sock

        # Priorité à la socket
        if self.socket:
            self.ip_address = self._get_ipv4_from_socket()
            # Log des infos de la socket
            self.log_socket_info(self.socket)
        else:
            self.ip_address = self._get_established_ipv4_connection_on_port()

        self.details = self._get_interface_details() if self.ip_address else None
        logger.debug(
            "Network ip %s, netmask %s, mac %s, gateway %s",
            self.ip_address,
            (self.details or {}).get("netmask"),
            (self.details or {}).get("macaddress"),
            (self.details or {}).get("gateway"),
        )

    # ---------------------------------------------------
    # Récupération IP
    # ---------------------------------------------------

    def _get_ipv4_from_socket(self) -> str | None:
        """
        Récupère l'adresse IP locale à partir d'une socket.

        Returns:
            str | None: L'adresse IP locale si elle est trouvée, sinon None.
        """
        try:
            local_addr = self.socket.getsockname()
            if isinstance(local_addr, tuple):
                return local_addr[0]
        except Exception as e:
            logger.warning("Cannot read local network address from socket: %s", e)
            return None
        return None

    def _get_established_ipv4_connection_on_port(self) -> str | None:
        """
        Récupère l'adresse IP locale à partir d'une connexion établie sur un port spécifique.

        Cette méthode parcourt les connexions réseau établies pour trouver une connexion
        correspondant au port spécifié.

        Returns:
            str | None: L'adresse IP locale si une connexion établie est trouvée, sinon None.
        """
        for conn in psutil.net_connections(kind="inet"):
            if (
                conn.family == socket.AF_INET
                and conn.status == psutil.CONN_ESTABLISHED
                and conn.raddr
                and conn.raddr.port == self.port
            ):
                return conn.laddr.ip
        logger.debug("No established network connection found on port %s", self.port)
        return None

    # ---------------------------------------------------
    # Détails interface
    # ---------------------------------------------------

    def _get_interface_details(self):
        """
        Récupère les détails de l'interface réseau associée à l'adresse IP locale.

        Les détails incluent l'adresse IP, le masque de sous-réseau, l'adresse de diffusion,
        la passerelle, et l'adresse MAC.

        Returns:
            dict | None: Un dictionnaire contenant les détails de l'interface réseau si elle est trouvée,
                        sinon None.
        """
        details = {}
        interface_name = None

        for interface, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family == socket.AF_INET and addr.address == self.ip_address:
                    interface_name = interface
                    details["ip_address"] = addr.address
                    details["netmask"] = addr.netmask
                    details["broadcast"] = addr.broadcast
                    break
            if interface_name:
                break

        if not interface_name:
            logger.warning("No network interface found for ip %s", self.ip_address)
            return None

        try:
            network = ipaddress.IPv4Network(
                f"{details['ip_address']}/{details['netmask']}", strict=False
            )
            details["network"] = str(network.network_address)
        except Exception as e:
            logger.warning(
                "Cannot compute network address of ip %s: %s",
                self.ip_address,
                e,
            )

        details["gateway"] = self._get_gateway()
        details["dhcp_server"] = None
        details["dhcp_client"] = None

        details["macnotshortened"] = self._get_mac_address(interface_name)
        details["macaddress"] = (
            self.reduction_mac(details["macnotshortened"])
            if details["macnotshortened"]
            else None
        )

        return details

    # ---------------------------------------------------
    # Gateway
    # ---------------------------------------------------
    def _get_gateway(self):
        """
        Récupère l'adresse IP de la passerelle par défaut du système.

        Cette méthode utilise des approches spécifiques à chaque système d'exploitation :
        - Sous Linux, elle lit le fichier `/proc/net/route`.
        - Sous Windows, elle utilise la commande `netsh interface ipv4 show route`.
        - Sous macOS, elle utilise la commande `netstat -rn`.

        Returns:
            str | None: L'adresse IP de la passerelle si elle est trouvée, sinon None.
        """
        try:
            if platform.system() == "Linux":
                with open("/proc/net/route") as f:
                    for line in f.readlines()[1:]:
                        fields = line.strip().split()
                        if fields[1] == "00000000":
                            return socket.inet_ntoa(bytes.fromhex(fields[2])[::-1])
            elif platform.system() == "Windows":
                import subprocess

                result = subprocess.run(
                    ["netsh", "interface", "ipv4", "show", "route"],
                    capture_output=True,
                    text=True,
                )
                for line in result.stdout.splitlines():
                    if "0.0.0.0" in line and "Interface" in line:
                        gateway = line.split()[3]
                        return gateway
            elif platform.system() == "Darwin":  # macOS
                import subprocess

                result = subprocess.run(
                    ["netstat", "-rn"], capture_output=True, text=True
                )
                for line in result.stdout.splitlines():
                    if "default" in line:
                        gateway = line.split()[1]
                        return gateway
        except Exception as e:
            logger.warning("Cannot read default network gateway: %s", e)
        return None

    # ---------------------------------------------------
    # MAC
    # ---------------------------------------------------

    def _get_mac_address(self, interface):
        """
        Récupère l'adresse MAC d'une interface réseau donnée.

        Args:
            interface (str): Le nom de l'interface réseau (par exemple, 'eth0', 'wlan0').

        Returns:
            str | None: L'adresse MAC de l'interface si elle est trouvée, sinon None.
        """
        for addr in psutil.net_if_addrs().get(interface, []):
            if addr.family == psutil.AF_LINK:
                return addr.address
        logger.warning("No MAC address found for network interface %s", interface)
        return None

    def reduction_mac(self, mac):
        """
        Réduit une adresse MAC en supprimant les séparateurs et en la mettant en minuscules.

        Cette méthode prend une adresse MAC sous n'importe quel format (par exemple, '00:1A:2B:3C:4D:5E',
        '00-1A-2B-3C-4D-5E', '001A2B3C4D5E') et retourne une version normalisée sans séparateurs et en minuscules.

        Args:
            mac (str): L'adresse MAC à réduire.

        Returns:
            str: L'adresse MAC réduite, sans séparateurs et en minuscules.
        """
        reduced = mac.lower().replace(":", "").replace("-", "").replace(" ", "")
        return reduced

    # ---------------------------------------------------
    # Log des informations de la socket
    # ---------------------------------------------------
    def log_socket_info(self, sock):
        """
        Affiche les informations détaillées d'une socket réseau.

        Cette méthode parse et affiche les informations d'une socket, telles que :
        - Le type de socket.
        - Le descripteur de fichier (fd).
        - La famille d'adresses (IPv4/IPv6).
        - Le type et le protocole de la socket.
        - Les adresses locales et distantes (IP et port).
        - Une analyse de la connexion (locale ou distante).
        - Des informations supplémentaires sur les ports utilisés.

        Args:
            sock: La socket à analyser (par exemple, une instance de `asyncio.TransportSocket`).
        """
        sock_info = str(sock)

        # Parsing des informations. "laddr=('ip', port)" contient une virgule
        # interne au tuple : un simple split(", ") la casse et perd le port.
        # On capture donc chaque valeur soit comme un tuple "(...)" complet,
        # soit comme un jeton simple jusqu'à la prochaine virgule.
        info_dict = {}
        for key, value in re.findall(r"(\w+)=(\([^)]*\)|[^,]+)", sock_info):
            info_dict[key.strip()] = value.strip()

        def _split_addr(raw):
            match = re.match(r"\('([^']+)',\s*(\d+)\)", raw) if raw else None
            if match:
                return match.group(1), match.group(2)
            return "N/A", "N/A"

        laddr_ip, laddr_port = _split_addr(info_dict.get("laddr"))
        raddr_ip, raddr_port = _split_addr(info_dict.get("raddr"))

        # Précision sur la connexion locale
        logger.debug(
            "Network connection from %s:%s to %s:%s%s",
            laddr_ip,
            laddr_port,
            raddr_ip,
            raddr_port,
            (
                " (loopback)"
                if laddr_ip != "N/A" and raddr_ip != "N/A" and laddr_ip == raddr_ip
                else ""
            ),
        )


def clean_update_directories():
    """
    Cette fonction vérifie l'existence du fichier BOOL_CLEAN_UPDATE dans le répertoire
    C:\\Program Files\\Python3\\Lib\\site-packages\\pulse_xmpp_agent\\.
    Si le fichier existe, elle recherche les répertoires terminant par la chaîne "update" dans
    C:\\Program Files\\Medulla\\var\\tmp\\packages\\ et les supprime, ainsi que le fichier BOOL_CLEAN_UPDATE.
    Ensuite, elle démonte tous les lecteurs logiques CD-ROM.
    """
    # Chemin du fichier BOOL_CLEAN_UPDATE
    bool_clean_update_path = (
        r"C:\Program Files\Python3\Lib\site-packages\pulse_xmpp_agent\BOOL_CLEAN_UPDATE"
    )

    # Vérifie si le fichier BOOL_CLEAN_UPDATE existe
    if os.path.exists(bool_clean_update_path):

        # Chemin du répertoire cible pour la recherche des répertoires "update"
        target_dir = r"C:\Program Files\Medulla\var\tmp\packages"

        # Recherche des répertoires terminant par "update"
        for root, dirs, files in os.walk(target_dir):
            for dir_name in dirs:
                if dir_name.endswith("update"):
                    dir_path = os.path.join(root, dir_name)
                    try:
                        shutil.rmtree(dir_path)
                        logger.debug("Update package folder %s removed", dir_path)
                    except Exception as e:
                        logger.error(
                            "Failed to remove update package folder %s: %s", dir_path, e
                        )

        # Suppression du fichier BOOL_CLEAN_UPDATE
        try:
            os.remove(bool_clean_update_path)
        except Exception as e:
            logger.warning("Failed to remove the file BOOL_CLEAN_UPDATE: %s", e)

        # Démonter les lecteurs logiques CD-ROM
        eject_cdrom_drives()


def eject_cdrom_drives():
    """
    Eject all CD-ROM drives on the system using modern PowerShell approach.
    (WMI is obsolete on Windows 11, replaced with Get-WmiObject via PowerShell subprocess).
    """
    if not sys.platform.startswith("win"):
        logger.warning("CD-ROM drives cannot be ejected on platform %s", sys.platform)
        return

    try:
        # Use PowerShell to query CD-ROM drives and eject them via Shell.Application
        ps_command = (
            "powershell -Command "
            "try { "
            "$cdrom_drives = Get-WmiObject Win32_CDROMDrive -ErrorAction Stop; "
            "if ($cdrom_drives) { "
            "$shell = New-Object -ComObject Shell.Application; "
            "foreach ($drive in $cdrom_drives) { "
            "try { "
            "$shelf = $shell.Namespace(17); "
            "foreach ($item in $shelf.Items()) { "
            "$drive_letter = $item.GetLink; "
            "if ($drive_letter -eq $drive.Drive) { "
            "$item.InvokeVerb('Eject'); "
            "'Ejected drive: ' + $drive.Drive; "
            "} "
            "} "
            "} catch { "
            "'Error ejecting ' + $drive.Drive + ': ' + $_.Exception.Message; "
            "} "
            "} "
            "} else { "
            "'No CD-ROM drives found'; "
            "} "
            "} catch { "
            "'Error querying CD-ROM drives: ' + $_.Exception.Message; "
            "}"
        )
        result = subprocess.run(
            ps_command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode == 0:
            logger.debug("CD-ROM drives ejected")
        else:
            logger.warning(
                "Failed to eject the CD-ROM drives: %s", result.stderr or result.stdout
            )
    except Exception as e:
        logger.error("Failed to eject the CD-ROM drives: %s", e)
