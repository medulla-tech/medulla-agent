# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

from xml.etree import ElementTree
from lib import utils
from lib.utils import convert
import os
import sys
import time
import zlib
import base64
import traceback
import json
import logging
import subprocess
import shutil
import lxml.etree as ET
from lib.agentconffile import (
    conffilename,
    medullaPath,
    directoryconffile,
    pulseTempDir,
    conffilenametmp,
    rotation_file,
)

import hashlib

logger = logging.getLogger()
if sys.platform.startswith("win"):
    import winreg
from slixmpp import jid

ERRORPULSEPLUGIN = 40
WARNINGPULSEPLUGIN = 30
plugin = {"VERSION": "5.8", "NAME": "inventory", "TYPE": "machine"}  # fmt: skip

# Liste des clés de registre reçue du serveur, conservée entre deux inventaires.
REGISTRY_KEYS_CACHE = "inventory_registry_keys.json"


def split_registry_entry(entry):
    """
    Sépare une entrée "HIVE\\chemin\\Valeur|Libellé".

    Returns:
        tuple (chemin complet sans libellé, nom de la valeur, libellé)
    """
    entry = str(entry).strip().strip('"').strip()
    label = ""
    if "|" in entry:
        entry, label = entry.rsplit("|", 1)
    full_path = entry.strip().strip('"').strip()
    value_name = full_path.split("\\")[-1]
    return full_path, value_name, (label.strip() or value_name)


def registry_fingerprint(keys, current_user=""):
    """
    Empreinte de la liste de clés. Doit rester identique à
    pulse_xmpp_master_substitute/lib/registry_inventory.py.
    """
    canonical = json.dumps(
        {
            "keys": [str(k).strip().strip('"').strip() for k in keys],
            "current_user": (current_user or "").strip(),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _registry_cache_path():
    return os.path.join(directoryconffile(), REGISTRY_KEYS_CACHE)


def _store_registry_keys(conf):
    """Enregistre la liste reçue du serveur (écriture atomique)."""
    path = _registry_cache_path()
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(conf, handle, indent=2)
        os.replace(tmp, path)
        return True
    except Exception as exc:
        logger.error("Unable to save registry keys list in %s: %s", path, exc)
        return False


def _load_cached_registry_keys():
    path = _registry_cache_path()
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as handle:
            conf = json.load(handle)
        if isinstance(conf, dict) and isinstance(conf.get("keys"), list):
            return conf
    except Exception as exc:
        logger.error("Unable to read registry keys list %s: %s", path, exc)
    return None


def _legacy_registry_keys(config):
    """reg_key_N définies dans inventory.ini (ancienne méthode)."""
    numbered = []
    for name, value in vars(config).items():
        if name.startswith("reg_key_") and name[8:].isdigit() and str(value).strip():
            numbered.append((int(name[8:]), str(value).strip()))
    numbered.sort()
    if hasattr(config, "max_key_index"):
        try:
            limit = int(config.max_key_index)
            numbered = [item for item in numbered if item[0] <= limit]
        except (TypeError, ValueError):
            pass
    return [value for _, value in numbered]


def resolve_registry_keys(xmppobject, data):
    """
    Liste des clés de registre à collecter, par ordre de priorité :
    liste envoyée par le serveur dans la demande, liste reçue précédemment
    (cache), puis reg_key_N de inventory.ini.
    """
    pushed = data.get("registry_keys") if isinstance(data, dict) else None
    if isinstance(pushed, dict) and isinstance(pushed.get("keys"), list):
        conf = {
            "keys": [str(k) for k in pushed["keys"] if str(k).strip()],
            "current_user": str(pushed.get("current_user") or ""),
            "source": "server",
        }
        conf["fingerprint"] = registry_fingerprint(conf["keys"], conf["current_user"])
        cached = _load_cached_registry_keys()
        if cached is None or cached.get("fingerprint") != conf["fingerprint"]:
            _store_registry_keys(conf)
        return conf
    cached = _load_cached_registry_keys()
    if cached is not None:
        cached["source"] = "cache"
        cached.setdefault("current_user", "")
        cached["fingerprint"] = registry_fingerprint(
            cached["keys"], cached["current_user"]
        )
        return cached
    keys = _legacy_registry_keys(xmppobject.config)
    current_user = str(getattr(xmppobject.config, "current_user", "") or "")
    return {
        "keys": keys,
        "current_user": current_user,
        "fingerprint": registry_fingerprint(keys, current_user),
        "source": "inventory.ini",
    }


def read_registry_value(full_path, current_user=""):
    """
    Lit une valeur de registre (vue 64 bits puis vue 32 bits).

    Returns:
        str valeur, ou None si la valeur est absente ou illisible.
    """
    parts = full_path.split("\\")
    if len(parts) < 2:
        logger.error("Registry inventory key %s is not a valid path", full_path)
        return None
    hive = parts[0].upper()
    value_name = parts[-1]
    path = "\\".join(parts[1:-1])
    if hive in ("HKEY_CURRENT_USER", "HKCU"):
        if not current_user:
            logger.warning(
                "Registry inventory key %s uses HKEY_CURRENT_USER but current_user"
                " is not configured",
                full_path,
            )
            return None
        process = subprocess.Popen(
            [
                "powershell",
                "-Command",
                "$user = Get-LocalUser -Name '"
                + current_user.replace("'", "''")
                + "'; $sid = $user.SID; Write-Output $sid",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            shell=True,
        )
        output, _ = process.communicate()
        sid = output.decode("utf-8", errors="replace").strip()
        hive = "HKEY_USERS"
        path = sid + "\\" + path
    hives = {
        "HKEY_LOCAL_MACHINE": winreg.HKEY_LOCAL_MACHINE,
        "HKLM": winreg.HKEY_LOCAL_MACHINE,
        "HKEY_USERS": winreg.HKEY_USERS,
        "HKU": winreg.HKEY_USERS,
        "HKEY_CLASSES_ROOT": winreg.HKEY_CLASSES_ROOT,
        "HKCR": winreg.HKEY_CLASSES_ROOT,
        "HKEY_CURRENT_CONFIG": winreg.HKEY_CURRENT_CONFIG,
        "HKCC": winreg.HKEY_CURRENT_CONFIG,
    }
    if hive not in hives:
        logger.error("Registry inventory key %s: unknown hive %s", full_path, hive)
        return None
    last_error = None
    for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
        try:
            key = winreg.OpenKey(hives[hive], path, 0, winreg.KEY_READ | view)
            try:
                value = winreg.QueryValueEx(key, value_name)[0]
            finally:
                winreg.CloseKey(key)
            if isinstance(value, (list, tuple)):
                return ";".join(str(v) for v in value)
            if isinstance(value, bytes):
                return value.hex()
            return str(value)
        except OSError as exc:
            last_error = exc
    logger.warning(
        "Registry inventory key %s could not be read: %s", full_path, last_error
    )
    return None


@utils.set_logging_level
def action(xmppobject, action, sessionid, data, message, dataerreur):
    strjidagent = str(xmppobject.boundjid.bare)
    if isinstance(data, dict) and data.get("registry_keys_only"):
        # Mise à jour de la liste des clés de registre seule : pas d'inventaire.
        conf = resolve_registry_keys(xmppobject, data)
        logger.info(
            "Registry inventory: list of %d key(s) received from %s",
            len(conf["keys"]),
            message["from"] if isinstance(message, dict) else "server",
        )
        return
    try:
        xmppobject.sub_inventory
    except:
        xmppobject.sub_inventory = jid.JID("master_inv@pulse")
    try:
        xmppobject.sub_updates
    except:
        xmppobject.sub_updates = jid.JID("master_upd@pulse")
    if sys.platform.startswith("win") or sys.platform.startswith("linux"):
        name = "updates_windows" if sys.platform.startswith("win") else "updates_linux"
        utils.call_plugin(name, xmppobject, name, sessionid, {}, message, dataerreur)

    boolchange = True
    namefilexml = ""
    if hasattr(xmppobject.config, "via_xmpp"):
        if xmppobject.config.via_xmpp == "False":
            if not hasattr(xmppobject.config, "urlinventory"):
                logger.error(
                    "Inventory not run: urlinventory must be defined in inventory.ini when via_xmpp is False"
                )
                xmppobject.xmpplog(
                    "urlinventory must be defined in inventory.ini if via_xmpp is False",
                    type="deploy",
                    sessionname=sessionid,
                    priority=-1,
                    action="xmpplog",
                    who=strjidagent,
                    module="Notify | Inventory | Error",
                    date=None,
                )
                return
    else:
        xmppobject.config.via_xmpp = "True"
    if hasattr(xmppobject.config, "json_file_extend_inventory"):
        if os.path.exists(xmppobject.config.json_file_extend_inventory):
            dd = extend_xmlfile(xmppobject)
            root = ET.fromstring(dd)
            strxml = """<?xml version="1.0" encoding="UTF-8" ?>\n%s""" % (
                ET.tostring(root, pretty_print=True)
            )
            namefilexml = xmppobject.config.json_file_extend_inventory + ".xml"
            utils.file_put_contents_w_a(namefilexml, strxml)

    # Enrichissement avec les extensions navigateurs et add-ins Office : produit
    # un XML <SOFTWARES> fusionne avec l'enrichissement eventuel ci-dessus, injecte
    # via --additional-content dans l'inventaire envoye a GLPI.
    namefilexml = collect_browser_extensions(xmppobject, namefilexml)
    try:
        xmppobject.sub_inventory
    except BaseException:
        xmppobject.sub_inventory = xmppobject.agentmaster

    resultaction = "result%s" % action
    result = {}
    result["action"] = resultaction
    result["ret"] = 0
    result["sessionid"] = sessionid
    result["base64"] = False
    result["data"] = {}
    dataerreur["action"] = resultaction
    dataerreur["data"]["msg"] = "ERROR : %s" % action
    dataerreur["sessionid"] = sessionid
    def get_inventory_int_config(config_name, default_value, minimum_value):
        if hasattr(xmppobject.config, config_name):
            try:
                config_value = int(getattr(xmppobject.config, config_name))
                if config_value < minimum_value:
                    raise ValueError(
                        "%s must be >= %s" % (config_name, minimum_value)
                    )
                return config_value
            except (TypeError, ValueError):
                logger.warning(
                    "Inventory setting %s has the invalid value %s, using %s",
                    config_name,
                    getattr(xmppobject.config, config_name, None),
                    default_value,
                )
        return default_value

    inventory_collect_timeout = get_inventory_int_config(
        "inventory_collect_timeout", 250, 1
    )
    inventory_retry_count = get_inventory_int_config("inventory_retry_count", 2, 1)
    inventory_retry_step = get_inventory_int_config("inventory_retry_step", 80, 0)

    timeoutfusion = inventory_collect_timeout
    msg = []
    executed_commands = []

    if not len(data):
        data = {"forced": "forced"}
    elif "forced" not in data:
        data["forced"] = "forced"
    elif data["forced"] is True:
        data["forced"] = "forced"
    elif data["forced"] is False:
        data["forced"] = "noforced"

    if sys.platform.startswith("linux"):
        inventoryfile = os.path.join("/tmp", "inventory.txt")
    elif sys.platform.startswith("win") or sys.platform.startswith("darwin"):
        inventoryfile = os.path.join(pulseTempDir(), "inventory.txt")
    else:
        logger.error(
            "Inventory not run: unsupported operating system %s", sys.platform
        )
        xmppobject.xmpplog(
            "undefined OS",
            type="deploy",
            sessionname=sessionid,
            priority=-1,
            action="xmpplog",
            who=strjidagent,
            module="Notify | Inventory | Error",
            date=None,
        )
        return

    if os.path.exists(inventoryfile):
        if os.path.exists("%s.back" % inventoryfile):
            os.remove("%s.back" % inventoryfile)
        os.rename(inventoryfile, "%s.back" % inventoryfile)

    if sys.platform.startswith("linux"):
        # Resolve executable robustly for service environments where PATH can
        # differ from interactive shells.
        agent_bin = "glpi-agent"
        agent_cmd = shutil.which(agent_bin)
        if not agent_cmd:
            for candidate_path in [
                "/usr/bin/%s" % agent_bin,
                "/usr/local/bin/%s" % agent_bin,
                "/bin/%s" % agent_bin,
                "/snap/bin/%s" % agent_bin,
            ]:
                if os.path.isfile(candidate_path) and os.access(candidate_path, os.X_OK):
                    agent_cmd = candidate_path
                    break

        if not agent_cmd:
            raise Exception(
                "GLPI Agent binary %s not found (PATH=%s)"
                % (agent_bin, os.environ.get("PATH", ""))
            )

        logger.debug("Inventory agent %s found at %s", agent_bin, agent_cmd)
        try:
            for nbcmd in range(1, inventory_retry_count + 1):
                general_options = (
                    "--full --config=none --tasks=inventory "
                    "--backend-collect-timeout=%s" % timeoutfusion
                )

                if hasattr(xmppobject.config, "inventorytag"):
                    if xmppobject.config.inventorytag:
                        general_options = (
                            general_options + " --tag=%s" % xmppobject.config.inventorytag
                        )
                location_option = '--local="%s"' % inventoryfile
                if xmppobject.config.via_xmpp == "False":
                    location_option = '--server="%s"' % xmppobject.config.urlinventory
                if namefilexml and os.path.exists(namefilexml):
                    cmd = '"%s" %s %s --additional-content=%s' % (
                        agent_cmd,
                        general_options,
                        location_option,
                        namefilexml,
                    )
                else:
                    cmd = '"%s" %s %s ' % (
                        agent_cmd,
                        general_options,
                        location_option,
                    )
                logger.debug(
                    "Running inventory command %s, attempt %s", cmd.strip(), nbcmd
                )
                msg.append(cmd)
                obj = utils.simplecommand(cmd)
                if obj["code"] != 0:
                    logger.warning(
                        "Inventory command returned code %s: %s",
                        obj["code"],
                        obj["result"],
                    )
                msg.append("Result return code %s: %s" % (obj["code"], obj["result"]))
                executed_commands.append(
                    {
                        "attempt": nbcmd,
                        "timeout": timeoutfusion,
                        "command": cmd,
                        "return_code": obj["code"],
                    }
                )
                if obj["code"] == 0:
                    break
                timeoutfusion = timeoutfusion + inventory_retry_step
            for mesg in msg:
                xmppobject.xmpplog(
                    mesg,
                    type="deploy",
                    sessionname=sessionid,
                    priority=-1,
                    action="xmpplog",
                    who=strjidagent,
                    module="Notify | Inventory | Error",
                    date=None,
                )
            msg = []
            if obj["code"] != 0:
                raise ValueError(
                    "Inventory collector failed with return code %s" % obj["code"]
                )
            if os.path.exists(inventoryfile) and os.path.getsize(inventoryfile) > 0:
                try:
                    result["data"]["inventory"], boolchange = compact_xml(inventoryfile)
                    result["data"]["inventory"] = convert.compress_and_encode(
                        result["data"]["inventory"]
                    )
                    if boolchange is False:
                        xmppobject.xmpplog(
                            "no significant change in inventory.",
                            type="deploy",
                            sessionname=sessionid,
                            priority=-1,
                            action="xmpplog",
                            who=strjidagent,
                            module="Notify | Inventory",
                            date=None,
                        )
                    else:
                        xmppobject.xmpplog(
                            "inventory changed",
                            type="deploy",
                            sessionname=sessionid,
                            priority=-1,
                            action="xmpplog",
                            who=strjidagent,
                            module="Notify | Inventory",
                            date=None,
                        )
                except Exception as e:
                    xmppobject.xmpplog(
                        "Inventory error %s " % str(e),
                        type="deploy",
                        sessionname=sessionid,
                        priority=-1,
                        action="xmpplog",
                        who=strjidagent,
                        module="Notify | Inventory | Error",
                        date=None,
                    )
                    raise Exception(str(e))
            else:
                raise Exception(
                    "Inventory file missing after command execution. "
                    "agent_bin=%s agent_cmd=%s inventoryfile=%s commands=%s"
                    % (agent_bin, agent_cmd, inventoryfile, executed_commands[-3:])
                )
        except Exception as e:
            dataerreur["data"]["msg"] = "Plugin inventory error %s : %s" % (
                dataerreur["data"]["msg"],
                str(e),
            )
            dataerreur["data"]["error_type"] = e.__class__.__name__
            dataerreur["data"]["error_detail"] = str(e)
            dataerreur["data"]["command_trace"] = executed_commands[-3:]
            logger.exception(
                "Inventory failed, error sent to %s", xmppobject.sub_inventory
            )
            xmppobject.send_message(
                mto=xmppobject.sub_inventory, mbody=json.dumps(dataerreur), mtype="chat"
            )
            msg.append(dataerreur["data"]["msg"])
            for mesg in msg:
                xmppobject.xmpplog(
                    mesg,
                    type="deploy",
                    sessionname=sessionid,
                    priority=-1,
                    action="xmpplog",
                    who=strjidagent,
                    module="Notify | Inventory | Error",
                    date=None,
                )
            return
    elif sys.platform.startswith("win"):
        try:
            # Set the variables

            program = os.path.join("c:\\", "progra~1", "GLPI-Agent", "glpi-agent.bat")
            collector_is_ocs = (
                hasattr(xmppobject.config, "collector")
                and xmppobject.config.collector == "ocs"
            )
            if not collector_is_ocs and not os.path.isfile(program):
                raise Exception("GLPI Agent binary %s not found" % program)
            general_options = (
                "--full --config=none --tasks=inventory --scan-profiles "
                "--backend-collect-timeout=%s " % timeoutfusion
            )
            if hasattr(xmppobject.config, "inventorytag"):
                if xmppobject.config.inventorytag:
                    general_options = (
                        general_options + " --tag=%s" % xmppobject.config.inventorytag
                    )
            location_option = '--local="%s"' % inventoryfile
            if xmppobject.config.via_xmpp == "False":
                location_option = '--server="%s"' % xmppobject.config.urlinventory
            if collector_is_ocs:
                # If OCS x64 bits exists use it
                if os.path.exists(
                    os.path.join(
                        os.environ["ProgramFiles"],
                        "OCS Inventory Agent",
                        "OCSInventory.exe",
                    )
                ):
                    program = os.path.join(
                        os.environ["ProgramFiles"],
                        "OCS Inventory Agent",
                        "OCSInventory.exe",
                    )
                else:
                    # Or use OCS x32 bits
                    program = os.path.join(
                        os.environ["ProgramFiles(x86)"],
                        "OCS Inventory Agent",
                        "OCSInventory.exe",
                    )
                admininfoconf = os.path.join(
                    os.environ["Programdata"],
                    "OCS Inventory NG",
                    "Agent",
                    "admininfo.conf",
                )
                if os.path.exists(admininfoconf):
                    tree = ElementTree.parse(admininfoconf)
                    accountinfo = tree.getroot()
                    tag = accountinfo.find("./KEYVALUE").text
                try:
                    general_options = '/debug /force /tag="%s"' % tag
                except NameError:
                    general_options = "/debug /force"
                # /xml option is waiting for a folder path, not a file path.
                location_option = '/xml="%s" /S' % pulseTempDir()
                if xmppobject.config.via_xmpp == "False":
                    location_option = '/server="%s"' % xmppobject.config.urlinventory

            for nbcmd in range(1, inventory_retry_count + 1):
                # On Windows, the installed collector can write only the
                # additional-content XML to --local. Keep the complete machine
                # inventory authoritative; browser extensions are not sent for
                # this collector until they can be merged safely afterward.
                if (
                    not sys.platform.startswith("win")
                    and namefilexml
                    and os.path.exists(namefilexml)
                ):
                    cmd = """\"%s\" %s %s --additional-content=%s """ % (
                        program,
                        general_options,
                        location_option,
                        namefilexml,
                    )
                else:
                    cmd = """\"%s\" %s %s """ % (
                        program,
                        general_options,
                        location_option,
                    )
                msg.append(cmd)
                logger.debug(
                    "Running inventory command %s, attempt %s", cmd.strip(), nbcmd
                )
                obj = utils.simplecommand(cmd)
                if collector_is_ocs:
                    # OCS only writes into a directory. GLPI Agent writes
                    # directly to --local=inventoryfile.
                    # Do not select auxiliary XML generated for --additional-content.
                    excluded_xml = {"browserext_inventory.xml", "additional_content.xml"}
                    candidates = [
                        filename
                        for filename in os.listdir(pulseTempDir())
                        if filename not in excluded_xml
                        and filename.lower().endswith((".xml", ".ocs"))
                    ]
                    if candidates:
                        xmlfile = max(
                            candidates,
                            key=lambda filename: os.path.getmtime(
                                os.path.join(pulseTempDir(), filename)
                            ),
                        )
                        try:
                            os.rename(os.path.join(pulseTempDir(), xmlfile), inventoryfile)
                        except OSError:
                            # The file may already have been handled by a prior retry.
                            pass
                msg.append("Result return code %s: %s" % (obj["code"], obj["result"]))
                if obj["code"] == 0:
                    break
                timeoutfusion = timeoutfusion + inventory_retry_step
            for mesg in msg:
                xmppobject.xmpplog(
                    mesg,
                    type="deploy",
                    sessionname=sessionid,
                    priority=-1,
                    action="xmpplog",
                    who=strjidagent,
                    module="Notify | Inventory | Error",
                    date=None,
                )
            msg = []
            if obj["code"] != 0:
                raise ValueError(
                    "Inventory collector failed with return code %s" % obj["code"]
                )
            if xmppobject.config.via_xmpp == "True":
                if os.path.exists(inventoryfile) and os.path.getsize(inventoryfile) > 0:
                    try:
                        # read max_key_index parameter to find out the number of keys
                        # Registry keys that need to be pushed in an inventory
                        graine = ""
                        listfinger = []
                        regconf = resolve_registry_keys(xmppobject, data)
                        result["data"]["registry_keys_fingerprint"] = regconf[
                            "fingerprint"
                        ]
                        result["data"]["registry_keys_source"] = regconf.get(
                            "source", ""
                        )
                        if regconf["keys"]:
                            reginventory = {
                                "info": {
                                    "max_key_index": len(regconf["keys"]),
                                    "fingerprint": regconf["fingerprint"],
                                    "source": regconf.get("source", ""),
                                }
                            }
                            for num, entry in enumerate(regconf["keys"], start=1):
                                full_path, value_name, label = split_registry_entry(
                                    entry
                                )
                                value = read_registry_value(
                                    full_path, regconf.get("current_user", "")
                                )
                                reginventory["reg_key_%s" % num] = {
                                    "key": full_path,
                                    "label": label,
                                    "value": "" if value is None else value,
                                }
                                if value is not None:
                                    listfinger.append(value)
                            logger.debug(
                                "Registry inventory collected with %d keys (source %s)",
                                len(regconf["keys"]),
                                regconf.get("source", ""),
                            )
                            result["data"]["reginventory"] = base64.b64encode(
                                json.dumps(reginventory).encode("utf-8")
                            ).decode("ascii")
                            # Les valeurs de registre entrent dans l'empreinte de
                            # l'inventaire (ordre stable).
                            listfinger.sort()
                            graine = "".join(listfinger)
                        result["data"]["inventory"], boolchange = compact_xml(
                            inventoryfile, graine=graine
                        )
                        result["data"]["inventory"] = convert.compress_and_encode(
                            result["data"]["inventory"]
                        )

                        if boolchange is False:
                            xmppobject.xmpplog(
                                "no significant change in inventory.",
                                type="deploy",
                                sessionname=sessionid,
                                priority=-1,
                                action="xmpplog",
                                who=strjidagent,
                                module="Notify | Inventory",
                                date=None,
                            )
                        else:
                            xmppobject.xmpplog(
                                "inventory changed",
                                type="deploy",
                                sessionname=sessionid,
                                priority=-1,
                                action="xmpplog",
                                who=strjidagent,
                                module="Notify | Inventory",
                                date=None,
                            )
                    except Exception as e:
                        xmppobject.xmpplog(
                            "Inventory error %s " % str(e),
                            type="deploy",
                            sessionname=sessionid,
                            priority=-1,
                            action="xmpplog",
                            who=strjidagent,
                            module="Notify | Inventory | Error",
                            date=None,
                        )
                        raise Exception(str(e))
                else:
                    raise Exception("Inventory file does not exist")
            else:
                logger.debug("Inventory sent directly to the inventory server")
        except Exception as e:
            dataerreur["data"]["msg"] = "Plugin inventory error %s : %s" % (
                dataerreur["data"]["msg"],
                str(e),
            )
            dataerreur["data"]["error_type"] = e.__class__.__name__
            dataerreur["data"]["error_detail"] = str(e)
            logger.exception(
                "Inventory failed, error sent to %s", xmppobject.sub_inventory
            )
            xmppobject.send_message(
                mto=xmppobject.sub_inventory, mbody=json.dumps(dataerreur), mtype="chat"
            )
            msg.append(dataerreur["data"]["msg"])
            for mesg in msg:
                xmppobject.xmpplog(
                    mesg,
                    type="deploy",
                    sessionname=sessionid,
                    priority=-1,
                    action="xmpplog",
                    who=strjidagent,
                    module="Notify | Inventory | Error",
                    date=None,
                )
            return
    elif sys.platform.startswith("darwin"):
        try:
            if hasattr(xmppobject.config, "inventorytag"):
                if xmppobject.config.inventorytag:
                    tag_options = ' --tag=%s' % xmppobject.config.inventorytag
            else:
                tag_options = ""
            # Passe le XML d'enrichissement (extensions navigateurs / Office
            # add-ins, USB, etc.) a glpi-inventory pour que GLPI recoive ces
            # donnees en plus de l'inventaire standard.
            additional = ""
            if namefilexml and os.path.exists(namefilexml):
                additional += ' --additional-content="%s"' % namefilexml

            for nbcmd in range(1, inventory_retry_count + 1):
                cmd = (
                    "/Applications/GLPI-Agent/bin/glpi-inventory "
                    "--backend-collect-timeout=%s%s%s > %s"
                    % (timeoutfusion, additional, tag_options, inventoryfile)
                )
                msg.append(cmd)
                logger.debug(
                    "Running inventory command %s, attempt %s", cmd.strip(), nbcmd
                )
                obj = utils.simplecommand(cmd)
                msg.append("Result return code %s: %s" % (obj["code"], obj["result"]))
                if obj["code"] == 0:
                    break
                timeoutfusion = timeoutfusion + inventory_retry_step
            for mesg in msg:
                xmppobject.xmpplog(
                    mesg,
                    type="deploy",
                    sessionname=sessionid,
                    priority=-1,
                    action="xmpplog",
                    who=strjidagent,
                    module="Notify | Inventory | Error",
                    date=None,
                )
            msg = []
            if obj["code"] != 0:
                raise ValueError(
                    "Inventory collector failed with return code %s" % obj["code"]
                )
            if not os.path.exists(inventoryfile) or os.path.getsize(inventoryfile) == 0:
                logger.warning(
                    "Inventory file %s is missing or empty, inventory not sent",
                    inventoryfile,
                )
                return
            try:
                result["data"]["inventory"], boolchange = compact_xml(inventoryfile)
                result["data"]["inventory"] = convert.compress_and_encode(
                    result["data"]["inventory"]
                )
                if boolchange is False:
                    xmppobject.xmpplog(
                        "no significant change in inventory.",
                        type="deploy",
                        sessionname=sessionid,
                        priority=-1,
                        action="xmpplog",
                        who=strjidagent,
                        module="Notify | Inventory",
                        date=None,
                    )
                else:
                    xmppobject.xmpplog(
                        "inventory changed",
                        type="deploy",
                        sessionname=sessionid,
                        priority=-1,
                        action="xmpplog",
                        who=strjidagent,
                        module="Notify | Inventory",
                        date=None,
                    )
            except Exception as e:
                xmppobject.xmpplog(
                    "Inventory error %s " % str(e),
                    type="deploy",
                    sessionname=sessionid,
                    priority=-1,
                    action="xmpplog",
                    who=strjidagent,
                    module="Notify | Inventory | Error",
                    date=None,
                )
                raise Exception(str(e))
        except Exception as e:
            dataerreur["data"]["msg"] = "Plugin inventory error %s : %s" % (
                dataerreur["data"]["msg"],
                str(e),
            )
            dataerreur["data"]["error_type"] = e.__class__.__name__
            dataerreur["data"]["error_detail"] = str(e)
            logger.exception(
                "Inventory failed, error sent to %s", xmppobject.sub_inventory
            )
            xmppobject.send_message(
                mto=xmppobject.sub_inventory, mbody=json.dumps(dataerreur), mtype="chat"
            )
            msg.append(dataerreur["data"]["msg"])
            for mesg in msg:
                xmppobject.xmpplog(
                    mesg,
                    type="deploy",
                    sessionname=sessionid,
                    priority=-1,
                    action="xmpplog",
                    who=strjidagent,
                    module="Notify | Inventory | Error",
                    date=None,
                )
            return

    if result["base64"] is True:
        result["data"] = base64.b64encode(json.dumps(result["data"]))

    if "inventory" not in result["data"]:
        dataerreur["data"]["msg"] = "Plugin inventory error %s : missing inventory payload" % (
            dataerreur["data"]["msg"],
        )
        dataerreur["data"]["error_type"] = "MissingInventoryPayload"
        dataerreur["data"]["error_detail"] = (
            "No 'inventory' key in result data after collection workflow"
        )
        if executed_commands:
            dataerreur["data"]["command_trace"] = executed_commands[-3:]
        logger.error(
            "Inventory collection produced no inventory, error sent to %s",
            xmppobject.sub_inventory,
        )
        xmppobject.send_message(
            mto=xmppobject.sub_inventory, mbody=json.dumps(dataerreur), mtype="chat"
        )
        return

    if data["forced"] == "forced" or boolchange:
        logger.info("Inventory sent to %s", xmppobject.sub_inventory)
        xmppobject.send_message(
            mto=xmppobject.sub_inventory, mbody=json.dumps(result), mtype="chat"
        )
        xmppobject.xmpplog(
            "inventory is injected",
            type="deploy",
            sessionname=sessionid,
            priority=-1,
            action="xmpplog",
            who=strjidagent,
            module="Notify | Inventory",
            date=None,
        )
        if sessionid.startswith("commandkiosk"):
            # Deadline to ensure that GLPI treatment is completed before requesting the date of inventory
            time.sleep(10)
            xmppobject.send_message_to_master(
                {"action": "resultkiosk", "data": {"subaction": "inventory"}}
            )
    else:
        xmppobject.xmpplog(
            "inventory is not injected",
            type="deploy",
            sessionname=sessionid,
            priority=-1,
            action="xmpplog",
            who=strjidagent,
            module="Notify | Inventory",
            date=None,
        )


def Setdirectorytempinfo():
    """
    This functions create a temporary directory.

    Returns:
    path directory INFO Temporaly
    """
    dirtempinfo = os.path.abspath(
        os.path.join(
            os.path.dirname(os.path.realpath(__file__)), "..", "lib", "INFOSTMP"
        )
    )
    if not os.path.exists(dirtempinfo):
        os.makedirs(dirtempinfo, mode=0o007)
    return dirtempinfo


def compact_xml(inputfile, graine=""):
    """prepare xml a envoyer et genere 1 finger print"""
    parser = ET.XMLParser(remove_blank_text=True, remove_comments=True)

    if isinstance(inputfile, str):
        inputfile = inputfile.encode(encoding="UTF-8")

    xmlTree = ET.parse(inputfile, parser=parser)
    query_nodes = xmlTree.xpath("/REQUEST/QUERY")
    if len(query_nodes) != 1:
        raise ValueError("Inventory XML missing /REQUEST/QUERY tag")

    query_value = "".join(query_nodes[0].itertext()).strip()
    if query_value.lower() != "inventory":
        raise ValueError(
            "Inventory XML has unexpected /REQUEST/QUERY value '%s'" % query_value
        )

    contentfile = ET.tostring(xmlTree, pretty_print=False).decode("utf-8")
    strinventorysave = '<?xml version="1.0" encoding="UTF-8" ?>' + contentfile
    utils.file_put_contents_w_a(inputfile, strinventorysave)
    # fingerprint
    listxpath = [
        "/REQUEST/CONTENT/ACCESSLOG",
        "/REQUEST/CONTENT/BIOS",
        "/REQUEST/CONTENT/OPERATINGSYSTEM",
        "/REQUEST/CONTENT/ENVS",
        "/REQUEST/CONTENT/PROCESSES",
        "/REQUEST/CONTENT/DRIVES",
        "/REQUEST/CONTENT/HARDWARE",
        "/REQUEST/CONTENT/CONTROLLERS",
        "/REQUEST/CONTENT/CPUS",
        "/REQUEST/CONTENT/VERSIONPROVIDER",
        "/REQUEST/CONTENT/INPUTS",
        "/REQUEST/CONTENT/LOCAL_GROUPS",
        "/REQUEST/CONTENT/LOCAL_USERS",
        "/REQUEST/CONTENT/VERSIONCLIENT",
        "/REQUEST/CONTENT/FIREWALL",
        "/REQUEST/DEVICEID",
        "/REQUEST/QUERY",
    ]
    for searchtag in listxpath:
        p = xmlTree.xpath(searchtag)
        for t in p:
            t.getparent().remove(t)
    strinventory = ET.tostring(xmlTree, pretty_print=True).decode("utf-8")
    # -----debug file compare------
    # namefilecompare = "%s.xml1" % inputfile
    # if os.path.exists(namefilecompare):
    # os.rename(namefilecompare, "%s.back" % namefilecompare)
    # utils.file_put_contents_w_a(namefilecompare, strinventory)
    # -----end debug file compare------
    if not isinstance(graine, str):
        graine = graine.encode(encoding="UTF-8")
    strbytes = strinventory + graine
    fingerprintinventory = hashlib.md5(strbytes.encode("utf-8")).hexdigest()
    # on recupere ancienne fingerprint
    manefilefingerprintinventory = os.path.join(
        Setdirectorytempinfo(), "fingerprintinventory"
    )
    oldfingerprintinventory = ""
    if os.path.exists(manefilefingerprintinventory):
        oldfingerprintinventory = utils.file_get_contents(manefilefingerprintinventory)
    utils.file_put_contents_w_a(manefilefingerprintinventory, fingerprintinventory)
    if fingerprintinventory == oldfingerprintinventory:
        logger.debug("Inventory unchanged, not sent")

        return strinventorysave, False
    return strinventorysave, True


def merge_additional_content(xml_files, output_file):
    """Fusionne plusieurs XML d'inventaire partiel en un seul fichier.

    glpi-agent n'accepte qu'un seul `--additional-content`.
    On regroupe donc le contenu de tous les <CONTENT> dans un <REQUEST> unique.

    Args:
        xml_files: liste de chemins de fichiers XML <REQUEST><CONTENT>...
        output_file: chemin du fichier fusionne a ecrire.

    Returns:
        Le chemin du fichier fusionne.
    """
    request = ET.Element("REQUEST")
    content = ET.SubElement(request, "CONTENT")
    for xml_file in xml_files:
        if not xml_file or not os.path.exists(xml_file):
            continue
        try:
            root = ET.parse(xml_file).getroot()
        except Exception as exc:
            logger.error(
                "Inventory additional content %s cannot be parsed: %s", xml_file, exc
            )
            continue
        src_content = root.find("CONTENT") if root.tag == "REQUEST" else root
        if src_content is None:
            continue
        # list() : lxml deplace les noeuds lors de l'append, on fige donc
        # la liste source avant d'iterer.
        for child in list(src_content):
            content.append(child)
    strxml = ET.tostring(request, encoding="utf-8", xml_declaration=True)
    with open(output_file, "wb") as f:
        f.write(strxml)
    return output_file


def collect_browser_extensions(xmppobject, existing_xml=""):
    """Collecte les extensions navigateurs et add-ins Office, et retourne le
    chemin d'un XML <SOFTWARES> destine a l'option `--additional-content`.

    S'appuie sur le script autonome script/inventory-extension.py (stdlib pure,
    multi-OS) lance avec `--format additional-content`.

    Si un XML d'enrichissement est deja present (existing_xml, ex. peripheriques
    USB/imprimantes via json_file_extend_inventory), les deux sont fusionnes en
    un seul fichier puisque l'agent n'accepte qu'un seul --additional-content.

    Returns:
        Le chemin du XML a injecter, ou existing_xml inchange si la collecte echoue.
    """
    logger.debug("Collecting browser extensions and Office add-ins")
    script_path = os.path.abspath(
        os.path.join(
            os.path.dirname(os.path.realpath(__file__)),
            "..",
            "script",
            "inventory-extension.py",
        )
    )
    if not os.path.exists(script_path):
        logger.error("Browser extensions inventory script not found at %s", script_path)
        return existing_xml

    # Interpreteur Python : dans un service Windows, sys.executable vaut souvent
    # medulla.exe / pythonservice.exe (et non un interpreteur capable de lancer
    # un script). On bascule alors sur python.exe situe a cote.
    python_exe = sys.executable
    if sys.platform == "win32" and not os.path.basename(
        python_exe
    ).lower().startswith("python"):
        for cand in (
            os.path.join(os.path.dirname(python_exe), "python.exe"),
            os.path.join(sys.prefix, "python.exe"),
            os.path.join(sys.exec_prefix, "python.exe"),
        ):
            if os.path.exists(cand):
                python_exe = cand
                break
    logger.debug(
        "Browser extensions inventory uses Python interpreter %s (sys.executable is %s)",
        python_exe,
        sys.executable,
    )

    browserext_xml = os.path.join(pulseTempDir(), "browserext_inventory.xml")
    cmd = '"%s" "%s" --format additional-content -o "%s"' % (
        python_exe,
        script_path,
        browserext_xml,
    )

    # macOS : l'agent tourne en LaunchDaemon root sans permission TCC pour
    # lire ~user/Library. Sans le domaine gui/<uid> du console user, le script
    # trouve zero extension (acces silencieusement refuses par _safe_iterdir).
    # `launchctl asuser <uid>` place le process dans gui/<uid> et lui donne
    # les permissions TCC/GUI du user ; l'EUID reste root donc pas besoin de
    # `sudo -u` derriere (qui bloquait sur un prompt password sans TTY).
    if sys.platform.startswith("darwin"):
        try:
            r = utils.simplecommand('stat -f "%Su" /dev/console')
            console_user = (r.get("result") or [""])[0].strip()
        except Exception:
            console_user = ""
        if console_user and console_user not in ("root", "loginwindow", "_mbsetupuser"):
            try:
                import pwd
                uid = pwd.getpwnam(console_user).pw_uid
                cmd = 'launchctl asuser %d "%s" "%s" --format additional-content -o "%s"' % (
                    uid, python_exe, script_path, browserext_xml,
                )
            except Exception as exc:
                logger.warning(
                    "Browser extensions inventory will run as root, console user lookup failed: %s",
                    exc,
                )

    logger.debug("Running browser extensions inventory command %s", cmd)
    # The file of a previous run must not be sent again when nothing is found now
    if os.path.exists(browserext_xml):
        os.remove(browserext_xml)
    try:
        obj = utils.simplecommand(cmd)
    except Exception as exc:
        logger.error(
            "Browser extensions inventory script could not be started: %s", exc
        )
        return existing_xml

    if not os.path.exists(browserext_xml):
        # The script writes no file when it finds nothing
        if obj.get("code") == 0:
            logger.debug("No browser extension or Office add-in found")
        else:
            logger.warning(
                "Browser extensions inventory failed, script returned code %s",
                obj.get("code"),
            )
        return existing_xml

    # Fusion avec un eventuel enrichissement deja present (USB/imprimantes...).
    if existing_xml and os.path.exists(existing_xml):
        merged_xml = os.path.join(pulseTempDir(), "additional_content.xml")
        return merge_additional_content(
            [existing_xml, browserext_xml], merged_xml
        )
    return browserext_xml


def extend_xmlfile(xmppobject):
    """
    generation xml extend from json
    """
    datafile = utils.file_get_contents(xmppobject.config.json_file_extend_inventory)
    datafile = datafile.replace("\n", "")
    dataStripped = [x.strip() for x in datafile.split(",") if x.strip() != ""]
    dataFileCleaned = ",".join(dataStripped)
    dataFileCleaned = dataFileCleaned.replace("},]", "}]")
    dataFileCleaned = dataFileCleaned.replace("    ", " ")
    dataFileCleaned = dataFileCleaned.replace("  ", " ")
    data = json.loads(dataFileCleaned)
    if "action" in data:
        if data["action"] == "HwInfo":
            """add printer"""
            xmlstring = """
                           <REQUEST>
                           <CONTENT>"""
            if "peripherals" in data and data["peripherals"]:
                # Some peripherals must be added.
                for printer in data["peripherals"]:
                    # add printer
                    xmlstring = xmlstring + usbdevice_string(
                        data["terminal"],
                        "%s@%s@%s@%s@%s"
                        % (
                            data["terminal"],
                            printer["type"],
                            printer["serial"],
                            printer["manufacturer"],
                            printer["model"],
                        ),
                        printer["serial"],
                        printer["manufacturer"],
                        productid=printer["pid"],
                        vendorid=printer["vid"],
                        firmware=printer["firmware"],
                    )

            xmlstring = (
                xmlstring
                + """\n</CONTENT>
            </REQUEST>"""
            )
            return xmlstring


def usbdevice_string(
    terminal,
    name,
    serial,
    manufacturer,
    productid="",
    vendorid="",
    caption=None,
    classname=None,
    subclass=None,
    firmware="",
):
    if caption is None:
        caption = "%s@%s" % (name, terminal)

    if firmware != "":
        caption = "%s@%s" % (caption, firmware)
        name = "%s@%s" % (name, firmware)
    xmlprinter = """\n<USBDEVICES>
    <CAPTION>%s</CAPTION>
    <NAME>%s</NAME>
    <MANUFACTURER>%s</MANUFACTURER>
    <SERIAL>%s</SERIAL>
    <PRODUCTID>%s</PRODUCTID>
    <VENDORID>%s</VENDORID>
    <COMMENT>%s</COMMENT>
    """ % (
        caption.strip(),
        name.strip(),
        manufacturer.strip(),
        serial.strip(),
        productid.strip(),
        vendorid.strip(),
        firmware.strip(),
    )
    if classname is not None:
        xmlprinter = "%s\n<CLASS>%s</CLASS>" % (xmlprinter, classname)
        if subclass is not None:
            xmlprinter = "%s\n<SUBCLASS>%s</SUBCLASS>" % (xmlprinter, subclass)
    return "%s\n</USBDEVICES>" % (xmlprinter)


def printer_string(
    terminal,
    name,
    serial,
    description=None,
    driver=None,
    port="USB",
    network=None,
    printprocessor=None,
    resolution=None,
    shared=None,
    status=None,
    firmware="",
):
    if driver is None:
        driver = "%s@%s" % (name, terminal)
    if description is None:
        description = "%s@%s@%s@%s" % (name, serial, terminal, firmware)
    if firmware != "":
        description = "%s@%s" % (description, firmware)
        driver = "%s@%s" % (driver, firmware)
    xmlprinter = """\n<PRINTERS>
    <DRIVER>%s</DRIVER>
    <NAME>%s</NAME>
    <SERIAL>%s</SERIAL>
    <DESCRIPTION>%s</DESCRIPTION>
    <PORT>%s</PORT>""" % (
        driver,
        name,
        serial,
        description,
        port,
    )
    if network is not None:
        xmlprinter = " %s\n<NETWORK>%s</NETWORK>" % (xmlprinter, network)
    if printprocessor is not None:
        xmlprinter = "%s\n<PRINTPROCESSOR>%s</PRINTPROCESSOR>" % (
            xmlprinter,
            printprocessor,
        )
    if resolution is not None:
        xmlprinter = "%s\n<RESOLUTION>%s</RESOLUTION>" % (xmlprinter, resolution)
    if shared is not None:
        xmlprinter = "%s\n<SHARED>%s</SHARED>" % (xmlprinter, shared)
    if status is not None:
        xmlprinter = "%s\n<STATUS>%s</STATUS>" % (xmlprinter, status)
    return "%s\n</PRINTERS>" % (xmlprinter)
