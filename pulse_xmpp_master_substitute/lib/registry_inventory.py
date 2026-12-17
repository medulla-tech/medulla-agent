# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2026 NATSU SAS (Medulla-Tech)
# SPDX-License-Identifier: GPL-3.0-or-later

"""
Clés de registre Windows remontées avec l'inventaire.

La liste de référence est définie une seule fois sur le serveur, dans
/etc/mmc/plugins/inventoryconf.ini (section [parameters]) ; le fichier
inventoryconf.ini.local, s'il existe, est prioritaire. Si aucun de ces fichiers
ne définit de clé (substitut installé sur une autre machine que la console),
la section [inventory] de la configuration du substitut est utilisée.

Format d'une entrée :
    reg_key_N = HIVE\\chemin\\de\\la\\cle\\NomDeLaValeur|Libellé

Le libellé est facultatif ; sans libellé, le nom de la valeur est utilisé.
max_key_index n'est plus nécessaire : toutes les entrées reg_key_N sont lues.

L'empreinte calculée ici doit rester identique à celle de
pulse_xmpp_agent/pluginsmachine/plugin_inventory.py (registry_fingerprint).
"""

import configparser
import hashlib
import json
import logging
import os
import re

logger = logging.getLogger()

INVENTORYCONF_PATH = "/etc/mmc/plugins/inventoryconf.ini"
REGISTRY_COLLECT_NAME = "PulseRegistryCollects"
_REG_KEY_RE = re.compile(r"^reg_key_(\d+)$", re.IGNORECASE)


def normalize_registry_entry(entry):
    """Retire les espaces et guillemets autour d'une entrée."""
    return str(entry).strip().strip('"').strip()


def split_registry_entry(entry):
    """
    Sépare une entrée "HIVE\\chemin\\Valeur|Libellé".

    Returns:
        tuple (chemin complet sans libellé, nom de la valeur, libellé)
    """
    entry = normalize_registry_entry(entry)
    label = ""
    if "|" in entry:
        entry, label = entry.rsplit("|", 1)
    full_path = entry.strip().strip('"').strip()
    value_name = full_path.split("\\")[-1]
    label = label.strip() or value_name
    return full_path, value_name, label


def registry_fingerprint(keys, current_user=""):
    """Empreinte stable de la liste (ordre conservé) et de current_user."""
    canonical = json.dumps(
        {
            "keys": [normalize_registry_entry(k) for k in keys],
            "current_user": (current_user or "").strip(),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _keys_from_parser(parser, section):
    keys = []
    if not parser.has_section(section):
        return keys, ""
    numbered = []
    for option, value in parser.items(section):
        match = _REG_KEY_RE.match(option)
        if match and normalize_registry_entry(value):
            numbered.append((int(match.group(1)), normalize_registry_entry(value)))
    numbered.sort(key=lambda item: item[0])
    for _, value in numbered:
        if value not in keys:
            keys.append(value)
    current_user = ""
    if parser.has_option(section, "current_user"):
        current_user = parser.get(section, "current_user").strip()
    return keys, current_user


def load_server_registry_conf(config=None, path=INVENTORYCONF_PATH):
    """
    Liste de référence des clés de registre.

    Returns:
        dict {"keys": [...], "current_user": str, "fingerprint": str, "source": str}
    """
    keys, current_user, source = [], "", "none"
    files = [f for f in (path, path + ".local") if os.path.isfile(f)]
    if files:
        parser = configparser.ConfigParser(interpolation=None)
        parser.optionxform = str
        try:
            parser.read(files, encoding="utf-8")
            keys, current_user = _keys_from_parser(parser, "parameters")
            if keys:
                source = os.path.basename(files[-1])
        except configparser.Error as exc:
            logger.error("Registry inventory: unable to read %s: %s", files, exc)
            keys, current_user = [], ""

    if not keys and config is not None:
        for value in getattr(config, "arraykeys", []) or []:
            value = normalize_registry_entry(value)
            if value and value not in keys:
                keys.append(value)
        current_user = getattr(config, "registry_current_user", "") or ""
        if keys:
            source = "substitute [inventory]"

    return {
        "keys": keys,
        "current_user": current_user,
        "fingerprint": registry_fingerprint(keys, current_user),
        "source": source,
    }


def build_registry_payload(conf, only_update=False):
    """Données envoyées à l'agent dans l'action inventory."""
    payload = {
        "registry_keys": {
            "keys": list(conf["keys"]),
            "current_user": conf["current_user"],
            "fingerprint": conf["fingerprint"],
        }
    }
    if only_update:
        payload["registry_keys_only"] = True
    return payload


# --------------------------------------------------------------------------
# Définitions de collecte dans GLPI (glpi_plugin_*_collects_registries)
# Utilisées par les modules Glpi100, Glpi110 et Itsmng21 du substitut.
# --------------------------------------------------------------------------


def _glpi_path(full_path):
    """Découpe un chemin en (ruche, chemin au format historique, nom de valeur)."""
    parts = full_path.split("\\")
    hive = parts[0]
    value_name = parts[-1]
    path = "\\".join(parts[1:-1])
    return hive, "/" + path + "/", value_name


def _fk_column(table, suffix):
    """Nom de la colonne clé étrangère selon le plugin (fusion/glpi inventory)."""
    if table is None:
        return None
    for candidate in (
        "plugin_glpiinventory_%s" % suffix,
        "plugin_fusioninventory_%s" % suffix,
    ):
        if candidate in table.c:
            return candidate
    return None


def get_registry_collect_id(session, Registries, full_key):
    """Identifiant de la définition de collecte d'une clé, ou None."""
    full_path, _, _ = split_registry_entry(full_key)
    hive, path, value_name = _glpi_path(full_path)
    row = (
        session.query(Registries)
        .filter_by(hive=hive, path=path, key=value_name)
        .first()
    )
    return row.id if row is not None else None


def add_registry_collect(
    session, Collects, Registries, collects_table, registries_table, full_key, label
):
    """
    Crée la définition de collecte d'une clé (et la collecte
    PulseRegistryCollects si elle n'existe pas).

    Returns:
        int identifiant de la définition, ou None
    """
    full_path, _, default_label = split_registry_entry(full_key)
    hive, path, value_name = _glpi_path(full_path)
    fk_collect = _fk_column(registries_table, "collects_id")
    if fk_collect is None:
        logger.error(
            "Registry inventory: collects_id column not found in %s",
            getattr(registries_table, "name", "registries table"),
        )
        return None

    collect = session.query(Collects).filter_by(name=REGISTRY_COLLECT_NAME).first()
    if collect is None:
        collect = Collects()
        values = {
            "name": REGISTRY_COLLECT_NAME,
            "entities_id": 0,
            "is_recursive": 1,
            "type": "registry",
            "is_active": 1,
            "comment": "Medulla registry inventory",
        }
        for column, value in values.items():
            if column in collects_table.c:
                setattr(collect, column, value)
        session.add(collect)
        session.flush()
        logger.info("Registry inventory: collect %s created", REGISTRY_COLLECT_NAME)

    registry = Registries()
    registry.name = (label or default_label)[:255]
    registry.hive = hive
    registry.path = path
    registry.key = value_name
    setattr(registry, fk_collect, collect.id)
    session.add(registry)
    session.commit()
    session.flush()
    logger.info(
        "Registry inventory: collect definition created for %s (%s)",
        full_path,
        registry.name,
    )
    return registry.id
