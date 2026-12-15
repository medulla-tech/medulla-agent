# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2026 NATSU SAS (Medulla-Tech)
# SPDX-License-Identifier: GPL-3.0-or-later
"""
Droits NTFS du dossier des paquets de déploiement (Windows).

Les paquets sont déposés dans <Medulla>\\var\\tmp\\packages puis exécutés
par l'agent. Seul le compte pulseuser (qui reçoit les paquets par SSH/rsync) a besoin d'y
écrire : il reçoit le droit Modifier. Le groupe Utilisateurs garde la lecture
héritée de Program Files.
"""

import logging
import subprocess
import sys

logger = logging.getLogger()

USERS_SID = "*S-1-5-32-545"
TRANSFER_ACCOUNT = "pulseuser"
_done = set()


def _icacls(args):
    # Liste d'arguments, sans shell : pas d'injection possible via le chemin
    return subprocess.run(
        ["icacls"] + args,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=300,
    )


def secure_packages_dir(path):
    """
    Retire le contrôle total du groupe Utilisateurs et donne Modifier au seul
    compte de transfert. Fait une fois par démarrage de l'agent.
    """
    if not sys.platform.startswith("win") or path in _done:
        return
    try:
        res = _icacls([path, "/remove:g", USERS_SID, "/T", "/C", "/Q"])
        if res.returncode != 0:
            logger.warning(
                "Write access of the Users group could not be removed from the packages folder %s: %s",
                path,
                res.stdout.strip(),
            )
        res = _icacls([path, "/grant", "%s:(OI)(CI)M" % TRANSFER_ACCOUNT, "/C", "/Q"])
        if res.returncode != 0:
            # pulseuser pas encore créé : on réessaiera au prochain démarrage
            logger.warning(
                "Write access could not be granted to %s on the packages folder %s: %s",
                TRANSFER_ACCOUNT,
                path,
                res.stdout.strip(),
            )
            return
        _done.add(path)
        logger.debug(
            "Packages folder %s secured, write access limited to %s",
            path,
            TRANSFER_ACCOUNT,
        )
    except Exception:
        logger.exception("Packages folder %s could not be secured", path)
