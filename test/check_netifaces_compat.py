# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2026 NATSU SAS (Medulla-Tech)
# SPDX-License-Identifier: GPL-3.0-or-later
"""
Compare lib/netifaces_compat.py au vrai netifaces sur le poste courant.

À lancer sur un poste où l'agent est installé (netifaces_plus présent),
dans une invite administrateur :

    "C:\\Program Files\\Python3\\python.exe" check_netifaces_compat.py

Sous Linux/macOS : python3 check_netifaces_compat.py <dossier pulse_xmpp_agent>

Code retour 0 si les résultats sont identiques, 1 sinon.
"""

import os
import sys


def agent_dir():
    if len(sys.argv) > 1:
        return sys.argv[1]
    if sys.platform.startswith("win"):
        return r"C:\Program Files\Python3\Lib\site-packages\pulse_xmpp_agent"
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "pulse_xmpp_agent")


sys.path.insert(0, agent_dir())
import netifaces as real  # noqa: E402
from lib import netifaces_compat as compat  # noqa: E402

errors = 0


def check(label, a, b):
    global errors
    if a != b:
        errors += 1
        print("ÉCART %s\n  netifaces : %r\n  compat    : %r" % (label, a, b))


check("constantes AF_INET/AF_INET6/AF_LINK",
      (real.AF_INET, real.AF_INET6, real.AF_LINK),
      (compat.AF_INET, compat.AF_INET6, compat.AF_LINK))
check("interfaces()", sorted(real.interfaces()), sorted(compat.interfaces()))
for name in real.interfaces():
    try:
        r = real.ifaddresses(name)
        c = compat.ifaddresses(name)
    except ValueError as e:
        check("ifaddresses(%s)" % name, "ok", str(e))
        continue
    for fam, label in ((real.AF_INET, "IPv4"), (real.AF_LINK, "MAC"), (real.AF_INET6, "IPv6")):
        check("%s %s" % (name, label), r.get(fam), c.get(fam))
check("gateways()['default']", real.gateways().get("default"), compat.gateways().get("default"))

print("Interfaces comparées : %d" % len(real.interfaces()))
print("RÉSULTAT : %s" % ("identique" if errors == 0 else "%d écart(s)" % errors))
sys.exit(1 if errors else 0)
