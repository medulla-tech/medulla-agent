"""
Test : le plugin guacamole du relais signale-t-il tout de suite une connexion DIRECTE ?

    python3 test/test_guacamole_direct.py

La console web (medulla #785) attend la ligne GUACAMOLE_TUNNEL_READY dans le journal de la
session `waitid` avant d'ouvrir Guacamole. En connexion directe (hostname != localhost), il n'y
a pas de tunnel : le plugin doit ecrire la ligne immediatement, sinon la console attend tout
le delai reversessh_timeout.
"""
import importlib.util
import os
import sys
import types

ICI = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.join(ICI, "..", "pulse_xmpp_agent", "plugins_common", "plugin_guacamole.py")

# Faux modules importes par le plugin
lib = types.ModuleType("lib")
utils = types.ModuleType("lib.utils")
utils.set_logging_level = lambda f: f
lib.utils = utils
sys.modules["lib"] = lib
sys.modules["lib.utils"] = utils


class Curseur:
    def __init__(self, hostname):
        self.hostname = hostname
        self.dernier = None

    def execute(self, sql):
        self.dernier = sql

    def fetchall(self):
        if "'hostname'" in self.dernier:
            return [(self.hostname,)]
        return [("5900",)]


def faux_mysqldb(hostname):
    m = types.ModuleType("MySQLdb")
    m.Error = Exception
    m.connect = lambda **k: types.SimpleNamespace(cursor=lambda: Curseur(hostname), close=lambda: None)
    sys.modules["MySQLdb"] = m


class Relais:
    def __init__(self):
        self.journal = []
        self.messages = []
        self.config = types.SimpleNamespace(
            agenttype="relayserver", guacamole_dbhost="localhost", guacamole_dbuser="u",
            guacamole_dbpasswd="p", guacamole_dbname="guacamole")
        self.boundjid = types.SimpleNamespace(bare="rspulse@pulse")

    def xmpplog(self, text, **k):
        self.journal.append((text, k.get("sessionname")))

    def send_message(self, **k):
        self.messages.append(k)


def charger():
    spec = importlib.util.spec_from_file_location("plugin_guacamole", PLUGIN)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def appel(hostname, waitid="guacwait0123456789abcdef"):
    faux_mysqldb(hostname)
    mod = charger()
    mod._watch_tunnel = lambda *a, **k: None  # pas de surveillance reelle du port
    relais = Relais()
    data = {"cux_id": "654", "cux_type": "RDP", "uuid": "UUID101", "jidmachine": "poste@pulse/x"}
    if waitid:
        data["waitid"] = waitid
    mod.action(relais, "guacamole", "guacamole0001", data, {"from": "master@pulse/MASTER", "to": "rspulse@pulse/mainrelay"}, {})
    return relais


erreurs = 0

r = appel("192.0.2.10")
lignes = [t for t, s in r.journal if t.startswith("GUACAMOLE_TUNNEL_READY") and s == "guacwait0123456789abcdef"]
if lignes:
    print("OK  connexion directe : %s" % lignes[0])
else:
    print("KO  connexion directe : aucune ligne GUACAMOLE_TUNNEL_READY dans le journal %s" % r.journal)
    erreurs += 1
if r.messages:
    print("KO  connexion directe : un tunnel inverse a ete demande au poste")
    erreurs += 1

r = appel("192.0.2.10", waitid=None)
if not r.journal:
    print("OK  connexion directe sans waitid (ancienne console) : rien n'est ecrit")
else:
    print("KO  connexion directe sans waitid : %s" % r.journal)
    erreurs += 1

r = appel("localhost")
if r.messages and not any(t.startswith("GUACAMOLE_TUNNEL_READY") for t, s in r.journal):
    print("OK  connexion par tunnel : tunnel inverse demande, pas de signal immediat")
else:
    print("KO  connexion par tunnel : messages=%d journal=%s" % (len(r.messages), r.journal))
    erreurs += 1

print("%d erreur(s)" % erreurs)
sys.exit(1 if erreurs else 0)
