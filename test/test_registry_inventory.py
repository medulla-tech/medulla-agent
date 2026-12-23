# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2026 NATSU SAS (Medulla-Tech)
# SPDX-License-Identifier: GPL-3.0-or-later

"""
Tests de la remontée des clés de registre dans l'inventaire.

Lancement : python3 -m unittest test/test_registry_inventory.py
(depuis la racine du dépôt ; aucune dépendance de l'agent n'est requise)
"""

import ast
import base64
import json
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "pulse_xmpp_master_substitute"))

from lib import registry_inventory as server  # noqa: E402

AGENT_PLUGIN = os.path.join(
    ROOT, "pulse_xmpp_agent", "pluginsmachine", "plugin_inventory.py"
)
def read_source(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


AGENT_FUNCTIONS = (
    "split_registry_entry",
    "registry_fingerprint",
    "_registry_cache_path",
    "_store_registry_keys",
    "_load_cached_registry_keys",
    "_legacy_registry_keys",
    "resolve_registry_keys",
    "read_registry_value",
)


def load_agent_helpers(confdir, fake_winreg=None):
    """Charge les fonctions du plugin agent sans ses dépendances (slixmpp, lxml...)."""
    tree = ast.parse(read_source(AGENT_PLUGIN))
    body = [
        node
        for node in tree.body
        if (isinstance(node, ast.FunctionDef) and node.name in AGENT_FUNCTIONS)
        or (
            isinstance(node, ast.Assign)
            and any(getattr(t, "id", "") == "REGISTRY_KEYS_CACHE" for t in node.targets)
        )
    ]
    module = ast.Module(body=body, type_ignores=[])
    namespace = {
        "json": json,
        "os": os,
        "hashlib": __import__("hashlib"),
        "subprocess": __import__("subprocess"),
        "logger": mock.MagicMock(),
        "directoryconffile": lambda: confdir,
        "winreg": fake_winreg,
    }
    exec(compile(module, AGENT_PLUGIN, "exec"), namespace)
    return types.SimpleNamespace(**namespace)


class FakeWinreg:
    HKEY_LOCAL_MACHINE = "HKLM"
    HKEY_USERS = "HKU"
    HKEY_CLASSES_ROOT = "HKCR"
    HKEY_CURRENT_CONFIG = "HKCC"
    KEY_READ = 1
    KEY_WOW64_64KEY = 256
    KEY_WOW64_32KEY = 512

    def __init__(self, values):
        # values: {(hive, path, view): {name: value}}
        self.values = values
        self.opened = []

    def OpenKey(self, hive, path, reserved, access):
        view = access & (self.KEY_WOW64_64KEY | self.KEY_WOW64_32KEY)
        self.opened.append((hive, path, view))
        if (hive, path, view) not in self.values:
            raise FileNotFoundError("absent")
        return (hive, path, view)

    def QueryValueEx(self, key, name):
        try:
            return self.values[key][name], 1
        except KeyError:
            raise FileNotFoundError(name)

    def CloseKey(self, key):
        pass


LUA = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA"


class SplitAndFingerprint(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.agent = load_agent_helpers(self.tmp)

    def test_split_with_label(self):
        for impl in (server.split_registry_entry, self.agent.split_registry_entry):
            self.assertEqual(
                impl(' "%s|LUAEnabled" ' % LUA), (LUA, "EnableLUA", "LUAEnabled")
            )

    def test_split_without_label(self):
        for impl in (server.split_registry_entry, self.agent.split_registry_entry):
            self.assertEqual(impl(LUA), (LUA, "EnableLUA", "EnableLUA"))

    def test_fingerprint_identical_agent_and_server(self):
        keys = [LUA + "|LUAEnabled", r"HKEY_CURRENT_USER\Software\App\Mode"]
        for user in ("", "admin"):
            self.assertEqual(
                server.registry_fingerprint(keys, user),
                self.agent.registry_fingerprint(keys, user),
            )
        self.assertNotEqual(
            server.registry_fingerprint(keys), server.registry_fingerprint(keys[::-1])
        )


class ServerConf(unittest.TestCase):
    def write(self, path, text):
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)

    def test_ini_and_local_without_max_key_index(self):
        tmp = tempfile.mkdtemp()
        ini = os.path.join(tmp, "inventoryconf.ini")
        self.write(ini, "[parameters]\n# reg_key_1 = commented\n")
        self.write(
            ini + ".local",
            "[parameters]\nreg_key_10 = B\\x\\Second|S\nreg_key_2 = A\\x\\First%%|F\n"
            "max_key_index = 1\ncurrent_user = user1\n",
        )
        conf = server.load_server_registry_conf(path=ini)
        self.assertEqual(conf["keys"], ["A\\x\\First%%|F", "B\\x\\Second|S"])
        self.assertEqual(conf["current_user"], "user1")
        self.assertEqual(conf["source"], "inventoryconf.ini.local")

    def test_fallback_to_substitute_config(self):
        cfg = types.SimpleNamespace(arraykeys=[LUA + "|LUA"], registry_current_user="")
        conf = server.load_server_registry_conf(cfg, path="/nonexistent/inv.ini")
        self.assertEqual(conf["keys"], [LUA + "|LUA"])
        self.assertEqual(conf["source"], "substitute [inventory]")

    def test_empty(self):
        conf = server.load_server_registry_conf(None, path="/nonexistent/inv.ini")
        self.assertEqual(conf["keys"], [])
        self.assertEqual(conf["fingerprint"], server.registry_fingerprint([], ""))

    def test_payload(self):
        conf = server.load_server_registry_conf(
            types.SimpleNamespace(arraykeys=[LUA]), path="/nonexistent"
        )
        payload = server.build_registry_payload(conf, only_update=True)
        self.assertTrue(payload["registry_keys_only"])
        self.assertEqual(payload["registry_keys"]["keys"], [LUA])


class AgentResolve(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.agent = load_agent_helpers(self.tmp)
        self.xmpp = types.SimpleNamespace(
            config=types.SimpleNamespace(
                reg_key_1=LUA + "|LUA", reg_key_3="X\\y\\Z", max_key_index="2"
            )
        )

    def test_legacy_respects_max_key_index(self):
        conf = self.agent.resolve_registry_keys(self.xmpp, {})
        self.assertEqual(conf["keys"], [LUA + "|LUA"])
        self.assertEqual(conf["source"], "inventory.ini")

    def test_pushed_list_is_cached_then_reused(self):
        pushed = {"registry_keys": {"keys": ["A\\b\\C|c"], "current_user": "u"}}
        conf = self.agent.resolve_registry_keys(self.xmpp, pushed)
        self.assertEqual(conf["source"], "server")
        self.assertEqual(
            conf["fingerprint"], server.registry_fingerprint(["A\\b\\C|c"], "u")
        )
        again = self.agent.resolve_registry_keys(self.xmpp, {"forced": "forced"})
        self.assertEqual(again["source"], "cache")
        self.assertEqual(again["keys"], ["A\\b\\C|c"])
        self.assertEqual(again["fingerprint"], conf["fingerprint"])

    def test_empty_pushed_list_overrides_legacy(self):
        self.agent.resolve_registry_keys(self.xmpp, {"registry_keys": {"keys": []}})
        conf = self.agent.resolve_registry_keys(self.xmpp, {})
        self.assertEqual(conf["keys"], [])
        self.assertEqual(conf["source"], "cache")


class AgentReadRegistry(unittest.TestCase):
    def test_reads_64bit_view_first_then_32bit(self):
        path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
        fake = FakeWinreg({("HKLM", path, 512): {"EnableLUA": 1}})
        agent = load_agent_helpers(tempfile.mkdtemp(), fake)
        self.assertEqual(agent.read_registry_value(LUA), "1")
        self.assertEqual([o[2] for o in fake.opened], [256, 512])

    def test_multi_sz_and_missing(self):
        fake = FakeWinreg({("HKLM", r"SOFTWARE\App", 256): {"List": ["a", "b"]}})
        agent = load_agent_helpers(tempfile.mkdtemp(), fake)
        self.assertEqual(agent.read_registry_value(r"HKLM\SOFTWARE\App\List"), "a;b")
        self.assertIsNone(agent.read_registry_value(r"HKLM\SOFTWARE\App\Missing"))

    def test_hkcu_without_user(self):
        agent = load_agent_helpers(tempfile.mkdtemp(), FakeWinreg({}))
        self.assertIsNone(agent.read_registry_value(r"HKEY_CURRENT_USER\Software\A\B"))


class SubstituteDecoding(unittest.TestCase):
    """Le format envoyé par l'agent est bien relu par le substitut."""

    def test_round_trip(self):
        reginventory = {
            "info": {"max_key_index": 2},
            "reg_key_1": {"key": LUA, "label": "LUAEnabled", "value": "1"},
            # ancien agent : libellé dans la clé, pas de champ label
            "reg_key_2": {"key": LUA + "|Old", "value": '"0"'},
        }
        encoded = base64.b64encode(json.dumps(reginventory).encode("utf-8")).decode(
            "ascii"
        )
        decoded = json.loads(base64.b64decode(encoded))
        tree = ast.parse(
            read_source(
                os.path.join(
                    ROOT,
                    "pulse_xmpp_master_substitute",
                    "pluginsmastersubstitute",
                    "plugin_resultinventory.py",
                )
            )
        )
        func = [
            n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_registry_entries"
        ]
        ns = {"split_registry_entry": server.split_registry_entry}
        exec(compile(ast.Module(body=func, type_ignores=[]), "x", "exec"), ns)
        self.assertEqual(
            ns["_registry_entries"](decoded),
            [
                (LUA, "EnableLUA", "LUAEnabled", "1"),
                (LUA, "EnableLUA", "Old", "0"),
            ],
        )


class GlpiCollectDefinitions(unittest.TestCase):
    """Création des définitions de collecte (tables GLPI Inventory et FusionInventory)."""

    def run_case(self, plugin):
        try:
            import sqlalchemy as sa
            from sqlalchemy.orm import registry, sessionmaker
        except ImportError:
            self.skipTest("SQLAlchemy absent")
        engine = sa.create_engine("sqlite://")
        with engine.begin() as conn:
            conn.exec_driver_sql(
                "CREATE TABLE glpi_plugin_%s_collects (id INTEGER PRIMARY KEY,"
                " name VARCHAR(255), entities_id INT, is_recursive INT, type VARCHAR(255),"
                " is_active INT, comment TEXT)" % plugin
            )
            conn.exec_driver_sql(
                "CREATE TABLE glpi_plugin_%s_collects_registries (id INTEGER PRIMARY KEY,"
                " name VARCHAR(255), plugin_%s_collects_id INT, hive VARCHAR(255),"
                " path TEXT, key VARCHAR(255))" % (plugin, plugin)
            )
        metadata = sa.MetaData()
        collects = sa.Table(
            "glpi_plugin_%s_collects" % plugin, metadata, autoload_with=engine
        )
        registries = sa.Table(
            "glpi_plugin_%s_collects_registries" % plugin, metadata, autoload_with=engine
        )

        class Collects(object):
            pass

        class Registries(object):
            pass

        mapper = registry()
        mapper.map_imperatively(Collects, collects)
        mapper.map_imperatively(Registries, registries)
        session = sessionmaker(bind=engine)()
        self.addCleanup(engine.dispose)
        self.addCleanup(session.close)

        self.assertIsNone(server.get_registry_collect_id(session, Registries, LUA))
        new_id = server.add_registry_collect(
            session, Collects, Registries, collects, registries, LUA + "|LUA", ""
        )
        self.assertTrue(new_id)
        self.assertEqual(
            server.get_registry_collect_id(session, Registries, LUA + "|other"), new_id
        )
        second = server.add_registry_collect(
            session, Collects, Registries, collects, registries,
            r"HKEY_LOCAL_MACHINE\SOFTWARE\App\Version", "Version appli",
        )
        rows = session.query(Registries).order_by(Registries.id).all()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0].name, "LUA")
        self.assertEqual(rows[0].hive, "HKEY_LOCAL_MACHINE")
        self.assertEqual(
            rows[0].path, "/SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System/"
        )
        self.assertEqual(rows[0].key, "EnableLUA")
        self.assertEqual(rows[1].id, second)
        collect_rows = session.query(Collects).all()
        self.assertEqual(len(collect_rows), 1)
        self.assertEqual(collect_rows[0].name, server.REGISTRY_COLLECT_NAME)
        self.assertEqual(
            getattr(rows[0], "plugin_%s_collects_id" % plugin), collect_rows[0].id
        )

    def test_glpiinventory(self):
        self.run_case("glpiinventory")

    def test_fusioninventory(self):
        self.run_case("fusioninventory")


class SubstituteFingerprintPolicy(unittest.TestCase):
    """Quand le substitut renvoie-t-il la liste à l'agent ?"""

    def load(self, server_keys):
        tree = ast.parse(
            read_source(
                os.path.join(
                    ROOT,
                    "pulse_xmpp_master_substitute",
                    "pluginsmastersubstitute",
                    "plugin_resultinventory.py",
                )
            )
        )
        func = [
            n
            for n in tree.body
            if isinstance(n, ast.FunctionDef) and n.name == "check_registry_keys_fingerprint"
        ]
        sent = []
        conf = {
            "keys": server_keys,
            "current_user": "",
            "fingerprint": server.registry_fingerprint(server_keys),
            "source": "test",
        }
        ns = {
            "load_server_registry_conf": lambda config: conf,
            "build_registry_payload": server.build_registry_payload,
            "getRandomName": lambda n, p: p,
            "json": json,
            "logger": mock.MagicMock(),
            "traceback": __import__("traceback"),
        }
        exec(compile(ast.Module(body=func, type_ignores=[]), "x", "exec"), ns)
        xmpp = types.SimpleNamespace(
            config=None, send_message=lambda **kw: sent.append(json.loads(kw["mbody"]))
        )
        return ns["check_registry_keys_fingerprint"], xmpp, sent, conf

    def test_old_agent_without_fingerprint_is_ignored(self):
        check, xmpp, sent, _ = self.load([LUA])
        check(xmpp, {"from": "pc@pulse"}, {"forced": "forced"})
        self.assertEqual(sent, [])

    def test_same_fingerprint_nothing_sent(self):
        check, xmpp, sent, conf = self.load([LUA])
        check(xmpp, {"from": "pc@pulse"}, {"registry_keys_fingerprint": conf["fingerprint"]})
        self.assertEqual(sent, [])

    def test_different_fingerprint_list_sent_without_inventory(self):
        check, xmpp, sent, _ = self.load([LUA])
        check(
            xmpp,
            {"from": "pc@pulse"},
            {"registry_keys_fingerprint": "x", "registry_keys_source": "inventory.ini"},
        )
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["action"], "inventory")
        self.assertTrue(sent[0]["data"]["registry_keys_only"])
        self.assertEqual(sent[0]["data"]["registry_keys"]["keys"], [LUA])

    def test_empty_server_list_keeps_local_inventory_ini(self):
        check, xmpp, sent, _ = self.load([])
        check(
            xmpp,
            {"from": "pc@pulse"},
            {"registry_keys_fingerprint": "x", "registry_keys_source": "inventory.ini"},
        )
        self.assertEqual(sent, [])
        check(
            xmpp,
            {"from": "pc@pulse"},
            {"registry_keys_fingerprint": "x", "registry_keys_source": "cache"},
        )
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["data"]["registry_keys"]["keys"], [])


if __name__ == "__main__":
    unittest.main()
