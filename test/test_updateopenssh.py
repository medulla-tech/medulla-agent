# -*- coding: utf-8 -*-
"""Tests simulés de plugin_updateopenssh (agent Medulla, Windows).

Un faux Windows remplace les services (sc.exe), le registre, msiexec,
Add-WindowsCapability, sshd -t et le mutex de Windows Installer.

Lancement :  python3 -m pytest -v test/test_updateopenssh.py
Mesure clé : « coupure » = secondes simulées pendant lesquelles aucun
serveur SSH ne tourne sur le poste.
"""
import hashlib
import importlib.util
import ntpath
import os
import re
import sys
import types

import pytest
from packaging.version import Version

HERE = os.path.dirname(os.path.abspath(__file__))
VERSIONS = {
    "pr": os.path.join(HERE, "..", "pulse_xmpp_agent", "pluginsmachine", "plugin_updateopenssh.py"),
}

LEGACY_DIR = r"c:\progra~1\OpenSSH"
LEGACY_BIN = LEGACY_DIR + r"\sshd.exe"
MSI_BIN = r"C:\Program Files\OpenSSH\sshd.exe"
WIN_DIR = r"C:\Windows\System32\OpenSSH"
WIN_BIN = WIN_DIR + r"\sshd.exe"


class FakeWindows:
    def __init__(self):
        self.services = {}
        self.registry = {}
        self.legacy_files = False      # C:\Program Files\OpenSSH présent
        self.windows_files = False     # C:\Windows\System32\OpenSSH présent
        self.msi_products = []
        self.msi_codes = []            # codes successifs de msiexec /i
        self.msiexec_calls = 0
        self.installer_busy = []       # réponses successives du mutex
        self.capability = {"server": "NotPresent", "client": "Installed"}
        self.capability_add = "ok"     # ok | fail | restart
        self.capability_queries_fail = False
        self.windows_sshd_broken = False
        self.windows_config_ok = True      # sshd -t du sshd de Windows
        self.powershell_calls = []
        self.downtime = 0
        self.legacy_dir_deleted = False
        self.log = []

    # -- état
    def add_service(self, name, binary, state="RUNNING", start="auto"):
        self.services[name] = {"bin": binary, "state": state, "start": start}

    def binary_present(self, binary):
        b = binary.lower()
        if b.startswith(WIN_DIR.lower()):
            return self.windows_files and not self.windows_sshd_broken
        return self.legacy_files

    def ssh_up(self):
        return any(s["state"] == "RUNNING" for n, s in self.services.items()
                   if n in ("sshd", "sshdaemon"))

    def sleep(self, seconds):
        if not self.ssh_up():
            self.downtime += seconds

    # -- sc.exe / reg / msiexec
    def simplecommand(self, cmd, strimresult=False):
        self.log.append(cmd)
        m = re.match(r'sc(?:\.exe)? (query|stop|start|delete|qc|config|privs|create) (\S+)', cmd)
        if m:
            return self._sc(m.group(1), m.group(2), cmd)
        if " -t -f " in cmd and WIN_BIN.lower() in cmd.lower():
            if self.windows_config_ok:
                return {"code": 0, "result": []}
            return {"code": 255, "result": ["C:\\ProgramData\\ssh\\sshd_config line 12: Bad configuration option: PerSourcePenalties\r\n"]}
        if cmd.startswith("reg query"):
            return self._reg_query(cmd)
        if cmd.upper().startswith("REG ADD"):
            v = re.search(r'/v "(\w+)".*?/d "([^"]*)"', cmd)
            self.registry[v.group(1)] = v.group(2)
            return {"code": 0, "result": []}
        if cmd.lower().startswith("msiexec"):
            return self._msiexec(cmd)
        return {"code": 0, "result": []}

    def _sc(self, verb, name, cmd):
        svc = self.services.get(name)
        if verb == "create":
            if svc is not None:
                return {"code": 1073, "result": ["[SC] CreateService FAILED 1073"]}
            binary = re.search(r'binPath= "([^"]+)"', cmd).group(1)
            start = re.search(r'start= (\w+)', cmd).group(1)
            self.add_service(name, binary, state="STOPPED", start=start)
            return {"code": 0, "result": []}
        if svc is None and verb != "privs":
            return {"code": 1060, "result": ["[SC] OpenService FAILED 1060"]}
        if verb == "query":
            state = {"RUNNING": "4  RUNNING", "STOPPED": "1  STOPPED"}[svc["state"]]
            return {"code": 0, "result": ["", "SERVICE_NAME: %s" % name,
                                          "        TYPE               : 10  WIN32_OWN_PROCESS",
                                          "        STATE              : %s" % state, ""]}
        if verb == "qc":
            return {"code": 0, "result": ["[SC] QueryServiceConfig SUCCESS", "",
                                          "SERVICE_NAME: %s" % name,
                                          "        BINARY_PATH_NAME   : %s" % svc["bin"]]}
        if verb == "stop":
            if svc["state"] == "STOPPED":
                return {"code": 1062, "result": []}
            svc["state"] = "STOPPED"
            return {"code": 0, "result": []}
        if verb == "start":
            if svc["start"] == "disabled" or not self.binary_present(svc["bin"]) or self.ssh_up():
                return {"code": 1053, "result": []}
            svc["state"] = "RUNNING"
            return {"code": 0, "result": []}
        if verb == "delete":
            del self.services[name]
            return {"code": 0, "result": []}
        if verb == "config":
            svc["start"] = "auto" if "start= auto" in cmd else "demand"
        return {"code": 0, "result": []}

    def _reg_query(self, cmd):
        m = re.search(r'/v "(\w+)"', cmd)
        key = m.group(1) if m else "DisplayVersion"
        if "DisplayIcon" in cmd:
            return {"code": 0, "result": []}
        if key not in self.registry:
            return {"code": 1, "result": []}
        if "| Find" in cmd:
            return {"code": 0, "result": ["    %s    REG_SZ    %s\r\n" % (key, self.registry[key])]}
        return {"code": 0, "result": ["", "HKEY_LOCAL_MACHINE\\...\\Medulla SSH",
                                      "    %s    REG_SZ    %s" % (key, self.registry[key])]}

    def _msiexec(self, cmd):
        if "/x" in cmd:
            return {"code": 0, "result": []}
        self.msiexec_calls += 1
        code = self.msi_codes.pop(0) if self.msi_codes else 0
        if code == 0:
            self.legacy_files = True
            self.msi_products.append("AMD64")
            self.add_service("sshd", MSI_BIN, state="STOPPED")
            self.add_service("ssh-agent", r"C:\Program Files\OpenSSH\ssh-agent.exe", state="STOPPED")
        # message UTF-16 tel que remonté par simplecommand
        return {"code": code, "result": ["U\x00n\x00 \x00a\x00u\x00t\x00r\x00e\x00\n", "\x00\r\x00"]}

    # -- PowerShell (capacité Windows)
    def powershell(self, script, timeout=120):
        self.powershell_calls.append(script)
        if "Get-WindowsCapability" in script:
            if self.capability_queries_fail:
                return 1, "Get-WindowsCapability : erreur"
            which = "server" if "OpenSSH.Server" in script else "client"
            return 0, self.capability[which]
        if "Add-WindowsCapability" in script:
            if "OpenSSH.Client" in script:
                self.capability["client"] = "Installed"
                return 0, "RestartNeeded=False"
            if self.capability_add == "fail":
                return 1, "Add-WindowsCapability : 0x800f0954"
            self.capability["server"] = "Installed"
            self.windows_files = True
            self.add_service("sshd", WIN_BIN, state="STOPPED", start="demand")
            return 0, "RestartNeeded=%s" % (self.capability_add == "restart")
        if "VersionInfo" in script:
            return 0, "9.5.4.1"
        return 0, ""

    def installer_is_busy(self):
        return self.installer_busy.pop(0) if self.installer_busy else False


def legacy_machine(fw):
    """Poste en OpenSSH 9.8.1 Medulla (zip), service sshdaemon."""
    fw.legacy_files = True
    fw.registry["DisplayVersion"] = "9.8.1"
    fw.add_service("sshdaemon", LEGACY_BIN)


@pytest.fixture(params=["pr"])
def env(request, monkeypatch, tmp_path):
    fw = FakeWindows()

    utils = types.ModuleType("lib.utils")
    utils.set_logging_level = lambda f: f
    utils.simplecommand = fw.simplecommand
    utils.file_get_contents = lambda p: ""
    utils.file_put_contents = lambda p, c: None

    class Download:
        def __init__(self, url, dest):
            self.dest = dest

        def downloadurl(self):
            with open(self.dest, "wb") as f:
                f.write(b"msi")
            return True, ""

    utils.downloadfile = Download
    lib = types.ModuleType("lib")
    lib.utils = utils
    conf = types.ModuleType("lib.agentconffile")
    conf.medullaPath = lambda: r"C:\Program Files\Medulla"
    monkeypatch.setitem(sys.modules, "lib", lib)
    monkeypatch.setitem(sys.modules, "lib.utils", utils)
    monkeypatch.setitem(sys.modules, "lib.agentconffile", conf)

    spec = importlib.util.spec_from_file_location("plugin_" + request.param, VERSIONS[request.param])
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # chemins Windows
    fake_os = types.SimpleNamespace(**{k: getattr(os, k) for k in dir(os) if not k.startswith("__")})

    def isdir(p):
        pl = p.lower()
        if pl.startswith(LEGACY_DIR.lower()) or pl.startswith(r"c:\program files\openssh"):
            return fw.legacy_files
        if pl.startswith("c:\\"):
            return True
        return os.path.isdir(p)

    fake_os.path = types.SimpleNamespace(
        join=ntpath.join, normcase=ntpath.normcase, basename=ntpath.basename,
        dirname=ntpath.dirname, isdir=isdir, exists=isdir,
        isfile=lambda p: fw.windows_files if p.lower().startswith(WIN_DIR.lower()) else True)
    fake_os.sep = "\\"
    fake_os.environ = {"SystemRoot": r"C:\Windows", "ProgramFiles": r"C:\Program Files",
                       "ProgramFiles(x86)": r"C:\Program Files (x86)"}
    mod.os = fake_os

    def rmtree(path, *a, **k):
        if path.lower().startswith(LEGACY_DIR.lower()):
            fw.legacy_files = False
            fw.legacy_dir_deleted = True

    mod.shutil = types.SimpleNamespace(rmtree=rmtree, copy=lambda *a: None, copytree=lambda *a: None)
    mod.time = types.SimpleNamespace(sleep=fw.sleep)
    mod.tempfile = types.SimpleNamespace(mkdtemp=lambda dir=None: str(tmp_path))
    mod.OPENSSH_MSI["AMD64"]["sha256"] = hashlib.sha256(b"msi").hexdigest()
    mod.native_windows_architecture = lambda: "AMD64"
    mod.installed_openssh_msi_product = lambda arch: (
        ("{C3DFF1A5-0000-0000-0000-000000000000}", Version("10.4.0.0"))
        if arch in fw.msi_products else None)
    mod.prepare_initial_sshd_config = lambda x: True
    mod.configure_ssh = lambda x, service="sshdaemon": None
    mod.install_openssh_rsync = lambda *a: True
    mod.FixPermission = lambda: None
    if hasattr(mod, "WINDOWS_OPENSSH_DIR"):
        mod.WINDOWS_OPENSSH_DIR = WIN_DIR
        mod.powershell = fw.powershell
        mod.windows_installer_busy = fw.installer_is_busy

    monkeypatch.setattr(sys, "platform", "win32")
    xmpp = types.SimpleNamespace(config=types.SimpleNamespace(
        update_server="http://relais", sshport="22"))
    return types.SimpleNamespace(
        name=request.param, fw=fw, mod=mod,
        run=lambda: mod.action(xmpp, "updateopenssh", "s", {}, {}, {}))


def needs_pr(env):
    if not hasattr(env.mod, "use_windows_openssh"):
        pytest.skip("OpenSSH de Windows : absent de cette version du plugin")


# --------------------------------------------------------------- MSI (repli)

def test_msi_1618_toujours_occupe_le_poste_garde_son_ssh(env):
    """Windows Installer reste occupé (1618) : le poste ne doit jamais perdre son SSH."""
    fw = env.fw
    legacy_machine(fw)
    fw.capability_queries_fail = True          # pas d'OpenSSH Windows : MSI
    fw.msi_codes = [1618] * 20
    env.run()
    assert not fw.legacy_dir_deleted, "ancien OpenSSH supprimé avant l'installation"
    assert fw.services.get("sshdaemon", {}).get("state") == "RUNNING", "plus de SSH sur le poste"
    assert fw.downtime == 0, "coupure SSH de %ss" % fw.downtime


def test_msi_1618_puis_succes(env):
    """Deux 1618 puis le MSI passe : OpenSSH MSI en place, sshdaemon retiré."""
    fw = env.fw
    legacy_machine(fw)
    fw.capability_queries_fail = True
    fw.msi_codes = [1618, 1618, 0]
    env.run()
    assert fw.services.get("sshd", {}).get("state") == "RUNNING", "sshd du MSI ne tourne pas"
    assert "sshdaemon" not in fw.services
    assert fw.registry.get("InstallMethod") == "MSI"
    assert fw.downtime == 0, "coupure SSH de %ss" % fw.downtime


def test_msi_autre_erreur_le_poste_garde_son_ssh(env):
    """Échec MSI 1603 : retour sur l'ancien sshdaemon."""
    fw = env.fw
    legacy_machine(fw)
    fw.capability_queries_fail = True
    fw.msi_codes = [1603]
    env.run()
    assert fw.services.get("sshdaemon", {}).get("state") == "RUNNING"
    assert not fw.legacy_dir_deleted


def test_mutex_occupe_sshdaemon_pas_arrete_pendant_l_attente(env):
    """Mutex Windows Installer pris : on attend sans couper le SSH."""
    needs_pr(env)
    fw = env.fw
    legacy_machine(fw)
    fw.capability_queries_fail = True
    fw.installer_busy = [True, True, False]
    env.run()
    assert fw.msiexec_calls == 1
    assert fw.registry.get("InstallMethod") == "MSI"
    assert fw.downtime == 0


def test_poste_deja_en_msi_ne_bascule_pas(env):
    """Poste déjà migré sur le MSI Medulla : pas de tentative OpenSSH Windows."""
    needs_pr(env)
    fw = env.fw
    fw.legacy_files = True
    fw.msi_products.append("AMD64")
    fw.registry.update(DisplayVersion=env.mod.OPENSSHVERSION, InstallMethod="MSI")
    fw.add_service("sshd", MSI_BIN)
    env.run()
    assert not fw.powershell_calls
    assert fw.services["sshd"]["state"] == "RUNNING"


# --------------------------------------------------- OpenSSH de Windows d'abord

def test_windows_openssh_installe_et_remplace_sshdaemon(env):
    needs_pr(env)
    fw = env.fw
    legacy_machine(fw)
    env.run()
    assert fw.msiexec_calls == 0, "le MSI ne doit pas être utilisé"
    assert fw.services["sshd"]["bin"] == WIN_BIN and fw.services["sshd"]["state"] == "RUNNING"
    assert fw.services["sshd"]["start"] == "auto"
    assert "sshdaemon" not in fw.services
    assert fw.registry.get("InstallMethod") == "WindowsCapability"
    assert fw.downtime == 0


def test_windows_openssh_indisponible_repli_msi(env):
    """Add-WindowsCapability échoue (WSUS, hors ligne) : repli sur le MSI."""
    needs_pr(env)
    fw = env.fw
    legacy_machine(fw)
    fw.capability_add = "fail"
    env.run()
    assert fw.msiexec_calls == 1
    assert fw.registry.get("InstallMethod") == "MSI"
    assert fw.services["sshd"]["bin"] == MSI_BIN and fw.services["sshd"]["state"] == "RUNNING"


def test_windows_openssh_redemarrage_requis_on_garde_sshdaemon(env):
    needs_pr(env)
    fw = env.fw
    legacy_machine(fw)
    fw.capability_add = "restart"
    env.run()
    assert fw.msiexec_calls == 0
    assert fw.services["sshdaemon"]["state"] == "RUNNING"
    assert "InstallMethod" not in fw.registry


def test_windows_openssh_ne_demarre_pas_retour_sshdaemon(env):
    needs_pr(env)
    fw = env.fw
    legacy_machine(fw)
    fw.windows_sshd_broken = True
    env.run()
    assert fw.services["sshdaemon"]["state"] == "RUNNING"
    assert fw.services["sshd"]["start"] == "demand"
    assert fw.msiexec_calls == 0
    assert "InstallMethod" not in fw.registry


def test_server_2025_sshd_windows_present_jamais_supprime(env):
    """sshd de Windows déjà là (désactivé), capacité non interrogeable : on l'utilise."""
    needs_pr(env)
    fw = env.fw
    legacy_machine(fw)
    fw.windows_files = True
    fw.capability_queries_fail = True
    fw.add_service("sshd", WIN_BIN, state="STOPPED", start="demand")
    env.run()
    assert fw.services["sshd"]["bin"] == WIN_BIN, "le sshd de Windows a été supprimé"
    assert fw.services["sshd"]["state"] == "RUNNING"
    assert fw.msiexec_calls == 0


def test_poste_neuf_sans_ssh_windows_openssh(env):
    needs_pr(env)
    fw = env.fw
    env.run()
    assert fw.services["sshd"]["bin"] == WIN_BIN and fw.services["sshd"]["state"] == "RUNNING"
    assert fw.registry.get("InstallMethod") == "WindowsCapability"


def test_journal_msi_lisible(env):
    needs_pr(env)
    assert env.mod.msi_output({"result": ["U\x00n\x00 \x00a\x00u\x00t\x00r\x00e\x00\n"]}) == "Un autre"


def test_capacite_installee_service_sshd_supprime_par_l_ancien_plugin(env):
    """Cas de la VM : OpenSSH.Server Installed mais service sshd supprime par le plugin 2.27."""
    needs_pr(env)
    fw = env.fw
    legacy_machine(fw)
    fw.capability["server"] = "Installed"
    fw.windows_files = True                     # fichiers dans System32, pas de service sshd
    env.run()
    assert fw.services["sshd"]["bin"] == WIN_BIN, "service sshd de Windows non recree"
    assert fw.services["sshd"]["state"] == "RUNNING" and fw.services["sshd"]["start"] == "auto"
    assert "sshdaemon" not in fw.services
    assert fw.msiexec_calls == 0
    assert not [c for c in fw.powershell_calls if "Add-WindowsCapability" in c and "Server" in c]
    assert fw.registry.get("InstallMethod") == "WindowsCapability"
    assert fw.downtime == 0


def test_windows_refuse_la_configuration_repli_msi(env):
    """OpenSSH de Windows trop ancien (Windows 10, Server 2019/2022) : sshd -t refuse
    sshd_config -> pas de bascule, repli MSI, aucune coupure."""
    needs_pr(env)
    if not hasattr(env.mod, "windows_sshd_accepts_config"):
        pytest.skip("test de configuration absent de cette version")
    fw = env.fw
    legacy_machine(fw)
    fw.capability["server"] = "Installed"
    fw.windows_files = True
    fw.windows_config_ok = False
    env.run()
    assert fw.msiexec_calls == 1, "le repli MSI n'a pas eu lieu"
    assert fw.registry.get("InstallMethod") == "MSI"
    assert fw.services["sshd"]["bin"] == MSI_BIN and fw.services["sshd"]["state"] == "RUNNING"
    assert "sshdaemon" not in fw.services
    assert fw.downtime == 0, "coupure SSH de %ss" % fw.downtime
    test = next(i for i, c in enumerate(fw.log) if " -t -f " in c)
    assert not [c for c in fw.log[:test] if re.match(r"sc(\.exe)? stop sshdaemon", c)], \
        "sshdaemon arrete avant le test de configuration"
