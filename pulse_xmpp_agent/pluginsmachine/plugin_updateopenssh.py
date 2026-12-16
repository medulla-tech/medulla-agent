# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2020-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

import sys
import os
import hashlib
import ctypes
from packaging.version import Version
import logging
import zipfile
import tempfile
import time
import shutil
import subprocess
from lib import utils
from lib.agentconffile import medullaPath
import re

if sys.platform.startswith("win"):
    import win32file
    import win32security

OPENSSHVERSION = "10.4.0.0.dev0+preview.msi"
OPENSSH_MSI = {
    "AMD64": {
        "filename": "OpenSSH-Win64-v10.4.0.0.msi",
        "sha256": "788d8643464a01eb63640a2fd746f9ed23d106b5a901a35f88dc8cd40e446ac9",
        "upgrade_code": "{9E9D0D93-E70D-4424-ADBD-AD3B226A226D}",
        "install_method": "MSI",
    },
    "ARM64": {
        "filename": "OpenSSH-ARM64-v10.4.0.0.msi",
        "sha256": "75fa139d8975eedb706d9180f454e2148af09d417692825f383fe00610b00e21",
        "upgrade_code": "{5D153A07-920A-4978-8B33-8447DD4C42F9}",
        "install_method": "MSI-ARM64",
    },
}

# OpenSSH shipped with Windows (Feature on Demand), updated by Windows Update.
# It is preferred; the Medulla MSI is only installed when it is not available.
WINDOWS_METHOD = "WindowsCapability"
SERVER_CAPABILITY = "OpenSSH.Server~~~~0.0.1.0"
CLIENT_CAPABILITY = "OpenSSH.Client~~~~0.0.1.0"
WINDOWS_OPENSSH_DIR = os.path.join(
    os.environ.get("SystemRoot", "C:\\Windows"), "System32", "OpenSSH"
)
CAPABILITY_TIMEOUT = 1800

# Windows Installer runs one installation at a time: msiexec returns 1618 while
# another one (GLPI Agent, TightVNC, Windows Update...) holds its mutex.
MSI_BUSY = 1618
MSI_ATTEMPTS = 10
MSI_RETRY_DELAY = 60

UNINSTALL_KEY = "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla SSH"

logger = logging.getLogger()

plugin = {"VERSION": "2.33", "NAME": "updateopenssh", "TYPE": "machine", "OS": ["win"]}  # fmt: skip
programdata_path = os.path.join("C:\\", "ProgramData", "ssh")


def native_windows_architecture():
    kernel32 = ctypes.windll.kernel32
    try:
        is_wow64_process2 = kernel32.IsWow64Process2
    except AttributeError:
        architecture = os.environ.get(
            "PROCESSOR_ARCHITEW6432", os.environ.get("PROCESSOR_ARCHITECTURE", "")
        ).upper()
    else:
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        is_wow64_process2.argtypes = (
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_ushort),
            ctypes.POINTER(ctypes.c_ushort),
        )
        process_machine = ctypes.c_ushort()
        native_machine = ctypes.c_ushort()
        if not is_wow64_process2(
            kernel32.GetCurrentProcess(),
            ctypes.byref(process_machine),
            ctypes.byref(native_machine),
        ):
            raise ctypes.WinError()
        architecture = {0x8664: "AMD64", 0xAA64: "ARM64"}.get(
            native_machine.value, ""
        )
    if architecture not in ("AMD64", "ARM64"):
        raise ValueError("Unsupported Windows architecture: %r" % architecture)
    return architecture


@utils.set_logging_level
def action(xmppobject, action, sessionid, data, message, dataerreur):

    if not sys.platform.startswith("win"):
        return
    try:
        architecture = native_windows_architecture()
        method = recorded_install_method()
        if method == WINDOWS_METHOD and windows_openssh_service():
            maintain_windows_openssh(xmppobject)
            return
        if method not in ("MSI", "MSI-ARM64"):
            # Not on the Medulla MSI yet: OpenSSH from Windows first
            status = use_windows_openssh(xmppobject)
            if status != "unavailable":
                delete_legacy_firewall_rule()
                return
        installed_version = checkopensshversion()
        installed = Version(installed_version)
        target = Version(OPENSSHVERSION)
        service = "sshd" if installed == target else "sshdaemon"
        if installed > target:
            status = utils.simplecommand("sc.exe query sshdaemon")
            if status["code"] == 1060:
                service = "sshd"
            elif status["code"] != 0:
                logger.error("Could not query sshdaemon: %s", status["result"])
                return
        missing_native_msi = (
            installed == target
            and installed_openssh_msi_product(architecture) is None
        )
        native_healthy = (
            installed == target
            and not missing_native_msi
            and check_if_service_is_running(service)
        )
        if native_healthy and legacy_openssh_directory() is not None:
            if not remove_ssh_service("sshdaemon"):
                return
            logger.warning(
                "Preserving OpenSSH files because the directory may belong to the installed MSI"
            )
        if installed < target or (installed == target and not native_healthy):
            if missing_native_msi:
                logger.info("Native %s OpenSSH MSI is not installed", architecture)
            elif installed == target:
                logger.warning(
                    "OpenSSH service is not running, forcing its reinstallation"
                )
            service = updateopenssh(xmppobject, installed_version, architecture) or service
        else:
            configure_ssh(xmppobject, service)
        StartAndFixSshdaemon(service)
        delete_legacy_firewall_rule()
    except Exception:
        logger.exception("OpenSSH version check or update failed")


def delete_legacy_firewall_rule():
    # Rule created by older versions of the plugin
    utils.simplecommand('netsh advfirewall firewall delete rule name="SSH for Medulla"')


def recorded_install_method():
    result = utils.simplecommand('reg query "%s" /v "InstallMethod"' % UNINSTALL_KEY)
    if result["code"] != 0:
        return None
    for line in result["result"]:
        value = line.split()
        if len(value) >= 3 and value[0] == "InstallMethod":
            return value[-1]
    return None


def powershell(script, timeout=120):
    """Run a PowerShell script; returns (exit code or None on timeout, output)."""
    command = [
        "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
        "-Command", "[Console]::OutputEncoding = [Text.Encoding]::UTF8; " + script,
    ]
    try:
        process = subprocess.run(
            command, capture_output=True, timeout=timeout,
            encoding="utf-8", errors="replace",
        )
    except subprocess.TimeoutExpired:
        return None, "timed out after %s seconds" % timeout
    return process.returncode, " ".join((process.stdout + process.stderr).split())


def windows_capability_state(name):
    """State of a Windows capability (Installed, NotPresent...), None if unavailable."""
    code, output = powershell(
        "(Get-WindowsCapability -Online -Name '%s' -ErrorAction Stop).State" % name,
        timeout=300,
    )
    if code != 0 or not output:
        logger.debug("Windows capability %s unavailable: %s", name, output)
        return None
    return output.split()[-1]


def add_windows_capability(name):
    """Returns (installed, restart_needed, output)."""
    code, output = powershell(
        "$r = Add-WindowsCapability -Online -Name '%s' -ErrorAction Stop; "
        "'RestartNeeded=' + $r.RestartNeeded" % name,
        timeout=CAPABILITY_TIMEOUT,
    )
    return code == 0, "RestartNeeded=True" in output, output


def service_binary(service):
    """Executable of a service, None if the service does not exist."""
    result = utils.simplecommand("sc.exe qc %s" % service)
    if result["code"] != 0:
        return None
    for line in result["result"]:
        match = re.match(r"\s*BINARY_PATH_NAME\s*:\s*(.*?)\s*$", line, re.I)
        if match:
            return match.group(1).strip('"')
    return None


def windows_openssh_service():
    """True when the sshd service runs the OpenSSH shipped with Windows."""
    path = service_binary("sshd")
    return path is not None and os.path.normcase(path).startswith(
        os.path.normcase(WINDOWS_OPENSSH_DIR + os.sep)
    )


def windows_openssh_version():
    code, output = powershell(
        "(Get-Item '%s').VersionInfo.FileVersion"
        % os.path.join(WINDOWS_OPENSSH_DIR, "sshd.exe")
    )
    return output.split()[0] if code == 0 and output else "0.0"


def record_windows_openssh():
    for name, value in (
        ("InstallMethod", WINDOWS_METHOD),
        ("DisplayVersion", windows_openssh_version()),
        ("DisplayName", "Medulla OpenSSH (Windows)"),
        ("Publisher", "Microsoft"),
    ):
        result = utils.simplecommand(
            'REG ADD "%s" /v "%s" /t REG_SZ /d "%s" /f' % (UNINSTALL_KEY, name, value)
        )
        if result["code"] != 0:
            logger.error("Could not record OpenSSH %s: %s", name, result["result"])


def windows_sshd_binary():
    return os.path.join(WINDOWS_OPENSSH_DIR, "sshd.exe")


def create_windows_sshd_service():
    """Recreate the sshd service of the Windows OpenSSH.

    Older versions of this plugin deleted any sshd service, including the one of
    the OpenSSH shipped with Windows: its files stay installed without a service.
    """
    result = utils.simplecommand(
        'sc.exe create sshd binPath= "%s" DisplayName= "OpenSSH SSH Server" start= demand'
        % windows_sshd_binary()
    )
    if result["code"] != 0:
        logger.error("Could not recreate the sshd service of the Windows OpenSSH: %s", result["result"])
        return False
    utils.simplecommand(
        "sc.exe privs sshd SeAssignPrimaryTokenPrivilege/SeTcbPrivilege/SeBackupPrivilege/SeRestorePrivilege/SeImpersonatePrivilege"
    )
    logger.warning("The sshd service of the Windows OpenSSH was missing and has been recreated")
    return True


def use_windows_openssh(xmppobject):
    """Install or reuse the OpenSSH shipped with Windows.

    Returns "ok", "pending" (keep the current service, retry at the next start)
    or "unavailable" (use the Medulla MSI instead).
    """
    if service_binary("sshd") is not None and not windows_openssh_service():
        # sshd from an MSI or another product: the capability would conflict with it
        return "unavailable"
    state = windows_capability_state(SERVER_CAPABILITY)
    if state is None:
        if not windows_openssh_service() and not os.path.isfile(windows_sshd_binary()):
            logger.info("OpenSSH from Windows is not available on this system")
            return "unavailable"
        # sshd from Windows is there even if its capability cannot be queried
    elif state != "Installed":
        logger.info("Installing OpenSSH from Windows (%s)", SERVER_CAPABILITY)
        installed, restart_needed, output = add_windows_capability(SERVER_CAPABILITY)
        if not installed:
            logger.warning(
                "OpenSSH from Windows could not be installed, using the Medulla MSI: %s",
                output,
            )
            return "unavailable"
        if restart_needed:
            logger.warning(
                "OpenSSH from Windows needs a reboot; the current SSH service is kept until then"
            )
            return "pending"
    if windows_capability_state(CLIENT_CAPABILITY) not in ("Installed", None):
        # ssh, scp and ssh-keygen are used by the agent (reverse SSH, transfers, keys)
        installed, _, output = add_windows_capability(CLIENT_CAPABILITY)
        if not installed:
            logger.warning("OpenSSH client from Windows could not be installed: %s", output)
    if service_binary("sshd") is None and os.path.isfile(windows_sshd_binary()):
        create_windows_sshd_service()
    if not windows_openssh_service():
        logger.error("OpenSSH from Windows is installed but its sshd service is missing")
        return "pending"
    return switch_to_windows_openssh(xmppobject)


def windows_sshd_accepts_config():
    """Check sshd_config with the Windows sshd before switching to it.

    The OpenSSH shipped with older Windows (Windows 10, Server 2019/2022) is older
    than the Medulla one and may refuse options already written in sshd_config,
    such as PubkeyAcceptedAlgorithms (OpenSSH 8.5+). The test runs while the
    legacy sshdaemon still serves, so nothing is interrupted.
    """
    result = utils.simplecommand(
        '"%s" -t -f "%s"'
        % (windows_sshd_binary(), os.path.join(programdata_path, "sshd_config"))
    )
    if result["code"] != 0:
        logger.warning(
            "The Windows OpenSSH refuses the current sshd_config, using the Medulla MSI: %s",
            " ".join("".join(result["result"]).split()),
        )
        return False
    return True


def switch_to_windows_openssh(xmppobject):
    """Replace the legacy sshdaemon by the Windows sshd, going back on failure."""
    if not prepare_initial_sshd_config(xmppobject):
        return "pending"
    if not windows_sshd_accepts_config():
        return "unavailable"
    legacy = service_binary("sshdaemon") is not None
    if legacy and not stop_ssh_service("sshdaemon"):
        return "pending"
    utils.simplecommand("sc.exe config sshd start= auto")
    configure_ssh(xmppobject, "sshd")
    StartAndFixSshdaemon("sshd")
    if not check_if_service_is_running("sshd"):
        logger.error("OpenSSH from Windows did not start; going back to the previous service")
        utils.simplecommand("sc.exe stop sshd")
        utils.simplecommand("sc.exe config sshd start= demand")
        if legacy:
            start_sshdaemon(service="sshdaemon")
        return "pending"
    if legacy and not remove_ssh_service("sshdaemon"):
        logger.error("The legacy sshdaemon service could not be removed")
    windows_system = "SysWOW64" if os.path.isdir(
        os.path.join("C:\\", "Windows", "SysWOW64")
    ) else "System32"
    install_openssh_rsync(
        xmppobject, os.path.join("C:\\", "Windows", "Temp"), windows_system
    )
    record_windows_openssh()
    logger.info("OpenSSH from Windows is now used (sshd)")
    return "ok"


def maintain_windows_openssh(xmppobject):
    configure_ssh(xmppobject, "sshd")
    StartAndFixSshdaemon("sshd")
    if check_if_service_is_running("sshd") and service_binary("sshdaemon") is not None:
        remove_ssh_service("sshdaemon")


def start_sshdaemon(enable_logs=False, service="sshdaemon"):
    if sys.platform.startswith("win"):
        result = utils.simplecommand("sc.exe start %s" % service)
        time.sleep(5)
        if check_if_service_is_running(service):
            if enable_logs:
                logger.debug("OpenSSH service started")


def check_if_service_is_running(service="sshdaemon"):
    if sys.platform.startswith("win"):
        is_ssh_started = utils.simplecommand("sc.exe query %s" % service)
        if is_ssh_started["code"] == 0:
            state = [
                x.strip() for x in is_ssh_started["result"][3].split(" ") if x != ""
            ][3]
            return state == "RUNNING"


def StartAndFixSshdaemon(service="sshdaemon"):
    if sys.platform.startswith("win"):
        if not check_if_service_is_running(service):
            start_sshdaemon(enable_logs=True, service=service)
            if not check_if_service_is_running(service):
                logger.warning(
                    "OpenSSH service failed to start, fixing the permissions of its configuration folder"
                )
                FixPermission()
                start_sshdaemon(enable_logs=True, service=service)


def checkopensshversion():
    if sys.platform.startswith("win"):
        cmd = 'reg query "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla SSH" /s | Find "DisplayVersion"'
        result = utils.simplecommand(cmd)
        if result["code"] == 0:
            opensshversion = result["result"][0].strip().split()[-1]
        else:
            # OpenSSH is not installed. We will force installation by returning
            # version 0.0
            opensshversion = "0.0"

        cmd = 'reg query "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla SSH" /v "DisplayIcon"'
        result = utils.simplecommand(cmd)

        if result["code"] != 0:
            cmd = (
                f'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla SSH" '
                f'/v "DisplayIcon" /t REG_SZ /d "{os.path.join(medullaPath(), "bin", "install.ico")}" /f'
            )
            utils.simplecommand(cmd)
    return opensshversion


def updateopensshversion(version):
    if sys.platform.startswith("win"):
        cmd = (
            'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla SSH" '
            '/v "DisplayVersion" /t REG_SZ  /d "%s" /f' % OPENSSHVERSION
        )
        result = utils.simplecommand(cmd)

        cmd = (
            'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla SSH" '
            '/v "Publisher" /t REG_SZ  /d "Medulla" /f'
        )
        utils.simplecommand(cmd)

        if result["code"] == 0:
            logger.info("OpenSSH updated to version %s", OPENSSHVERSION)
        else:
            logger.error("Could not record the OpenSSH version: %s", result["result"])

        if version == "0.0":
            cmdDisplay = (
                'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla SSH" '
                '/v "DisplayName" /t REG_SZ  /d "Medulla OpenSSH" /f'
            )
            utils.simplecommand(cmdDisplay)


def configure_ssh(xmppobject, service="sshdaemon"):
    Used_ssh_port = "22"
    programdata_path = os.path.join("C:\\", "ProgramData", "ssh")

    if hasattr(xmppobject.config, "sshport"):
        Used_ssh_port = xmppobject.config.sshport

    restart_service = False

    # Now we customize the config file
    sshd_config_file = utils.file_get_contents(
        os.path.join(programdata_path, "sshd_config")
    )
    sshport = "Port %s" % Used_ssh_port

    if "# Ciphers and keying" in sshd_config_file:
        HostKeyAlgorithms = "HostKeyAlgorithms +ssh-rsa"
        PubkeyAcceptedAlgorithms = "PubkeyAcceptedAlgorithms +ssh-rsa"
        sshd_config_file = sshd_config_file.replace(
            "# Ciphers and keying",
            "# Medulla allow old ssh-rsa"
            + "\n"
            + "HostKeyAlgorithms +ssh-rsa"
            + "\n"
            + "PubkeyAcceptedAlgorithms +ssh-rsa",
        )
        restart_service = True

    if "#Port" in sshd_config_file or sshport not in sshd_config_file:
        sshd_config_file = sshd_config_file.replace("#Port 22", sshport)
        restart_service = True

    if "#PubkeyAuthentication" in sshd_config_file:
        sshd_config_file = sshd_config_file.replace(
            "#PubkeyAuthentication yes", "PubkeyAuthentication yes"
        )
        restart_service = True

    if "#PasswordAuthentication" in sshd_config_file:
        sshd_config_file = sshd_config_file.replace(
            "#PasswordAuthentication yes", "PasswordAuthentication no"
        )
        restart_service = True

    if "#PidFile" in sshd_config_file:
        sshd_config_file = sshd_config_file.replace(
            "#PidFile /var/run/sshd.pid", "PidFile C:\\Windows\\Temp\\sshd.pid"
        )
        restart_service = True

    if "AuthorizedKeysFile   .ssh/authorized_keys" in sshd_config_file:
        sshd_config_file = sshd_config_file.replace(
            "AuthorizedKeysFile   .ssh/authorized_keys",
            'AuthorizedKeysFile       $"${USERDIR}\\pulseuser\\.ssh\authorized_keys$"',
        )
        restart_service = True

    if "#SyslogFacility" in sshd_config_file:
        sshd_config_file = sshd_config_file.replace(
            "#SyslogFacility AUTH", "SyslogFacility LOCAL0"
        )
        restart_service = True

    if "#Match Group administrators" not in sshd_config_file:
        sshd_config_file = sshd_config_file.replace(
            "Match Group administrators", "#Match Group administrators"
        )
        restart_service = True

    if "#       AuthorizedKeysFile" not in sshd_config_file:
        sshd_config_file = sshd_config_file.replace(
            "       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys",
            "#       AuthorizedKeysFile __{PROGRAMDATA}__/ssh/administrators_authorized_keys",
        )
        restart_service = True

    if "#GatewayPorts" in sshd_config_file:
        sshd_config_file = sshd_config_file.replace(
            "#GatewayPorts no", "GatewayPorts yes"
        )
        restart_service = True

    if "GatewayPorts no" in sshd_config_file:
        sshd_config_file = sshd_config_file.replace(
            "GatewayPorts no", "GatewayPorts yes"
        )
        restart_service = True

    utils.file_put_contents(
        os.path.join(programdata_path, "sshd_config"), sshd_config_file
    )

    if restart_service:
        utils.simplecommand("sc stop %s" % service)
        start_sshdaemon(service=service)
        logger.info("OpenSSH configuration updated and service restarted")


def installed_openssh_msi_product(architecture):
    msi = ctypes.windll.msi
    upgrade_code = OPENSSH_MSI[architecture]["upgrade_code"]
    msi.MsiEnumRelatedProductsW.argtypes = (
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_wchar_p,
    )
    msi.MsiGetProductInfoW.argtypes = (
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.POINTER(ctypes.c_uint32),
    )
    product = ctypes.create_unicode_buffer(39)
    code = msi.MsiEnumRelatedProductsW(upgrade_code, 0, 0, product)
    if code == 259:
        return None
    if code != 0:
        raise OSError("Could not enumerate OpenSSH MSI products: %s" % code)
    second_product = ctypes.create_unicode_buffer(39)
    code = msi.MsiEnumRelatedProductsW(upgrade_code, 0, 1, second_product)
    if code == 0:
        raise OSError("Multiple related OpenSSH MSI products are installed")
    if code != 259:
        raise OSError("Could not enumerate OpenSSH MSI products: %s" % code)

    version = ctypes.create_unicode_buffer(64)
    length = ctypes.c_uint32(len(version))
    code = msi.MsiGetProductInfoW(
        product.value, "VersionString", version, ctypes.byref(length)
    )
    if code != 0:
        raise OSError("Could not read the OpenSSH MSI version: %s" % code)
    return product.value, Version(version.value)


def stop_ssh_service(service):
    status = utils.simplecommand("sc.exe query %s" % service)
    if status["code"] == 1060:
        return True
    if status["code"] != 0:
        logger.error("Could not query %s: %s", service, status["result"])
        return False
    result = utils.simplecommand("sc.exe stop %s" % service)
    if result["code"] not in (0, 1062):
        logger.error("Could not stop %s: %s", service, result["result"])
        return False
    for _ in range(30):
        status = utils.simplecommand("sc.exe query %s" % service)
        if status["code"] == 1060:
            return True
        if status["code"] != 0:
            logger.error("Could not query %s: %s", service, status["result"])
            return False
        if len(status["result"]) > 3 and re.search(
            r":\s*1\s+", status["result"][3]
        ):
            return True
        time.sleep(1)
    logger.error("Timed out waiting for %s to stop", service)
    return False


def remove_ssh_service(service):
    if not stop_ssh_service(service):
        return False
    result = utils.simplecommand("sc.exe delete %s" % service)
    if result["code"] not in (0, 1060):
        logger.error("Could not delete %s: %s", service, result["result"])
        return False
    for _ in range(30):
        result = utils.simplecommand("sc.exe query %s" % service)
        if result["code"] == 1060:
            return True
        if result["code"] != 0:
            logger.error("Could not query %s: %s", service, result["result"])
            return False
        time.sleep(1)
    logger.error("Timed out waiting for %s to be deleted", service)
    return False


def legacy_openssh_directory():
    result = utils.simplecommand("sc.exe qc sshdaemon")
    if result["code"] == 1060:
        return None
    if result["code"] != 0:
        raise OSError("Could not inspect sshdaemon: %s" % result["result"])
    legacy_dir = os.path.join("c:\\", "progra~1", "OpenSSH")
    expected = os.path.join(legacy_dir, "sshd.exe")
    for line in result["result"]:
        match = re.match(r"\s*BINARY_PATH_NAME\s*:\s*(.*?)\s*$", line, re.I)
        if match:
            path = match.group(1).strip('"')
            if path.lower() == expected.lower():
                return legacy_dir
            break
    raise ValueError("sshdaemon does not use the Medulla legacy OpenSSH path")


def msi_output(result):
    """msiexec writes UTF-16: drop the NUL characters left by the console decoding."""
    return " ".join("".join(result.get("result") or []).replace("\x00", "").split())


def windows_installer_busy():
    """True while another Windows Installer session holds the execution mutex."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenMutexW.restype = ctypes.c_void_p
    handle = kernel32.OpenMutexW(0x00100000, False, "Global\\_MSIExecute")  # SYNCHRONIZE
    if handle:
        kernel32.CloseHandle(ctypes.c_void_p(handle))
        return True
    # 5 = access denied: the mutex exists, so an installation is running
    return ctypes.get_last_error() == 5


def run_msiexec(command, legacy_dir=None):
    """Run msiexec, waiting for Windows Installer to be free.

    The legacy sshdaemon is stopped right before each attempt and started again
    after a 1618, so the machine keeps its SSH access while waiting.
    Returns the last simplecommand result, or None if sshdaemon could not be stopped.
    """
    result = {"code": MSI_BUSY, "result": []}
    for attempt in range(1, MSI_ATTEMPTS + 1):
        if attempt > 1:
            time.sleep(MSI_RETRY_DELAY)
        if windows_installer_busy():
            logger.warning(
                "Another Windows Installer session is running, OpenSSH attempt %d/%d postponed",
                attempt,
                MSI_ATTEMPTS,
            )
            continue
        if legacy_dir and not stop_ssh_service("sshdaemon"):
            return None
        result = utils.simplecommand(command)
        if result["code"] != MSI_BUSY:
            return result
        logger.warning(
            "Another Windows Installer session is running (1618), OpenSSH attempt %d/%d",
            attempt,
            MSI_ATTEMPTS,
        )
        if legacy_dir:
            start_sshdaemon(service="sshdaemon")
    logger.error(
        "Windows Installer stayed busy; OpenSSH update postponed to the next agent start"
    )
    return result


def install_openssh_rsync(xmppobject, windows_tempdir, windows_system):
    nytrio_path = os.path.join(
        os.environ["ProgramFiles(x86)"], "Nytrio", "OpenSSH"
    )
    if os.path.isdir(nytrio_path):
        return True

    rsync_tempdir = tempfile.mkdtemp(dir=windows_tempdir)
    rsync_zip = os.path.join(rsync_tempdir, "rsync.zip")
    rsync_url = "%s/downloads/win/downloads/rsync.zip" % (
        xmppobject.config.update_server
    )
    result, message = utils.downloadfile(rsync_url, rsync_zip).downloadurl()
    if not result:
        logger.error("OpenSSH rsync download failed: %s", message)
        return False
    try:
        with zipfile.ZipFile(rsync_zip, "r") as archive:
            archive.extractall(rsync_tempdir)
        rsync_dir = os.path.join(rsync_tempdir, "rsync")
        destination = os.path.join("C:\\", "Windows", windows_system)
        for name in os.listdir(rsync_dir):
            source = os.path.join(rsync_dir, name)
            if os.path.isfile(source):
                shutil.copy(source, os.path.join(destination, name))
    except (OSError, zipfile.BadZipFile):
        logger.exception("Could not install rsync for OpenSSH")
        return False
    return True


def prepare_initial_sshd_config(xmppobject):
    config_path = os.path.join(programdata_path, "sshd_config")
    if os.path.exists(config_path):
        return True
    port = getattr(xmppobject.config, "sshport", "22")
    if not os.path.isdir(programdata_path):
        attributes = win32security.SECURITY_ATTRIBUTES()
        attributes.SECURITY_DESCRIPTOR = (
            win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
                "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;AU)",
                win32security.SDDL_REVISION_1,
            )
        )
        win32file.CreateDirectory(programdata_path, attributes)
    try:
        with open(config_path, "x", encoding="utf-8") as file:
            file.write(
                "Port %s\n"
                "PubkeyAuthentication yes\n"
                "PasswordAuthentication no\n"
                "AuthorizedKeysFile .ssh/authorized_keys\n"
                "SyslogFacility LOCAL0\n"
                "GatewayPorts yes\n"
                "HostKeyAlgorithms +ssh-rsa\n"
                "PubkeyAcceptedAlgorithms +ssh-rsa\n"
                "Subsystem sftp sftp-server.exe\n" % port
            )
    except FileExistsError:
        return True
    except OSError:
        logger.exception("Could not prepare the OpenSSH configuration")
        return False
    return True


def updateopenssh(xmppobject, installed_version, architecture):
    logger.info("Updating OpenSSH to version %s", OPENSSHVERSION)
    package = OPENSSH_MSI[architecture]
    windows_tempdir = os.path.join("C:\\", "Windows", "Temp")
    install_tempdir = tempfile.mkdtemp(dir=windows_tempdir)
    installer = os.path.join(install_tempdir, package["filename"])
    url = "%s/downloads/win/downloads/%s" % (
        xmppobject.config.update_server,
        package["filename"],
    )
    result, message = utils.downloadfile(url, installer).downloadurl()
    if not result:
        logger.error("OpenSSH MSI download failed: %s", message)
        return

    try:
        digest = hashlib.sha256()
        with open(installer, "rb") as file:
            for chunk in iter(lambda: file.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        logger.exception("Could not verify the OpenSSH MSI")
        return
    if digest.hexdigest() != package["sha256"]:
        logger.error("OpenSSH MSI checksum mismatch; update aborted")
        return

    native_product = installed_openssh_msi_product(architecture)
    other_architecture = "ARM64" if architecture == "AMD64" else "AMD64"
    other_product = installed_openssh_msi_product(other_architecture)
    target_msi_version = Version("10.4.0.0")
    if native_product and other_product:
        logger.error("Both AMD64 and ARM64 OpenSSH MSI products are installed")
        return
    existing_product = native_product or other_product
    if existing_product and existing_product[1] > target_msi_version:
        logger.error("A newer OpenSSH MSI (%s) is already installed", existing_product[1])
        return
    if other_product:
        registry = utils.simplecommand(
            'reg query "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla SSH" '
            '/v "InstallMethod"'
        )
        expected = OPENSSH_MSI[other_architecture]["install_method"]
        values = [line.split() for line in registry["result"]]
        if registry["code"] != 0 or not any(
            len(value) >= 3 and value[0] == "InstallMethod" and value[-1] == expected
            for value in values
        ):
            logger.error(
                "Cannot replace %s OpenSSH MSI: it is not recorded as Medulla-managed",
                other_architecture,
            )
            return
    legacy_dir = legacy_openssh_directory()
    if Version(installed_version) == Version(OPENSSHVERSION):
        registry = utils.simplecommand(
            'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla SSH" '
            '/v "DisplayVersion" /t REG_SZ /d "0.0" /f'
        )
        if registry["code"] != 0:
            logger.error("Could not mark OpenSSH update as pending: %s", registry["result"])
            return
    if not prepare_initial_sshd_config(xmppobject):
        return
    log_path = os.path.join(install_tempdir, "openssh-install.log")
    if other_product:
        uninstall_log = os.path.join(install_tempdir, "openssh-uninstall.log")
        command = 'msiexec.exe /x "%s" /qn /norestart /l*v "%s"' % (
            other_product[0],
            uninstall_log,
        )
        result = run_msiexec(command)
        if result["code"] == 3010:
            logger.warning("OpenSSH MSI removal requires a reboot; see %s", uninstall_log)
            return "sshd"
        if result["code"] != 0:
            logger.error(
                "OpenSSH MSI removal failed with code %s; see %s: %s",
                result["code"],
                uninstall_log,
                msi_output(result),
            )
            return "sshd"
    if native_product is None:
        # The MSI creates these services: an existing one would make it fail
        for service in ("sshd", "ssh-agent"):
            if not remove_ssh_service(service):
                return
    if legacy_dir:
        # The MSI is installed over the legacy files, kept until it succeeds:
        # if it fails, sshdaemon can still start from them
        logger.info("Installing the OpenSSH MSI over the legacy files in %s", legacy_dir)

    if native_product and native_product[1] == target_msi_version:
        command = 'msiexec.exe /fomus "%s" /qn /norestart /l*v "%s"' % (
            installer,
            log_path,
        )
    else:
        command = 'msiexec.exe /i "%s" /qn /norestart ADD_PATH=0 /l*v "%s"' % (
            installer,
            log_path,
        )
    result = run_msiexec(command, legacy_dir)
    if result is None:
        return
    if result["code"] in (0, 3010):
        registry = utils.simplecommand(
            'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla SSH" '
            '/v "InstallMethod" /t REG_SZ /d "%s" /f' % package["install_method"]
        )
        if registry["code"] != 0:
            logger.error("Could not record OpenSSH MSI ownership: %s", registry["result"])
            return "sshd"
    if result["code"] not in (0, 3010):
        logger.error(
            "OpenSSH MSI failed with code %s; see %s: %s",
            result["code"],
            log_path,
            msi_output(result),
        )
        if legacy_dir:
            start_sshdaemon(service="sshdaemon")
        return
    if legacy_dir and not remove_ssh_service("sshdaemon"):
        return "sshd"
    if result["code"] == 3010:
        logger.warning("OpenSSH MSI requires a reboot; see %s", log_path)
        return "sshd"

    configure_ssh(xmppobject, "sshd")
    if not install_openssh_rsync(xmppobject, windows_tempdir, "SysWOW64"):
        return "sshd"
    if not check_if_service_is_running("sshd"):
        StartAndFixSshdaemon("sshd")
        if not check_if_service_is_running("sshd"):
            logger.error("OpenSSH service did not start; update not recorded")
            return "sshd"
    updateopensshversion(installed_version)
    return "sshd"


def FixPermission():
    # Constants for ACL permissions
    GENERIC_WRITE = win32file.GENERIC_WRITE
    ACL_REVISION = 2

    # Create a security descriptor
    sd = win32security.SECURITY_DESCRIPTOR()

    # Initialize an ACL with only SYSTEM and Administrators
    acl = win32security.ACL()

    # Convert the 'NT AUTHORITY\\SYSTEM' SID to a PySID object
    nt = win32security.ConvertStringSidToSid("S-1-5-18")
    # Convert the 'BUILTIN\\Administrat...' depending on installed language SID to a PySID object
    adm = win32security.ConvertStringSidToSid("S-1-5-32-544")

    # Add an access allowed for nt and adm
    acl.AddAccessAllowedAce(ACL_REVISION, GENERIC_WRITE, nt)
    acl.AddAccessAllowedAce(ACL_REVISION, GENERIC_WRITE, adm)

    # Set the ACL on the security descriptor
    sd.SetSecurityDescriptorDacl(1, acl, 0)

    # Set the security descriptor on the directory
    win32security.SetFileSecurity(
        programdata_path, win32security.DACL_SECURITY_INFORMATION, sd
    )
