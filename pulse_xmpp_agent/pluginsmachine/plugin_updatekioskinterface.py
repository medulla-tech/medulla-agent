# SPDX-FileCopyrightText: 2020-2024 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

import sys
import os
import glob
import importlib.util
from packaging.version import Version
import logging
import psutil
from lib import utils
import shutil
import signal
import tarfile
import tempfile
import time
from lib.agentconffile import (
    medullaPath,
)

KIOSKINTERFACEVERSION = "2.1.7"

logger = logging.getLogger()

plugin = {"VERSION": "1.18", "NAME": "updatekioskinterface", "TYPE": "machine"}  # fmt: skip


@utils.set_logging_level
def action(xmppobject, action, sessionid, data, message, dataerreur):

    if not sys.platform.startswith(("win", "linux", "darwin")):
        return
    try:
        # Update if version is lower
        installed_version = kioskinterfaceversion()
        if Version(installed_version) < Version(KIOSKINTERFACEVERSION):
            updatekioskinterface(xmppobject, installed_version)
        elif sys.platform.startswith(("linux", "darwin")):
            restart_outdated_kiosk(xmppobject)
    except Exception:
        logger.exception("Kiosk interface version check or update failed")


def kioskinterfaceversion():
    if sys.platform.startswith("win"):
        cmd = 'reg query "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla kiosk interface" /s | Find "DisplayVersion"'
        result = utils.simplecommand(cmd)
        if result["code"] == 0:
            KIOSKINTERFACEVERSION = result["result"][0].strip().split()[-1]
        else:
            # Not installed. We will force installation by returning
            # version 0.1
            KIOSKINTERFACEVERSION = "0.1"

        cmd = 'reg query "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla kiosk interface" /v "DisplayIcon"'
        result = utils.simplecommand(cmd)

        if result["code"] != 0:
            cmd = (
                f'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla kiosk interface" '
                f'/v "DisplayIcon" /t REG_SZ /d "{os.path.join(medullaPath(), "bin", "install.ico")}" /f'
            )
            utils.simplecommand(cmd)
    elif sys.platform.startswith(("linux", "darwin")):
        # On Linux and macOS the kiosk is a pip package inside the Medulla venv. Ask pip
        # for the installed version; if it is not installed, return a low
        # version so the comparison in action() forces an install.
        cmd = "%s -m pip show kiosk_interface" % sys.executable
        result = utils.simplecommand(cmd)
        installed = "0.1"
        if result["code"] == 0:
            for line in result["result"]:
                if line.lower().startswith("version:"):
                    installed = line.split(":", 1)[1].strip()
                    break
        return installed
    return KIOSKINTERFACEVERSION


def updatekioskinterfaceversion(version):
    if sys.platform.startswith("win"):
        cmd = (
            'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla kiosk interface" '
            '/v "DisplayVersion" /t REG_SZ  /d "%s" /f' % KIOSKINTERFACEVERSION
        )

        result = utils.simplecommand(cmd)
        if result["code"] == 0:
            logger.debug(
                "Kiosk interface version %s written to the Windows registry",
                KIOSKINTERFACEVERSION,
            )

        if version == "0.1":
            cmdDisplay = (
                'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla kiosk interface" '
                '/v "DisplayName" /t REG_SZ  /d "Medulla kiosk interface" /f'
            )
            utils.simplecommand(cmdDisplay)

            cmd = (
                'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla kiosk interface" '
                '/v "Publisher" /t REG_SZ  /d "Medulla" /f'
            )

            utils.simplecommand(cmd)


def updatekioskinterface(xmppobject, installed_version):
    logger.info("Updating kiosk interface to version %s", KIOSKINTERFACEVERSION)
    version_info = utils.PythonVersionInfo()
    if sys.platform.startswith("win"):
        windows_tempdir = os.path.join("c:\\", "Windows", "Temp")
        install_tempdir = tempfile.mkdtemp(dir=windows_tempdir)

        filename = "kiosk-interface-%s.tar.gz" % KIOSKINTERFACEVERSION
        dl_url = "%s/downloads/%s" % (xmppobject.config.update_server, filename)
        logger.debug("Downloading kiosk interface from %s", dl_url)
        result, txtmsg = utils.downloadfile(
            dl_url, os.path.join(install_tempdir, filename)
        ).downloadurl()
        if result:
            cmd = (
                # python.exe -m pip: python.exe is signed, Scripts\\pip.exe is not
                'C:\\Progra~1\\Python%s\\python.exe -m pip install --quiet --upgrade --no-index --find-links="%s" %s'
                % (
                    version_info.version_major,
                    install_tempdir,
                    filename,
                )
            )
            os.chdir(install_tempdir)
            logger.debug("Installing kiosk interface with command %s", cmd)
            cmd_result = utils.simplecommand(cmd)
            if cmd_result["code"] == 0:
                logger.info(
                    "Kiosk interface version %s installed from %s",
                    KIOSKINTERFACEVERSION,
                    filename,
                )
                updatekioskinterfaceversion(installed_version)
                # Kill the running kiosk so the new code loads (pip only upgrades
                # the files; without this the update needs a reboot).
                # scheduling_launch_kiosk relaunches it. Mirrors the Linux branch.
                try:
                    with open(
                        "C:\\Program Files\\Medulla\\bin\\kiosk.pid"
                    ) as pidfile:
                        kpid = int(pidfile.read().strip())
                    utils.simplecommand("taskkill /PID %s /F" % kpid)
                    logger.debug(
                        "Running kiosk killed so the new version is loaded, PID %s",
                        kpid,
                    )
                except Exception:
                    pass
            else:
                logger.error(
                    "Kiosk interface installation from %s failed: %s",
                    filename,
                    cmd_result["result"],
                )

        else:
            # Download error
            logger.error("Kiosk interface download failed: %s", txtmsg)
    elif sys.platform.startswith(("linux", "darwin")):
        # Same flow as Windows, but using the Medulla venv's pip (sys.executable).
        install_tempdir = tempfile.mkdtemp()

        filename = "kiosk-interface-%s.tar.gz" % KIOSKINTERFACEVERSION
        dl_url = "%s/downloads/%s" % (xmppobject.config.update_server, filename)
        logger.debug("Downloading kiosk interface from %s", dl_url)
        result, txtmsg = utils.downloadfile(
            dl_url, os.path.join(install_tempdir, filename)
        ).downloadurl()
        if result:
            # macOS ships a recent pip that always builds in an isolated
            # environment and fetches setuptools for it, which cannot work
            # offline (--no-index). Build with the setuptools of the venv.
            build_options = (
                " --no-build-isolation" if sys.platform.startswith("darwin") else ""
            )
            cmd = (
                '%s -m pip install --quiet --upgrade --no-index%s --find-links="%s" %s'
                % (sys.executable, build_options, install_tempdir, filename)
            )
            os.chdir(install_tempdir)
            logger.debug("Installing kiosk interface with command %s", cmd)
            cmd_result = utils.simplecommand(cmd)
            if cmd_result["code"] == 0:
                logger.info(
                    "Kiosk interface version %s installed from %s",
                    KIOSKINTERFACEVERSION,
                    filename,
                )
                if sys.platform.startswith("darwin"):
                    refresh_macos_kiosk_bundle(os.path.join(install_tempdir, filename))
                # Restart the running kiosk so the new code is loaded. The
                # scheduling_launch_kiosk descriptor relaunches it in the user's
                # graphical session on its next run.
                stop_kiosk(kiosk_pid(xmppobject))
            else:
                logger.error(
                    "Kiosk interface installation from %s failed: %s",
                    filename,
                    cmd_result["result"],
                )
        else:
            # Download error
            logger.error("Kiosk interface download failed: %s", txtmsg)


MACOS_KIOSK_BUNDLE = "/Applications/Medulla Kiosk.app"


def refresh_macos_kiosk_bundle(tarball):
    """
    Update the launcher of "Medulla Kiosk.app" from the kiosk tarball.

    pip only upgrades the Python package. The bundle in /Applications holds
    its own copy of the launcher script (macos/medulla-kiosk in the tarball),
    put there by the agent installer. Changing a file of the bundle breaks its
    ad-hoc signature and macOS then refuses to open the application, so the
    bundle is signed again afterwards.
    """
    if not os.path.isdir(MACOS_KIOSK_BUNDLE):
        logger.debug(
            "Kiosk bundle %s is not installed, nothing to refresh", MACOS_KIOSK_BUNDLE
        )
        return
    launcher = os.path.join(MACOS_KIOSK_BUNDLE, "Contents", "MacOS", "medulla-kiosk")
    try:
        with tarfile.open(tarball) as archive:
            member = next(
                (
                    m
                    for m in archive.getmembers()
                    if m.isfile() and m.name.endswith("macos/medulla-kiosk")
                ),
                None,
            )
            if member is None:
                logger.warning("No macOS kiosk launcher found in %s", tarball)
                return
            with archive.extractfile(member) as source, open(launcher, "wb") as target:
                shutil.copyfileobj(source, target)
        os.chmod(launcher, 0o755)
        result = utils.simplecommand(
            'codesign --force --deep -s - "%s"' % MACOS_KIOSK_BUNDLE
        )
        if result["code"] == 0:
            logger.debug(
                "Kiosk bundle %s launcher updated and signed", MACOS_KIOSK_BUNDLE
            )
        else:
            logger.error(
                "Signing of kiosk bundle %s failed: %s",
                MACOS_KIOSK_BUNDLE,
                result["result"],
            )
    except Exception:
        logger.exception("Refresh of kiosk bundle %s failed", MACOS_KIOSK_BUNDLE)


def kiosk_pid(xmppobject):
    """
    Return the pid of the running kiosk on Linux and macOS, or None.

    The kiosk is the process listening on the kiosk local port. /tmp/kiosk.pid
    is only used as a fallback: it can be missing or hold the pid of a dead
    process (file cleaned from /tmp, kiosk started twice...).
    """
    port = getattr(xmppobject.config, "kiosk_local_port", 8766)
    try:
        for connection in psutil.net_connections(kind="tcp"):
            if (
                connection.status == psutil.CONN_LISTEN
                and connection.laddr
                and connection.laddr.port == port
                and connection.pid
            ):
                return connection.pid
    except Exception as e:
        logger.debug("Cannot list the listening processes to find the kiosk: %s", e)
    try:
        result = utils.simplecommand("lsof -nP -iTCP:%s -sTCP:LISTEN -t" % port)
        if result["code"] == 0 and result["result"]:
            return int(result["result"][0].strip())
    except Exception as e:
        logger.debug("Cannot find the kiosk with lsof: %s", e)
    try:
        with open("/tmp/kiosk.pid") as pidfile:
            kpid = int(pidfile.read().strip())
        if psutil.pid_exists(kpid):
            return kpid
    except Exception:
        pass
    return None


def stop_kiosk(kpid):
    """
    Stop the running kiosk so that scheduling_launch_kiosk starts the installed
    version again in the user graphical session.

    Kiosk versions up to 2.1.4 can stay alive after SIGTERM (interface stopped,
    process still holding its port), and would then never be relaunched. Give
    it a few seconds, then force it.
    """
    if not kpid:
        return
    try:
        os.kill(kpid, signal.SIGTERM)
        for _ in range(10):
            time.sleep(0.5)
            if not psutil.pid_exists(kpid):
                logger.debug("Kiosk stopped, PID %s", kpid)
                return
        os.kill(kpid, signal.SIGKILL)
        logger.warning("Kiosk did not stop on SIGTERM, killed, PID %s", kpid)
    except ProcessLookupError:
        pass
    except Exception:
        logger.exception("Stopping the kiosk failed, PID %s", kpid)


def restart_outdated_kiosk(xmppobject):
    """
    Stop a kiosk that was started before the installed version was installed.

    It still runs the previous code (an update could not stop it, for example
    because its pid file was missing). Once stopped, scheduling_launch_kiosk
    starts the installed version.
    """
    try:
        spec = importlib.util.find_spec("kiosk_interface")
        if spec is None or not spec.origin:
            return
        sitedir = os.path.dirname(os.path.dirname(spec.origin))
        metadata = glob.glob(
            os.path.join(sitedir, "kiosk_interface-*.dist-info")
        ) + glob.glob(os.path.join(sitedir, "kiosk_interface-*.egg-info"))
        if not metadata:
            return
        installed_at = max(os.path.getmtime(path) for path in metadata)
        kpid = kiosk_pid(xmppobject)
        if kpid and psutil.Process(kpid).create_time() < installed_at:
            logger.debug(
                "Kiosk was started before the installed version, "
                "stopping it so that the installed version is started, PID %s",
                kpid,
            )
            stop_kiosk(kpid)
    except Exception:
        logger.exception("Check of the running kiosk failed")
