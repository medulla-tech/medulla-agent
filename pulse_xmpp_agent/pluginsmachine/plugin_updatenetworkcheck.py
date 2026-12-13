# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

import sys
import os
from packaging.version import Version
import logging
import shutil
from lib import utils
from lib.agentconffile import (
    conffilename,
    medullaPath,
    directoryconffile,
    pulseTempDir,
    conffilenametmp,
    rotation_file,
)

NETWORKVERSION = "5.6.6"

logger = logging.getLogger()
plugin = {"VERSION": "2.11", "NAME": "updatenetworkcheck", "TYPE": "machine", "OS": ["win"]}  # fmt: skip


@utils.set_logging_level
def action(xmppobject, action, sessionid, data, message, dataerreur):

    if not sys.platform.startswith("win"):
        return
    try:
        check_if_binary_ok()
        # Update if version is lower
        installed_version = checknetworkcheckversion()
        if Version(installed_version) < Version(NETWORKVERSION):
            remove_old_service()
            updatenetworkcheck(xmppobject)
            updatenetworkcheckversion(installed_version)
        host_on_medulla_launcher()
    except Exception:
        logger.exception("Medulla network notify update failed")


def medulla_launcher():
    """Chemin du lanceur natif medulla.exe s'il est installé, sinon None."""
    try:
        from lib.winsession import MEDULLA_EXE, is_medulla_launcher
    except ImportError:
        return None
    if os.path.isfile(MEDULLA_EXE) and is_medulla_launcher(MEDULLA_EXE):
        return MEDULLA_EXE
    return None


def host_on_medulla_launcher():
    """Fait héberger le service medullanetnotify par medulla.exe --service
    (lanceur signé) au lieu de medullanetnotify.exe, copie renommée de
    pythonservice.exe. Sans lanceur natif, rien ne change."""
    import pywintypes
    import win32service

    launcher = medulla_launcher()
    if launcher is None:
        return
    target = '"%s" --service medullanetnotify' % launcher
    scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    try:
        try:
            svc = win32service.OpenService(
                scm,
                "medullanetnotify",
                win32service.SERVICE_QUERY_CONFIG
                | win32service.SERVICE_CHANGE_CONFIG
                | win32service.SERVICE_QUERY_STATUS
                | win32service.SERVICE_STOP
                | win32service.SERVICE_START,
            )
        except pywintypes.error:
            return  # service pas encore installé
        try:
            current = win32service.QueryServiceConfig(svc)[3]
            if current.strip().lower() != target.lower():
                win32service.ChangeServiceConfig(
                    svc,
                    win32service.SERVICE_NO_CHANGE,
                    win32service.SERVICE_NO_CHANGE,
                    win32service.SERVICE_NO_CHANGE,
                    target,
                    None,
                    0,
                    None,
                    None,
                    None,
                    None,
                )
                logger.info("Medulla network notify service now hosted by %s", launcher)
                _restart_service(svc)
        finally:
            win32service.CloseServiceHandle(svc)
    finally:
        win32service.CloseServiceHandle(scm)

    old_copy = os.path.join(os.path.dirname(launcher), "medullanetnotify.exe")
    if os.path.isfile(old_copy):
        try:
            os.remove(old_copy)
        except OSError as err:
            logger.debug("Could not remove %s yet: %s", old_copy, err)


def _restart_service(svc):
    import time
    import win32service

    state = win32service.QueryServiceStatus(svc)[1]
    if state != win32service.SERVICE_STOPPED:
        try:
            win32service.ControlService(svc, win32service.SERVICE_CONTROL_STOP)
        except Exception:
            pass
        for _ in range(30):
            if win32service.QueryServiceStatus(svc)[1] == win32service.SERVICE_STOPPED:
                break
            time.sleep(1)
    win32service.StartService(svc, None)


def remove_old_service():
    is_old_service_running = utils.simplecommand("sc.exe query pulsenetworknotify")
    if is_old_service_running["code"] == 0:
        utils.simplecommand("sc.exe stop pulsenetworknotify")
        utils.simplecommand("sc.exe delete pulsenetworknotify")
        regclean = 'REG DELETE "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Pulse network notify" /f'
        utils.simplecommand(regclean)


def check_if_service_is_running():
    if sys.platform.startswith("win"):
        is_ssh_started = utils.simplecommand("sc.exe query medullanetnotify")
        if is_ssh_started["code"] == 0:
            state = [
                x.strip() for x in is_ssh_started["result"][3].split(" ") if x != ""
            ][3]
            if state == "STOPPED" or state == "RUNNING":
                return True
        return False


def stop_service():
    if sys.platform.startswith("win"):
        is_ssh_started = utils.simplecommand("sc.exe query medullanetnotify")
        if is_ssh_started["code"] == 0:
            state = [
                x.strip() for x in is_ssh_started["result"][3].split(" ") if x != ""
            ][3]
            if state == "RUNNING":
                utils.simplecommand("sc.exe stop sshdaemon")


def check_if_binary_ok():
    if sys.platform.startswith("win"):
        regedit = False
        binary = False
        is_service_installed = False
        reinstall = False

        # We check if we have the Regedit entry
        cmd_reg = 'reg query "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla network notify" /s | Find "DisplayVersion"'
        result_reg = utils.simplecommand(cmd_reg)

        cmd_reg_dn = 'reg query "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla network notify" /s | Find "DisplayName"'
        result_reg_dn = utils.simplecommand(cmd_reg_dn)

        cmd_reg_publisher = 'reg query "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla network notify" /s | Find "Publisher"'
        result_reg_publisher = utils.simplecommand(cmd_reg_publisher)

        if (
            result_reg["code"] == 0
            and result_reg_dn["code"] == 0
            and result_reg_publisher["code"] == 0
        ):
            regedit = True

        # We check if the binary is available
        pulsedir_path = os.path.join(medullaPath(), "bin")
        servicefilename = "netcheck-service.py"

        if os.path.isfile(os.path.join(pulsedir_path, servicefilename)):
            binary = True

        is_service_installed = check_if_service_is_running()

        if (regedit is False and is_service_installed is True) or (
            binary is False and is_service_installed is True
        ):
            reinstall = True
            stop_service()

        if (binary is True and is_service_installed is False) or (
            regedit is True and is_service_installed is False
        ):
            reinstall = True

        if reinstall:
            cmd = (
                'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla network notify" '
                '/v "DisplayVersion" /t REG_SZ  /d "0.0" /f'
            )
            result = utils.simplecommand(cmd)
            if result["code"] == 0:
                logger.warning(
                    "Medulla network notify installation is incomplete, forcing its reinstallation"
                )
            else:
                logger.error(
                    "Medulla network notify registry version could not be reset: %s",
                    result["result"],
                )


def checknetworkcheckversion():
    if sys.platform.startswith("win"):
        cmd = 'reg query "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla network notify" /s | Find "DisplayVersion"'
        result = utils.simplecommand(cmd)
        if result["code"] == 0:
            networkcheckversion = result["result"][0].strip().split()[-1]
        else:
            # Fusion is not installed. We will force installation by returning
            # version 0.1
            networkcheckversion = "0.1"

        cmd = 'reg query "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla network notify" /v "DisplayIcon"'
        result = utils.simplecommand(cmd)

        if result["code"] != 0:
            cmd = (
                f'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla network notify" '
                f'/v "DisplayIcon" /t REG_SZ /d "{os.path.join(medullaPath(), "bin", "install.ico")}" /f'
            )
            utils.simplecommand(cmd)
    return networkcheckversion


def updatenetworkcheckversion(version):
    if sys.platform.startswith("win"):
        cmd = (
            'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla network notify" '
            '/v "DisplayVersion" /t REG_SZ  /d "%s" /f' % NETWORKVERSION
        )

        result = utils.simplecommand(cmd)
        if result["code"] == 0:
            logger.info(
                "Medulla network notify updated to version %s", NETWORKVERSION
            )

        cmdDisplay = (
            'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla network notify" '
            '/v "DisplayName" /t REG_SZ  /d "Medulla network notify" /f'
        )

        utils.simplecommand(cmdDisplay)

        cmd = (
            'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla network notify" '
            '/v "Publisher" /t REG_SZ  /d "Medulla" /f'
        )

        utils.simplecommand(cmd)


def updatenetworkcheck(xmppobject):
    version_info = utils.PythonVersionInfo()
    logger.info("Updating Medulla network notify to version %s", NETWORKVERSION)
    if sys.platform.startswith("win"):
        pywintypesxxx_file = os.path.join(
            version_info.path_lib,
            "site-packages",
            "pywin32_system32",
            "pywintypes%s.dll" % version_info.version,
        )
        win32_path = os.path.join(version_info.get_path_packages_python(), "win32")
        python3_path = os.path.join("c:\\", "progra~1", "Python3")
        pulsedir_path = os.path.join(medullaPath(), "bin")

        filename = "networkevents.py"
        dl_url = "%s/downloads/win/%s" % (xmppobject.config.update_server, filename)
        logger.debug("Downloading Medulla network notify script from %s", dl_url)
        result, txtmsg = utils.downloadfile(
            dl_url, os.path.join(pulsedir_path, filename)
        ).downloadurl()
        if not result:
            # Download error
            logger.error(
                "Medulla network notify script %s download failed: %s", filename, txtmsg
            )

        # We stop the service
        stop_command = "sc stop medullanetnotify"
        stop_service = utils.simplecommand(stop_command)
        # Activation of network notify windows service
        if not os.path.isfile(
            os.path.join(win32_path, "pywintypes%s.dll" % version_info.version)
        ):
            shutil.copyfile(
                pywintypesxxx_file,
                os.path.join(win32_path, "pywintypes%s.dll" % version_info.version),
            )

        servicefilename = "netcheck-service.py"
        service_dl_url = "%s/downloads/win/%s" % (
            xmppobject.config.update_server,
            servicefilename,
        )
        serviceresult, servicetxtmsg = utils.downloadfile(
            service_dl_url, os.path.join(pulsedir_path, servicefilename)
        ).downloadurl()
        if serviceresult:
            # Download success
            # Run installer
            querycmd = "sc query medullanetnotify"
            querycmd_result = utils.simplecommand(querycmd)
            # We need to have a copy of pythonservices named based on _exe_name_
            # (not needed when medulla.exe hosts the service)
            if medulla_launcher() is None and not os.path.isfile(
                os.path.join(python3_path, "medullanetnotify.exe")
            ):
                try:
                    shutil.copyfile(
                        os.path.join(win32_path, "pythonservice.exe"),
                        os.path.join(python3_path, "medullanetnotify.exe"),
                    )
                except IOError as error_copy:
                    logger.error(
                        "Copy of the Medulla network notify service executable failed: %s",
                        error_copy,
                    )

            if querycmd_result["code"] != 0:
                servicecmd = '%s "%s\\%s" --startup=auto install' % (
                    utils.get_python_executable_console(),
                    pulsedir_path,
                    servicefilename,
                )
                servicecmd_result = utils.simplecommand(servicecmd)
                if servicecmd_result["code"] == 0:
                    logger.info(
                        "Medulla network notify service installed from %s",
                        servicefilename,
                    )
                else:
                    logger.error(
                        "Medulla network notify service installation from %s failed: %s",
                        servicefilename,
                        servicecmd_result["result"],
                    )

            update_command = '"%s %s\\%s" update' % (
                utils.get_python_executable_console(),
                pulsedir_path,
                servicefilename,
            )
            utils.simplecommand(update_command)

            restart_command = '%s "%s\\%s" restart' % (
                utils.get_python_executable_console(),
                pulsedir_path,
                servicefilename,
            )
            utils.simplecommand(restart_command)
        else:
            # Download error
            logger.error(
                "Medulla network notify service script %s download failed: %s",
                servicefilename,
                servicetxtmsg,
            )
