# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2020-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

import sys
import os
from packaging.version import Version
import logging
import tempfile
from lib import utils

BEFOREAGENTVERSION = "5.6.3"
# BEFOREAGENTVERSION variable is used to set the version from which the python modules will not be updated. 
# All agent versions before that version will have the python modules updated.

logger = logging.getLogger()
plugin = {"VERSION": "1.2", "NAME": "updatepythonmodules", "TYPE": "machine", "OS": ["win"]}  # fmt: skip


@utils.set_logging_level
def action(xmppobject, action, sessionid, data, message, dataerreur):

    if not sys.platform.startswith("win"):
        return
    try:
        # Update if version is lower
        installed_version = checkagentversion()
        if Version(BEFOREAGENTVERSION) < Version(installed_version) :
            updatepythonmodules(xmppobject, installed_version)
    except Exception:
        logger.exception("Python modules update failed")


def checkagentversion():
    if sys.platform.startswith("win"):
        cmd = 'reg query "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Medulla Agent" /s | Find "DisplayVersion"'
        result = utils.simplecommand(cmd)
        agentversion = result["result"][0].strip().split()[-1]
    return agentversion


def updatepythonmodules(xmppobject, installed_version):
    version_info = utils.PythonVersionInfo()

    if sys.platform.startswith("win"):
        windows_tempdir = os.path.join("c:\\", "Windows", "Temp")
        install_tempdir = tempfile.mkdtemp(dir=windows_tempdir)
        python_modules = [
        ]

        for module_to_dl in python_modules:
            dl_url = "%s/downloads/win/downloads/python_modules/%s" % (
                xmppobject.config.update_server,
                module_to_dl,
            )
            logger.debug("Downloading Python module from %s", dl_url)
            result, txtmsg = utils.downloadfile(
                dl_url, os.path.join(install_tempdir, module_to_dl)
            ).downloadurl()
            if result:
                cmd = (
                    # python.exe -m pip: python.exe is signed, Scripts\\pip.exe is not
                    'C:\\Progra~1\\Python%s\\python.exe -m pip install --quiet --upgrade --no-index --find-links="%s" %s'
                    % (
                        version_info.version_major,
                        install_tempdir,
                        module_to_dl,
                    )
                )
                os.chdir(install_tempdir)
                cmd_result = utils.simplecommand(cmd)
                if cmd_result["code"] != 0:
                    logger.error(
                        "Python module %s installation failed: %s",
                        module_to_dl,
                        cmd_result["result"],
                    )
                else:
                    logger.info("Python module %s installed", module_to_dl)
            else:
                # Download error
                logger.error("Python module %s download failed: %s", module_to_dl, txtmsg)
    
    if sys.platform.startswith("linux"):
        python_modules = [
            "distro",
        ]
        for module_to_install in python_modules:
            cmd = (
                '/opt/medulla/bin/python%s.%s -m pip install --quiet --upgrade --no-index %s'
                % (
                    version_info.version_major,
                    version_info.version_minor,
                    module_to_install,
                )
            )
            cmd_result = utils.simplecommand(cmd)
            if cmd_result["code"] != 0:
                logger.error(
                    "Python module %s installation failed: %s",
                    module_to_install,
                    cmd_result["result"],
                )
            else:
                logger.info("Python module %s installed", module_to_install)
