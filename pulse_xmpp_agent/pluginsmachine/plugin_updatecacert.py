# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2020-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

import sys
import os
from packaging.version import Version
import logging
from lib import utils
import tempfile
from lib.agentconffile import (
    medullaPath,
)

CACERTVERSION = "1.2"

logger = logging.getLogger()

plugin = {"VERSION": "1.6", "NAME": "updatecacert", "TYPE": "machine", "OS": ["win", "linux"]}  # fmt: skip


@utils.set_logging_level
def action(xmppobject, action, sessionid, data, message, dataerreur):
    try:
        # Update if version is lower
        installed_version = checkcacertversion()
        if installed_version is None:
            logger.debug(
                "Medulla CA certificate cannot be checked on this system, update skipped"
            )
            return
        if Version(installed_version) < Version(CACERTVERSION):
            updatecacert(xmppobject, installed_version)
        else:
            logger.debug(
                "Medulla CA certificate %s already installed, nothing to do",
                installed_version,
            )
    except Exception:
        logger.exception("Medulla CA certificate update failed")


def linux_ca_store():
    """Where this Linux keeps its trusted CAs: bundle, anchors folder, file extension
    and refresh command. None when the family is not recognised."""
    if os.path.isdir("/etc/pki/ca-trust/source/anchors"):
        return {
            "bundle": "/etc/ssl/certs/ca-bundle.crt",
            "anchors": "/etc/pki/ca-trust/source/anchors/",
            "extension": ".cert.pem",
            "command": "update-ca-trust extract",
        }
    if os.path.isdir("/usr/local/share/ca-certificates"):
        return {
            "bundle": "/etc/ssl/certs/ca-certificates.crt",
            "anchors": "/usr/local/share/ca-certificates/",
            "extension": ".crt",
            "command": "update-ca-certificates",
        }
    return None


def checkcacertversion():
    if sys.platform.startswith("win"):
        cmd = 'reg query "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla CA Cert" /s | Find "DisplayVersion"'
        result = utils.simplecommand(cmd)
        if result["code"] == 0:
            cacertversion = result["result"][0].strip().split()[-1]
        else:
            # The certificate is not installed. We will force installation by returning
            # version 0.0
            cacertversion = "0.0"
        return cacertversion

    elif sys.platform.startswith("linux"):
        store = linux_ca_store()
        if store is None:
            return None
        cmdCertCheck = (
            "awk -v cmd='openssl x509 -noout -subject' '/BEGIN/{close(cmd)};{print | cmd}' < %s |grep Pulse"
            % store["bundle"]
        )
        cmd_result = utils.simplecommand(cmdCertCheck)
        # Not installed: version 0.0 forces the installation
        return CACERTVERSION if cmd_result["code"] == 0 else "0.0"
    return None


def updatecacertversion(version):
    if sys.platform.startswith("win"):
        commands = [
            f'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla CA Cert" '
            f'/v "DisplayVersion" /t REG_SZ  /d "{CACERTVERSION}" /f',
            f'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla CA Cert" '
            f'/v "DisplayIcon" /t REG_SZ /d "{os.path.join(medullaPath(), "bin", "install.ico")}" /f',
        ]

        for cmd in commands:
            result = utils.simplecommand(cmd)
            if result["code"] != 0:
                logger.error(
                    "Medulla CA certificate registry update failed on command %s",
                    cmd,
                )

        if version == "0.0":
            commands = [
                'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla CA Cert" '
                '/v "DisplayName" /t REG_SZ  /d "Medulla CA Cert" /f',
                'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla CA Cert" '
                '/v "Publisher" /t REG_SZ  /d "Medulla" /f',
                f'REG ADD "hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\Medulla CA Cert" '
                f'/v "DisplayIcon" /t REG_SZ /d "{os.path.join(medullaPath(), "bin", "install.ico")}" /f',
            ]

            for cmd in commands:
                result = utils.simplecommand(cmd)


def updatecacert(xmppobject, installed_version):
    logger.info("Updating Medulla CA certificates to version %s", CACERTVERSION)
    filename_chain = "medulla-ca-chain.cert.pem"
    filename_root = "medulla-rootca.cert.pem"

    # Download certificate
    dl_url_chain = "%s/downloads/%s" % (xmppobject.config.update_server, filename_chain)
    dl_url_root = "%s/downloads/%s" % (xmppobject.config.update_server, filename_root)
    if sys.platform.startswith("win"):
        windows_tempdir = os.path.join("c:\\", "Windows", "Temp")
        install_tempdir = tempfile.mkdtemp(dir=windows_tempdir)
    elif sys.platform.startswith("linux"):
        store = linux_ca_store()
        install_tempdir = store["anchors"]
        # The store only reads the files carrying its own extension
        filename_chain = "medulla-ca-chain" + store["extension"]
        filename_root = "medulla-rootca" + store["extension"]
    logger.debug("Downloading Medulla CA certificate %s", dl_url_chain)
    result, txtmsg = utils.downloadfile(
        dl_url_chain, os.path.join(install_tempdir, filename_chain)
    ).downloadurl()
    if not result:
        # Download error
        logger.error(
            "Medulla CA certificate %s download failed: %s", filename_chain, txtmsg
        )
    logger.debug("Downloading Medulla CA certificate %s", dl_url_root)
    result, txtmsg = utils.downloadfile(
        dl_url_root, os.path.join(install_tempdir, filename_root)
    ).downloadurl()
    if not result:
        # Download error
        logger.error(
            "Medulla CA certificate %s download failed: %s", filename_root, txtmsg
        )
    current_dir = os.getcwd()
    os.chdir(install_tempdir)

    # Install certificate
    if sys.platform.startswith("win"):
        cmd = "certutil -addstore root %s" % filename_root
        cmd_result = utils.simplecommand(cmd)
        if cmd_result["code"] == 0:
            logger.info(
                "Medulla CA certificate %s installed in version %s",
                filename_root,
                CACERTVERSION,
            )
        else:
            logger.error(
                "Medulla CA certificate %s installation failed: %s",
                filename_root,
                cmd_result["result"],
            )
        cmd = "certutil -addstore ca %s" % filename_chain
        cmd_result = utils.simplecommand(cmd)
        if cmd_result["code"] == 0:
            logger.info(
                "Medulla CA certificate %s installed in version %s",
                filename_chain,
                CACERTVERSION,
            )
            updatecacertversion(CACERTVERSION)
        else:
            logger.error(
                "Medulla CA certificate %s installation failed: %s",
                filename_chain,
                cmd_result["result"],
            )
    elif sys.platform.startswith("linux"):
        cmd = store["command"]
        cmd_result = utils.simplecommand(cmd)
        if cmd_result["code"] == 0:
            logger.info(
                "Medulla CA certificates installed in version %s", CACERTVERSION
            )
            updatecacertversion(CACERTVERSION)
        else:
            logger.error(
                "Medulla CA certificates installation with %s failed: %s",
                cmd,
                cmd_result["result"],
            )
