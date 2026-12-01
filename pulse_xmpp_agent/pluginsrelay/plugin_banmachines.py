# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

import ipaddress
import logging
import os
import re
import shlex
from lib import utils

logger = logging.getLogger()

DEBUGPULSEPLUGIN = 25
plugin = {"VERSION": "0.1.0", "NAME": "banmachines", "VERSIONAGENT": "2.0.0", "TYPE": "relayserver", "DESC": "Ban specified machines from the relay"}  # fmt: skip


def action(objectxmpp, action, sessionid, data, message, dataerror):
    logger.debug("###################################################")
    logger.debug("call %s from %s session id %s" % (plugin, message["from"], sessionid))
    logger.debug("###################################################")

    subaction = data.get("subaction")
    jids = data.get("jid_machines")
    if subaction not in ("direct_ban", "direct_unban") or not isinstance(jids, list):
        logger.error("banmachines: bad request (%r), nothing done" % (subaction,))
        return

    for machine in jids:
        jid = re.fullmatch(
            r"([A-Za-z0-9._-]+)@([A-Za-z0-9._-]+)(/[^\s/@]+)?", str(machine)
        )
        if jid is None:
            logger.warning("banmachines: invalid jid %r ignored" % (machine,))
            continue
        user, host = jid.group(1), jid.group(2)
        if subaction == "direct_ban":
            result = utils.simplecommand(
                "ejabberdctl ban_account %s %s %s"
                % (shlex.quote(user), shlex.quote(host), shlex.quote(subaction))
            )
        else:
            result = utils.simplecommand(
                "ejabberdctl unregister %s %s" % (shlex.quote(user), shlex.quote(host))
            )
        if result["code"] != 0:
            logger.error(
                "banmachines: %s %s@%s failed (code %s): %s"
                % (subaction, user, host, result["code"], "".join(result["result"]))
            )
            continue
        logger.info("banmachines: %s %s@%s done (code 0)" % (subaction, user, host))
        if subaction == "direct_unban":
            unban_failed_auth_addresses(user, host)


def unban_failed_auth_addresses(user, host):
    """
    Lift the ejabberd IP block of the addresses from which the account failed
    to authenticate, read from the ejabberd log and the previous one.
    """
    addresses = set()
    for suffix in ("", ".1"):
        path = "/var/log/ejabberd/ejabberd.log" + suffix
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as logfile:
                for line in logfile:
                    failed = re.search(
                        r"Failed c2s \S+ authentication for (\S+) from (\S+): ", line
                    )
                    if failed and failed.group(1) == "%s@%s" % (user, host):
                        addresses.add(failed.group(2))
        except OSError as error:
            logger.warning("banmachines: cannot read %s: %s" % (path, error))
    if not addresses:
        logger.info("banmachines: no blocked address found for %s@%s" % (user, host))
    for address in sorted(addresses):
        try:
            ipaddress.ip_address(address)
        except ValueError:
            logger.warning("banmachines: invalid address %r ignored" % (address,))
            continue
        result = utils.simplecommand("ejabberdctl unban_ip %s" % shlex.quote(address))
        if result["code"] == 0:
            logger.info("banmachines: unban_ip %s done (%s@%s)" % (address, user, host))
        else:
            logger.error(
                "banmachines: unban_ip %s failed (code %s): %s"
                % (address, result["code"], "".join(result["result"]))
            )
