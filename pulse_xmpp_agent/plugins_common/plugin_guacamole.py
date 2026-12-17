# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import traceback
import sys
import time
import logging
import os
import threading
from lib.utils import set_logging_level

plugin = {"VERSION": "1.24", "NAME": "guacamole", "TYPE": "all"}  # fmt: skip


logger = logging.getLogger()

# Texte du journal attendu par la console web (actionreversesshguacamole.php)
TUNNEL_READY = "GUACAMOLE_TUNNEL_READY"
# Délai maximal de surveillance du port du tunnel sur le relais
WATCH_TIMEOUT = 120
# Un tunnel déjà présent au clic (ancien agent qui ne le ferme pas) est
# considéré comme utilisable s'il est toujours là après ce délai
OLD_TUNNEL_GRACE = 15


def _listen_inodes(port):
    """Inodes des sockets en écoute (LISTEN) sur le port local donné, lus
    dans /proc/net/tcp et tcp6 : aucune connexion n'est ouverte vers le
    poste (une connexion VNC de test déclencherait la demande d'accord)."""
    inodes = set()
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(table) as f:
                next(f)
                for line in f:
                    cols = line.split()
                    if len(cols) > 9 and cols[3] == "0A" and int(cols[1].rsplit(":", 1)[1], 16) == port:
                        inodes.add(cols[9])
        except (OSError, ValueError, StopIteration):
            pass
    return inodes


def _watch_tunnel(xmppobject, port, waitid, cux_type, before):
    """Signale à la console web, par le journal de la session waitid, que le
    tunnel inverse écoute sur le relais : Guacamole peut alors se connecter
    sans attendre le délai maximal."""
    start = time.monotonic()
    ready = False
    while time.monotonic() - start < WATCH_TIMEOUT:
        now = _listen_inodes(port)
        if now - before:
            ready = True
            break
        if before and now and time.monotonic() - start >= OLD_TUNNEL_GRACE:
            ready = True
            break
        time.sleep(0.5)
    elapsed = time.monotonic() - start
    if ready:
        logger.info(
            "Guacamole %s tunnel listening on relay port %s after %.1f s", cux_type, port, elapsed
        )
        text = "%s %s port %s after %.1f s" % (TUNNEL_READY, cux_type, port, elapsed)
    else:
        logger.warning("Guacamole %s tunnel not listening on relay port %s", cux_type, port)
        text = "GUACAMOLE_TUNNEL_TIMEOUT %s port %s" % (cux_type, port)
    xmppobject.xmpplog(
        text,
        type="deploy",
        sessionname=waitid,
        priority=-1,
        action="xmpplog",
        who=xmppobject.boundjid.bare,
        how="",
        why="",
        module="Remote_desktop | Guacamole",
        date=None,
        fromuser="",
        touser="",
    )


@set_logging_level
def action(xmppobject, action, sessionid, data, message, dataerreur):
    # print json.dumps(data, indent=4)

    if xmppobject.config.agenttype in ["relayserver"]:
        import MySQLdb

        # Get reversessh remote port and run reverse_ssh_on
        try:
            db = MySQLdb.connect(
                host=xmppobject.config.guacamole_dbhost,
                user=xmppobject.config.guacamole_dbuser,
                passwd=xmppobject.config.guacamole_dbpasswd,
                db=xmppobject.config.guacamole_dbname,
            )
            cursor = db.cursor()
            # First find out if we need to run a reversessh connection
            sql = f""" SELECT parameter_value FROM guacamole_connection_parameter WHERE connection_id = {data["cux_id"]} AND parameter_name = 'hostname';"""
            cursor.execute(sql)
            results = cursor.fetchall()
            hostname = results[0][0]
            if hostname != "localhost":
                # Connexion directe : pas de tunnel a attendre. On le signale tout de suite
                # a la console (#785), sinon elle attend tout le delai reversessh_timeout.
                waitid = data.get("waitid")
                if waitid:
                    xmppobject.xmpplog(
                        "%s %s direct %s" % (TUNNEL_READY, data["cux_type"], hostname),
                        type="deploy",
                        sessionname=str(waitid),
                        priority=-1,
                        action="xmpplog",
                        who=xmppobject.boundjid.bare,
                        how="",
                        why="",
                        module="Remote_desktop | Guacamole",
                        date=None,
                        fromuser="",
                        touser="",
                    )
                return
            # We need to run a reversessh connection
            sql = f""" SELECT parameter_value FROM guacamole_connection_parameter WHERE connection_id = {data["cux_id"]} AND parameter_name = 'port';"""
            cursor.execute(sql)
            results = cursor.fetchall()
            localport = results[0][0]
            if data["cux_type"] == "SSH":
                remoteport = (
                    int(xmppobject.config.clients_ssh_port)
                    if hasattr(xmppobject.config, "clients_ssh_port")
                    else 22
                )
                reversetype = "R"
            elif data["cux_type"] == "RDP":
                remoteport = 3389
                reversetype = "R"
            elif data["cux_type"] == "VNC":
                remoteport = (
                    int(xmppobject.config.clients_vnc_port)
                    if hasattr(xmppobject.config, "clients_vnc_port")
                    else 5900
                )
                reversetype = "R"

        except Exception as e:
            db.close()
            dataerreur["data"]["msg"] = f"MySQL Error: {str(e)}"
            logger.exception("Guacamole connection could not be read from the database")
            raise

        datareversessh = {
            "action": "reverse_ssh_on",
            "sessionid": sessionid,
            "data": {
                "request": "askinfo",
                "port": localport,
                "host": data["uuid"],
                "remoteport": remoteport,
                "reversetype": reversetype,
                "options": "createreversessh",
                "persistence": data["cux_type"],
            },
            "ret": 0,
            "base64": False,
        }
        # La console web attend que le tunnel écoute (au lieu d'un délai fixe)
        waitid = data.get("waitid")
        before = set()
        if waitid:
            before = _listen_inodes(int(localport))

        xmppobject.send_message(
            mto=message["to"], mbody=json.dumps(datareversessh), mtype="chat"
        )

        if waitid:
            threading.Thread(
                target=_watch_tunnel,
                args=(xmppobject, int(localport), str(waitid), data["cux_type"], before),
                daemon=True,
            ).start()
        return

    else:
        # Machine plugin

        from lib.utils import simplecommand

        returnmessage = dataerreur
        returnmessage["data"] = data
        returnmessage["ret"] = 0

        # print json.dumps(returnmessage, indent = 4)
