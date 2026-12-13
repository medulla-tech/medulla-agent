#!/usr/bin/env python3
# -*- coding: utf-8; -*-
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

import sys
from pathlib import Path

from slixmpp import ClientXMPP
from slixmpp import jid
from slixmpp.xmlstream import handler, matcher
from slixmpp.exceptions import IqError, IqTimeout
from slixmpp.xmlstream.stanzabase import ET
import slixmpp
import asyncio
import ssl
import configparser

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

import shutil
import os
import logging
import platform
import subprocess
import time
import json
import re
import base64
import socket

from lib.networkinfo import (
    networkagentinfo,
    organizationbymachine,
    organizationbyuser,
    powershellgetlastuser,
)
from lib.configuration import (
    confParameter,
    changeconnection,
    alternativeclusterconnection,
    nextalternativeclusterconnection,
    substitutelist,
    changeconfigurationsubtitute,
    update_domain_config

)
from lib.agentconffile import (
    conffilename,
    medullaPath,
    conffilenametmp,
    rotation_file,
)
from lib.utils import (
    get_asyncio_loop,
    getIpXmppInterface,
    subnetnetwork,
    check_exist_ip_port,
    ipfromdns,
    isWinUserAdmin,
    isMacOsUserAdmin,
    file_put_contents,
    getRandomName,
    AESCipher,
    refreshfingerprintconf,
    geolocalisation_agent,
    serialnumbermachine,
    base64strencode,
    pulseuser_useraccount_mustexist,
    pulseuser_profile_mustexist,
    add_key_to_authorizedkeys_on_client,
)

from optparse import OptionParser

from threading import Timer
from lib.logcolor import add_coloring_to_emit_ansi, add_coloring_to_emit_windows
from lib.xmpp_compat import connect as connect_xmpp

# Additionnal path for library and plugins
pathbase = os.path.abspath(os.curdir)
pathplugins = os.path.join(pathbase, "pluginsmachine")
pathplugins_relay = os.path.join(pathbase, "pluginsrelay")
sys.path.append(pathplugins)

sys.path.append(os.path.join(os.path.dirname(os.path.realpath(__file__)), "lib"))

if platform.system() == "Windows":
    # Windows does not support ANSI escapes and we are using API calls to
    # set the console color
    logging.StreamHandler.emit = add_coloring_to_emit_windows(
        logging.StreamHandler.emit
    )
else:
    # all non-Windows platforms are supporting ANSI escapes so we use them
    logging.StreamHandler.emit = add_coloring_to_emit_ansi(logging.StreamHandler.emit)

# Short level names keep the level column aligned
logging.addLevelName(logging.WARNING, "WARN")
logging.addLevelName(logging.CRITICAL, "FATAL")
# asyncio debug records (selector choice) are of no use in the agent log
logging.getLogger("asyncio").setLevel(logging.INFO)

logger = logging.getLogger()


class MUCBot(ClientXMPP):
    """
    MUCBot class inherits from ClientXMPP and handles XMPP connections and messages.
    """

    def __init__(self, conf):
        """
        Initialize the MUCBot with the given configuration.

        Args:
            conf: Configuration object containing necessary parameters.
        """
        global host_unknown
        host_unknown = False
        self.agent_machine_name = conf.jidagent
        newjidconf = conf.jidagent.split("@")
        resourcejid = newjidconf[1].split("/")
        resourcejid[0] = conf.confdomain
        newjidconf[0] = getRandomName(4, "conf_%s_" % socket.gethostname())
        self.HostNameSystem = platform.node().split(".")[0]
        conf.jidagent = f"{newjidconf[0]}@{resourcejid[0]}/{self.HostNameSystem}"
        self.agentmaster = jid.JID("master@pulse")
        self.session = ""
        logger.debug(
            "Configuration account %s for the %s agent", conf.jidagent, conf.agenttype
        )

        # Time allocated for the assessor to provide a configuration
        self.assessor_response_timeout = 120
        self.timedebut = time.time()  # Start time

        # slixmpp logs while ClientXMPP is built: its level is set first
        logging.getLogger("slixmpp").setLevel(conf.log_level_slixmpp)

        ClientXMPP.__init__(self, conf.jidagent, conf.confpassword)
        self.config = conf

        # Create tmp config file
        namefileconfiguration = conffilename(self.config.agenttype)
        namefileconfigurationtmp = conffilenametmp(self.config.agenttype)
        shutil.copyfile(namefileconfiguration, namefileconfigurationtmp)

        if not hasattr(self.config, "geoservers"):
            self.geoservers = "if.medulla-tech.io"

        self.ippublic = None
        self.geodata = None

        if self.config.geolocalisation:
            self.geodata = geolocalisation_agent(
                typeuser="nomade",
                geolocalisation=self.config.geolocalisation,
                ip_public=None,
                strlistgeoserveur=self.config.geoservers,
            )

            self.ippublic = self.geodata.get_ip_public()

        if self.ippublic == "" or self.ippublic is None:
            self.ippublic = None

        if not hasattr(self.config, "sub_assessor"):
            self.sub_assessor = self.agentmaster
        elif (
            isinstance(self.config.sub_assessor, list)
            and len(self.config.sub_assessor) > 0
        ):
            self.sub_assessor = jid.JID(self.config.sub_assessor[0])
        else:
            self.sub_assessor = jid.JID(self.config.sub_assessor)
        if self.sub_assessor.bare == "":
            self.sub_assessor = self.agentmaster
        self.add_event_handler("session_start", self.start)
        self.add_event_handler("message", self.message)
        # _______________________ Gestion connection agent _____________________
        self.add_event_handler("register", self.register)
        self.add_event_handler("connecting", self.handle_connecting)
        self.add_event_handler("connection_failed", self.handle_connection_failed)
        self.add_event_handler("disconnected", self.handle_disconnected)
        self.add_event_handler("connected", self.handle_connected)

        # _______________________ Getion connection agent _____________________
        self.add_event_handler("stream_error", self.on_stream_error)
        self.add_event_handler("failed_auth", self.on_failed_auth)
        self.add_event_handler("stream_error", self.stream_error1)
        # Planification d'un événement pour gérer le dépassement du délai
        self.schedule(
            "assessor_response_timeout_event",  # Nom de l'événement
            self.assessor_response_timeout,  # Délai en secondes
            self.handle_assessor_timeout,  # Fonction appelée en cas de timeout
            repeat=False,  # L'événement ne se répète pas
        )

    def handle_host_unknown_error(self):
        logger.error(
            "The configuration server does not know the domain %s (host-unknown): "
            "check confdomain in [configuration_server] against the ejabberd "
            "virtual hosts (ejabberdctl registered_vhosts)",
            self.boundjid.domain,
        )

    def handle_channel_binding_error(self):
        """Gérer l'erreur 'Invalid channel binding'."""
        logger.error(
            "Authentication on the configuration server failed (invalid channel "
            "binding): set channel_binding to false in /etc/ejabberd/ejabberd.yml "
            "or check the TLS certificate of the server"
        )
        # quand les xep seront pris en charge par slixmpp pas encore le cas.
        # logging.error("  2. Configurer le client Slixmpp pour le Channel Binding :")
        # logging.error("    --- Utiliser les plugins 'xep_0368' et 'xep_0388'.")

    def on_stream_error(self, error):
        global host_unknown
        if hasattr(error, "name")and error.name == "error":
            for child in error.xml:
                tag_error_text = re.sub(r'\{.*\}', '', child.tag)
                if tag_error_text == "host-unknown":
                    self.handle_host_unknown_error()
                    update_domain_config(conffilename(opts.typemachine))
                    host_unknown = True
                else:
                    logger.error(
                        "Stream error from the configuration server: %s",
                        tag_error_text,
                    )

    def on_failed_auth(self, event):
        # Vérifier si l'événement contient une stanza de type 'failure'
        if hasattr(event, 'xml') and event.xml.tag.endswith('failure'):
            # Parcourir les éléments enfants de la stanza 'failure'
            for child in event.xml:
                # Vérifier si l'élément est de type 'text'
                if child.tag.endswith('text'):
                    error_text = child.text
                    if error_text == "Invalid channel binding" :
                        self.handle_channel_binding_error()
                        # on applique 1 nouveau domain si il existe dans la conf.

    def handle_assessor_timeout(self):
        """
        Handle the timeout event for the assessor response.
        """
        logger.error(
            "No answer from the assessor %s within %s seconds, leaving the configuration server",
            self.sub_assessor,
            self.assessor_response_timeout,
        )
        self.disconnect(wait=1)

    def stream_error1(self, mesg):
        """
        Handle stream errors.

        Args:
            mesg: The error message.
        """
        if mesg.get_text() == "User removed":
            logger.debug(
                "Configuration account %s removed by the assessor %s",
                self.boundjid.bare,
                self.sub_assessor,
            )
            self.disconnect(wait=5)

    def _get_local_ip_from_transport(self):
        """
        Récupère l'adresse IP locale à partir de la socket associée au transport asyncio.

        Cette méthode tente d'extraire l'adresse IP locale depuis la socket sous-jacente
        du transport asyncio, si celui-ci est disponible et valide.

        Returns:
            str | None: L'adresse IP locale si elle est trouvée, sinon None.
        """
        self.sockxmpp = None
        try:
            if hasattr(self, "transport") and self.transport:
                self.sockxmpp = self.transport.get_extra_info("socket")
                if self.sockxmpp:
                    local_ip = self.sockxmpp.getsockname()[0]
                    return local_ip
        except Exception:
            logger.exception("Reading the local address from the XMPP transport failed")
            pass
        return None

    async def start(self, event):
        """
        Start the XMPP connection and send presence.

        Args:
            event: The event triggering the start.
        """
        self.local_ip = self._get_local_ip_from_transport()
        if hasattr(self, "sockxmpp") and self.sockxmpp is not None:
            logger.debug(
                "Session opened on the configuration server from the local address %s",
                self.local_ip,
            )
        else:
            logger.error(
                "The local address used to reach the configuration server could not be determined"
            )

        self.send_presence()
        await self.get_roster()
        self.xmpplog(
            f"Starting configurator on machine {self.config.jidagent}. Assessor : {self.sub_assessor}",
            type="conf",
            priority=-1,
            action="xmpplog",
            who=self.HostNameSystem,
            module="Configuration",
            date=None,
            fromuser=self.boundjid.bare,
            touser="",
        )
        self.config.ipxmpp = self.local_ip
        self.infos_machine_assessor()

    def xmpplog(
        self,
        text,
        type="noset",
        sessionname="",
        priority=0,
        action="xmpplog",
        who="",
        how="",
        why="",
        module="",
        date=None,
        fromuser="",
        touser="",
    ):
        """
        Log XMPP messages.

        Args:
            text: The log message.
            type: The type of log.
            sessionname: The session name.
            priority: The priority of the log.
            action: The action associated with the log.
            who: The entity performing the action.
            how: How the action was performed.
            why: Why the action was performed.
            module: The module associated with the log.
            date: The date of the log.
            fromuser: The user sending the message.
            touser: The user receiving the message.
        """
        if sessionname == "":
            sessionname = getRandomName(6, "logagent")
        if who == "":
            who = self.boundjid.bare
        if touser == "":
            touser = self.boundjid.bare
        data = {
            "log": "xmpplog",
            "text": text,
            "type": type,
            "sessionid": sessionname,
            "priority": priority,
            "action": action,
            "who": who,
            "how": how,
            "why": why,
            "module": module,
            "date": None,
            "fromuser": fromuser,
            "touser": touser,
        }
        msgbody = {"data": data, "action": "xmpplog", "sessionid": sessionname}
        if not hasattr(self.config, "sub_logger"):
            self.sub_logger = self.agentmaster
        elif (
            isinstance(self.config.sub_logger, list) and len(self.config.sub_logger) > 0
        ):
            self.sub_logger = jid.JID(self.config.sub_logger[0])
        else:
            self.sub_logger = jid.JID(self.config.sub_logger)
        self.send_message(mto=self.sub_logger, mbody=json.dumps(msgbody), mtype="chat")

    async def message(self, msg):
        """
        Handle incoming messages.

        Args:
            msg: The incoming message.
        """
        iscorrectmsg, typemessage = self._check_message(msg)
        if iscorrectmsg:
            try:
                data = json.loads(msg["body"])
            except Exception:
                return

            if (
                self.session == data["sessionid"]
                and data["action"] == "resultconnectionconf"
            ):
                if data["ret"] == 0:
                    fromagent = str(msg["from"].bare)
                    if fromagent == self.sub_assessor:
                        logger.debug(
                            "Answer received from the assessor %s, keys: %s",
                            fromagent,
                            sorted(data),
                        )
                        if len(data["data"]) == 0:
                            logger.error(
                                "The assessor returned no relay for this agent: check the has_cluster_ars table on the server"
                            )
                            sys.exit(0)

                        logger.info(
                            "Relay %s assigned (%s), %d relay(s) in the cluster",
                            data["data"][0][2],
                            data["data"][0][0],
                            len(data["data"]),
                        )

                        if data["ssh_public_key"]:
                            try:
                                # Make sure user account and profile exists
                                username = "medullauser" if sys.platform.startswith("darwin") else "pulseuser"
                                result, message = pulseuser_useraccount_mustexist(
                                    username
                                )
                                if result is False:
                                    logger.error(
                                        "The account %s is not usable: %s",
                                        username,
                                        message,
                                    )
                                else:
                                    logger.debug(
                                        "Account %s checked: %s", username, message
                                    )
                                result, message = pulseuser_profile_mustexist(username)
                                if result is False:
                                    logger.error(
                                        "The profile of the account %s is not usable: %s",
                                        username,
                                        message,
                                    )
                                else:
                                    logger.debug(
                                        "Profile of the account %s checked: %s",
                                        username,
                                        message,
                                    )
                                if sys.platform.startswith("win"):
                                    # The relay drops the packages with this account
                                    from lib.managepackage import managepackage
                                    from lib.winacl import secure_packages_dir

                                    secure_packages_dir(managepackage.packagedir())
                                for jid, public_key in data["ssh_public_key"].items():
                                    result, message = (
                                        add_key_to_authorizedkeys_on_client(
                                            username, public_key
                                        )
                                    )
                                    if result is False:
                                        logger.error(
                                            "Adding the SSH key of %s to the authorized keys of %s failed: %s",
                                            jid,
                                            username,
                                            message,
                                        )
                                    else:
                                        logger.debug(
                                            "SSH key of %s for the account %s: %s",
                                            jid,
                                            username,
                                            message,
                                        )
                            except Exception:
                                logger.exception(
                                    "Installing the SSH keys of the relays failed"
                                )

                        try:
                            if "substitute" in data:
                                logger.debug(
                                    "Updating the substitutes in the temporary configuration"
                                )
                                changeconfigurationsubtitute(
                                    conffilenametmp(opts.typemachine),
                                    data["substitute"],
                                )
                        except Exception:
                            logger.exception(
                                "Updating the substitutes in the temporary configuration failed"
                            )

                    try:
                        changeconnection(
                            conffilenametmp(opts.typemachine),
                            data["data"][0][1],
                            data["data"][0][0],
                            data["data"][0][2],
                            data["data"][0][3],
                        )
                        try:
                            # write alternative configuration
                            alternativeclusterconnection(
                                conffilenametmp("cluster"), data["data"]
                            )
                            alternativeclusterconnection(
                                conffilename("cluster"), data["data"]
                            )
                            # go to next ARS
                            nextalternativeclusterconnection(conffilenametmp("cluster"))

                            namefileconfiguration = conffilename(self.config.agenttype)
                            namefileconfigurationtmp = conffilenametmp(
                                self.config.agenttype
                            )
                            rotation_file(namefileconfiguration)
                            shutil.move(namefileconfigurationtmp, namefileconfiguration)
                            refreshfingerprintconf(opts.typemachine)
                            logger.info(
                                "Configuration written to %s", namefileconfiguration
                            )
                        except Exception:
                            logger.exception(
                                "Writing the configuration received from the assessor failed"
                            )

                    except Exception as relay_error:
                        # We failed to read the configuration file. Trying with the old version for compatibility.
                        try:
                            logger.debug(
                                "Writing the relay to the temporary configuration failed (%s), trying the old answer format",
                                relay_error,
                            )
                            changeconnection(
                                conffilenametmp(opts.typemachine),
                                data["data"][1],
                                data["data"][0],
                                data["data"][2],
                                data["data"][3],
                            )
                        except Exception:
                            logger.exception(
                                "Writing the relay to the temporary configuration failed in the old answer format too, answer keys: %s",
                                sorted(data),
                            )
            else:
                logger.error(
                    "The assessor did not accept the configuration request: the AES key of this agent (%d characters) may differ from the one in /etc/pulse-xmpp-agent-substitute/assessor_agent.ini.local on the server",
                    len(str(self.config.keyAES32)),
                )

            # Fin du traitement
            timefin = time.time()

            # Calcul du temps écoulé
            temps_ecoule = timefin - self.timedebut
            # Log du temps de traitement
            logger.debug(
                "Leaving the configuration server after %.2f seconds", temps_ecoule
            )
            self.disconnect(wait=1)

    def infosubstitute(self):
        """
        Get substitute information.

        Returns:
            dict: Substitute information.
        """
        return substitutelist().parameterssubtitute()

    def infos_machine_assessor(self):
        """
        Send machine information to the assessor.
        """
        # envoi information
        dataobj = self.searchInfoMachine()
        self.session = getRandomName(10, "session")
        dataobj["sessionid"] = self.session
        dataobj["base64"] = False
        dataobj["action"] = "assessor_agent"
        dataobj["substitute"] = self.infosubstitute()
        msginfo = {
            "action": "assessor_agent",
            "base64": False,
            "sessionid": self.session,
            "data": dataobj,
            "ret": 0,
        }
        self.config.keyAES32 = [
            str(x.strip())
            for x in re.split(r"[;,:@\(\)\[\]\|\s]\s*", self.config.keyAES32)
            if x.strip() != "" and len(x) == 32
        ][0]
        cipher = AESCipher(self.config.keyAES32)
        msginfo["data"]["codechaine"] = cipher.encrypt(str(self.boundjid))
        self.send_message(
            mto=self.sub_assessor, mbody=json.dumps(msginfo), mtype="chat"
        )

    def searchInfoMachine(self):
        """
        Search for machine information.

        Returns:
            dict: Machine information.
        """
        try:
            er = networkagentinfo("config", "inforegle")
        except Exception as e:
            logger.exception("Collecting the network information of the machine failed")
        er.messagejson["info"] = self.config.information
        for t in er.messagejson["listipinfo"]:
            if t["ipaddress"] == self.config.ipxmpp:
                xmppmask = t["mask"]
                try:
                    xmppbroadcast = t["broadcast"]
                except Exception:
                    xmppbroadcast = ""
                xmppdhcp = t["dhcp"]
                xmppdhcpserver = t["dhcpserver"]
                xmppgateway = t["gateway"]
                xmppmacaddress = t["macaddress"]
                xmppmacnotshortened = t["macnotshortened"]
                break

        subnetreseauxmpp = subnetnetwork(self.config.ipxmpp, xmppmask)
        BOOLFILECOMPLETREGISTRATION = os.path.join(
            os.path.dirname(os.path.realpath(__file__)), "BOOLFILECOMPLETREGISTRATION"
        )
        self.FullRegistration = False
        if os.path.exists(BOOLFILECOMPLETREGISTRATION):
            self.FullRegistration = True
            os.remove(BOOLFILECOMPLETREGISTRATION)
        try:
            dataobj = {
                "action": "connectionconf",
                "from": self.config.jidagent,
                "compress": False,
                "deployment": self.config.jidchatroomcommand,
                "who": f"{self.config.jidchatroomcommand}/{self.config.NickName}",
                "machine": self.config.NickName,
                "platform": platform.platform(),
                "completedatamachine": base64.b64encode(
                    json.dumps(er.messagejson).encode("utf-8")
                ).decode("utf-8"),
                "plugin": {},
                "portxmpp": self.config.Port,
                "serverxmpp": self.config.Server,
                "agenttype": self.config.agenttype,
                "baseurlguacamole": self.config.baseurlguacamole,
                "subnetxmpp": subnetreseauxmpp,
                "xmppip": self.config.ipxmpp,
                "xmppmask": xmppmask,
                "xmppbroadcast": xmppbroadcast,
                "xmppdhcp": xmppdhcp,
                "xmppdhcpserver": xmppdhcpserver,
                "xmppgateway": xmppgateway,
                "xmppmacaddress": xmppmacaddress,
                "xmppmacnotshortened": xmppmacnotshortened,
                "classutil": self.config.classutil,
                "ippublic": self.ippublic,
                "geolocalisation": {},
                "adorgbymachine": base64strencode(organizationbymachine()),
                "adorgbyuser": "",
                "agent_machine_name": self.agent_machine_name,
                "uuid_serial_machine": serialnumbermachine(),
                "regcomplet": self.FullRegistration,
            }

        except Exception:
            logger.exception("Building the request for the assessor failed")

        if self.geodata is not None:
            dataobj["geolocalisation"] = self.geodata.localisation
        else:
            logger.debug("Geolocation is disabled, the request carries no location")
        lastusersession = ""
        try:
            lastusersession = os.environ["USERNAME"]
        except KeyError as e:
            lastusersession = ""

        if not lastusersession:
            dataobj["adorgbyuser"] = base64strencode(
                organizationbyuser(lastusersession)
            )
        if not lastusersession:
            lastusersession = powershellgetlastuser()
        return dataobj

    # -----------------------------------------------------------------------
    # ----------------------- Getion connection agent -----------------------
    # -----------------------------------------------------------------------

    def handle_connecting(self, data):
        """
        Handle the connecting event.

        Args:
            data: The event data.
        """
        # connection reusssi
        time_connection_ok = time.time()
        # Calcul du temps écoulé
        time_connection = time_connection_ok - self.timedebut

    def handle_connection_failed(self, data):
        """
        Handle the connection failed event.

        Args:
            data: The event data.
        """
        logger.error(
            "Connection to the configuration server %s:%s failed: %s",
            self.config.confserver,
            self.config.confport,
            data,
        )
        loop1 = get_asyncio_loop()
        loop1.stop()

    def handle_disconnected(self, data):
        """
        Handle the disconnected event.

        Args:
            data: The event data.
        """
        logger.debug("Disconnected from the configuration server")
        loop1 = get_asyncio_loop()
        loop1.stop()

    def handle_connected(self, data):
        """
        Handle the connected event.

        Args:
            data: The event data.
        """
        logger.debug(
            "Connected to the configuration server %s:%s",
            self.config.confserver,
            self.config.confport,
        )

    async def register(self, iq):
        """
        Fill out and submit a registration form.

        Args:
            iq: The IQ stanza.
        """
        resp = self.Iq()
        resp["type"] = "set"
        resp["register"]["username"] = self.boundjid.user
        resp["register"]["password"] = self.password
        try:
            await resp.send()
            logger.debug(
                "Account %s registered on the configuration server", self.boundjid
            )
        except IqError as e:
            logger.warning(
                "The configuration server refused to register the account %s: %s",
                self.boundjid,
                e.iq["error"]["text"],
            )
        except IqTimeout:
            logger.error(
                "No answer from the configuration server while registering the account %s",
                self.boundjid,
            )
            self.disconnect()

    def _check_message(self, msg):
        """
        Check the conformity of the message.

        Args:
            msg: The message to check.

        Returns:
            tuple: A tuple containing a boolean indicating if the message is correct and the type of the message.
        """
        try:
            # verify message conformity
            msgkey = msg.keys()
            msgfrom = ""
            if "from" not in msgkey:
                logger.warning("Message without sender ignored")
                return (
                    False,
                    "bad format",
                )
            msgfrom = str(msg["from"])
            if "type" in msgkey:
                # eg: ref section 2.1
                type = str(msg["type"])
                if type == "chat":
                    pass
                elif type == "error":
                    # An error has occurred related to a previous message sent
                    # by the sender
                    logger.warning("Error message received from %s", msgfrom)
                    self.errorhandlingstanza(msg, msgfrom, msgkey)
                    return False, "error"
                elif type == "groupchat":
                    # The message is sent in the context of a multi-user chat
                    # environment
                    logger.warning("Groupchat message from %s ignored", msgfrom)
                    msg.reply("Thank you, but I do not treat groupchat messages").send()
                    return False, "groupchat"
                elif type == "headline":
                    # The message is probably generated by an automated service
                    # that delivers or broadcasts content
                    logger.debug("Headline message from %s ignored", msgfrom)
                    return False, "headline"
                elif type == "normal":
                    # The message is a single message that is sent outside the context of a one-to-one conversation
                    # "or groupchat, and to which it is expected that the recipient will reply
                    logger.warning("Normal message from %s ignored", msgfrom)
                    msg.reply("Thank you, but I do not treat normal messages").send()
                    return False, "normal"
                else:
                    logger.warning(
                        "Message of unknown type %s from %s ignored", type, msgfrom
                    )
                    return False, "error"
        except Exception as e:
            logger.exception("Checking a received message failed")
            return False, f"error {str(e)}"
        if "body" not in msgkey:
            logger.warning("Message without body from %s ignored", msgfrom)
            return False, "error body missing"
        return True, "chat"

    def _errorhandlingstanza(self, msg, msgfrom, msgkey):
        """
        Analyze stanza information.

        Args:
            msg: The message stanza.
            msgfrom: The sender of the message.
            msgkey: The keys of the message.
        """
        messagestanza = ""
        for t in msgkey:
            if t not in ["error", "lang"]:
                e = str(msg[t])
                if e != "":
                    messagestanza += "%s : %s\n" % (t, e)
        if "error" in msgkey:
            messagestanza += "Error information\n"
            msgkeyerror = msg["error"].keys()
            for t in msg["error"].keys():
                if t != "lang":
                    e = str(msg["error"][t])
                    if e != "":
                        messagestanza += "%s : %s\n" % (t, e)
        if messagestanza != "":
            logger.error(
                "Error message from %s: %s %s",
                msgfrom,
                msg["error"]["condition"],
                msg["error"]["text"],
            )

    # -----------------------------------------------------------------------
    # ---------------------- END analyse strophe xmpp -----------------------
    # -----------------------------------------------------------------------


def createDaemon(optstypemachine, optsconsoledebug, optsdeamon, tglevellog, tglogfile):
    """
    Create a service/Daemon that will execute a det. task.

    Args:
        optstypemachine: The type of machine.
        optsconsoledebug: Console debug flag.
        optsdeamon: Daemon flag.
        tglevellog: Log level.
        tglogfile: Log file.
    """
    try:
        if sys.platform.startswith("win"):
            import multiprocessing

            p = multiprocessing.Process(
                name="xmppagent",
                target=doTask,
                args=(
                    optstypemachine,
                    optsconsoledebug,
                    optsdeamon,
                    tglevellog,
                    tglogfile,
                ),
            )
            p.daemon = True
            p.start()
            p.join()
        else:
            # Store the Fork PID
            pid = os.fork()
            if pid > 0:
                print("PID: %d" % pid)
                os._exit(0)
            doTask(optstypemachine, optsconsoledebug, optsdeamon, tglevellog, tglogfile)
    except OSError:
        logger.exception("Starting the configurator in the background failed")
        os._exit(1)


def doTask(optstypemachine, optsconsoledebug, optsdeamon, tglevellog, tglogfile):
    """
    Execute the task.

    Args:
        optstypemachine: The type of machine.
        optsconsoledebug: Console debug flag.
        optsdeamon: Daemon flag.
        tglevellog: Log level.
        tglogfile: Log file.
    """

    global host_unknown
    try_host_unknown = 0 # Initialisation du compteur de tentatives pour host_unknown
    while try_host_unknown < 5:  # Limitation à 5 host_unknown
        host_unknown = False
        logger.debug("Configuration attempt %d", try_host_unknown + 1)
        try_host_unknown += 1  # Incrémente le compteur
        file_put_contents(
            os.path.join(
                os.path.dirname(os.path.realpath(__file__)),
                "INFOSTMP",
                "pidconnection",
            ),
            f"{os.getpid()}",
        )
        if sys.platform.startswith("win"):
            try:
                result = subprocess.check_output(
                    [
                        "icacls",
                        os.path.join(
                            os.path.dirname(os.path.realpath(__file__)),
                            "INFOSTMP",
                            "pidconnection",
                        ),
                        "/setowner",
                        "pulse",
                        "/t",
                    ],
                    stderr=subprocess.STDOUT,
                )
            except subprocess.CalledProcessError as e:
                pass

        if optstypemachine.lower() in ["machine"]:
            sys.path.append(
                os.path.join(os.path.dirname(os.path.realpath(__file__)), "pluginsmachine")
            )
        else:
            sys.path.append(
                os.path.join(os.path.dirname(os.path.realpath(__file__)), "pluginsrelay")
            )
        # Setup the command line arguments.
        tg = confParameter(optstypemachine)

        logger.debug(
            "Configuration server set in the agent configuration: %s:%s",
            tg.confserver,
            tg.confport,
        )

        if optstypemachine.lower() in ["machine"]:
            tg.pathplugins = os.path.join(
                os.path.dirname(os.path.realpath(__file__)), "pluginsmachine"
            )
        else:
            tg.pathplugins = os.path.join(
                os.path.dirname(os.path.realpath(__file__)), "pluginsrelay"
            )

        attempts = 0  # Initialisation du compteur de tentatives

        while attempts < 5:  # Limitation à 5 essais
            if not tg.confserver.strip():
                tg = confParameter(optstypemachine)
            ip_server = ipfromdns(tg.confserver)  # Résolution de l'IP à partir du DNS
            if ip_server and check_exist_ip_port(ip_server, tg.confport):
                break  # Sort de la boucle si connexion réussie

            # Log d'erreur avec tentative et détails
            logger.warning(
                "Configuration server %s (address %s) does not answer on port %s, attempt %d",
                tg.confserver,
                ip_server or "not resolved",
                tg.confport,
                attempts + 1,
            )

            attempts += 1  # Incrémente le compteur
            time.sleep(2)  # Pause de 2 secondes entre chaque tentative
        else:
            # Si toutes les tentatives échouent, consigne un log et quitte le programme
            logger.error(
                "Configuration server %s:%s unreachable after %d attempts, giving up",
                tg.confserver,
                tg.confport,
                attempts,
            )
            sys.exit(1)  # Quitte le programme avec un code d'erreur

        if tg.agenttype != "relayserver":
            logger.info(
                "Asking the configuration server %s:%s for a relay",
                ip_server,
                tg.confport,
            )
            # slixmpp 1.8 reads the asyncio loop when it is created: since
            # Python 3.14 the loop must exist beforehand (no implicit creation).
            get_asyncio_loop()
            xmpp = MUCBot(tg)
            xmpp.register_plugin("xep_0030")  # Service Discovery
            xmpp.register_plugin("xep_0045")  # Multi-User Chat
            xmpp.register_plugin("xep_0004")  # Data Forms
            xmpp.register_plugin("xep_0050")  # Adhoc Commands
            xmpp.register_plugin(
                "xep_0199",
                {"keepalive": True, "frequency": 600, "interval": 600, "timeout": 500},
            )
            xmpp.register_plugin("xep_0077")  # In-band Registration
            xmpp["xep_0077"].force_registration = True

            # Connect to the XMPP server and start processing XMPP
            xmpp.IP_or_FQDN_connect = ip_server
            xmpp.Port_connect = tg.confport

            xmpp.address = (ip_server, int(tg.confport))

            # Force TLS configuration before connecting
            xmpp.use_tls = True
            xmpp.use_ssl = False
            xmpp.ca_certs = None

            # Disable certificate verification - create custom SSL context
            ssl_context = ssl.create_default_context()
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE
            xmpp.ssl_context = ssl_context

            try:
                connect_xmpp(xmpp, xmpp.address)
            except Exception as e:
                logger.error(
                    "Connection to the configuration server %s:%s failed: %s",
                    ip_server,
                    tg.confport,
                    e,
                )
            try:
                asyncio.get_event_loop().run_forever()
            except RuntimeError:
                logger.exception(
                    "The XMPP loop of the configurator stopped on an error"
                )
            except Exception:
                # Same behaviour as before (break inside finally, refused by
                # Python 3.14): the error is absorbed when the host is known.
                if host_unknown:
                    raise
                logger.exception("The configurator stopped on an error")
            if host_unknown == False:
                namefilebool = os.path.join(
                    os.path.dirname(os.path.realpath(__file__)), "BOOLCONNECTOR"
                )
                fichier = open(namefilebool, "w")
                fichier.close()
                # xmpp.loop.close()
                logger.debug("Configurator finished, %s written", namefilebool)
                break  # Quitte la boucle sans executer le while/else d'erreur relay.
    else:
        logger.error(
            "No configuration after %d attempts (agent type %s): either the "
            "configuration server does not know the domain of this agent, or this "
            "is a relay server, which has a static configuration and must not run "
            "the configurator",
            try_host_unknown,
            tg.agenttype,
        )
        sys.exit(1)  # Quitte le programme avec un code d'erreur


if __name__ == "__main__":
    if sys.platform.startswith("linux") and os.getuid() != 0:
        logger.error("The configurator must run as root")
        sys.exit(0)
    elif sys.platform.startswith("win") and isWinUserAdmin() == 0:
        logger.error("The configurator must run as Administrator")
        sys.exit(0)
    elif sys.platform.startswith("darwin") and not isMacOsUserAdmin():
        logger.error("The configurator must run as root")
        sys.exit(0)

    optp = OptionParser()
    optp.add_option(
        "-d",
        "--deamon",
        action="store_true",
        dest="deamon",
        default=False,
        help="deamonize process",
    )
    optp.add_option(
        "-t",
        "--type",
        dest="typemachine",
        default=False,
        help="Type machine : machine or relayserver",
    )
    optp.add_option(
        "-c",
        "--consoledebug",
        action="store_true",
        dest="consoledebug",
        default=False,
        help="console debug",
    )

    opts, args = optp.parse_args()

    try:
        tg = confParameter(opts.typemachine)
    except configparser.NoSectionError:
        if opts.typemachine.lower() in ["machine"] and os.path.exists(
            conffilename(opts.typemachine.lower())
        ):
            logger.warning(
                "The configuration file %s lacks a required section, replacing it with its template",
                conffilename(opts.typemachine.lower()),
            )
            shutil.copy(
                conffilename(opts.typemachine.lower()) + ".tpl",
                conffilename(opts.typemachine.lower()),
            )
    except Exception:
        logger.exception("Reading the agent configuration failed")

    mfile = os.path.join(
        os.path.dirname(os.path.realpath(__file__)), "DEBUG_CONNECTION_AGENT"
    )
    if opts.consoledebug or os.path.isfile(mfile) or os.path.isfile(f"{mfile}.txt"):
        tg.levellog = logging.DEBUG
    format = "%(asctime)s - %(levelname)-5s - (CONF) %(message)s"
    formatter = logging.Formatter(format)
    logging.basicConfig(level=tg.levellog, format=format)

    logger = logging.getLogger()  # either the given logger or the root logger
    logger.setLevel(tg.levellog)
    # If the logger has handlers, we configure the first one. Otherwise we add a handler and configure it
    if logger.handlers:
        console = logger.handlers[
            0
        ]  # we assume the first handler is the one we want to configure
    else:
        console = logging.StreamHandler()
        logger.addHandler(console)
    console.setFormatter(formatter)
    console.setLevel(tg.levellog)

    medullaLogFolder = Path(os.path.join(medullaPath(), "var", "log"))
    medullaLogFolder.mkdir(exist_ok=True)
    file_handler = logging.FileHandler(tg.logfile)
    file_handler.setLevel(tg.levellog)
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    if not opts.deamon:
        doTask(
            opts.typemachine, opts.consoledebug, opts.deamon, tg.levellog, tg.logfile
        )
    else:
        createDaemon(
            opts.typemachine, opts.consoledebug, opts.deamon, tg.levellog, tg.logfile
        )
