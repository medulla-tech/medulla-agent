#!/usr/bin/env python3
# -*- coding: utf-8; -*-
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

from .utils import decode_strconsole, encode_strconsole, kill_process_tree
import sys
import os
import json
from multiprocessing import Process, TimeoutError
import traceback
import logging
import subprocess
from threading import Timer

logger = logging.getLogger()


def processcommand(command, queue_out_session, messagestr, timeout):
    try:
        message = json.loads(messagestr)
    except BaseException:
        logger.exception(
            "Command not run, its session message is not valid JSON"
        )
        sys.exit(0)
    try:
        # structure message for msgout
        msgoutsucces = {"eventMessageraw": message}
        logger.debug(
            "Session %s runs a command with a timeout of %s seconds",
            message.get("sessionid"),
            timeout,
        )
        cmd = cmdx(command, timeout)
        cmddecode = decode_strconsole(cmd.stdout)
        msgoutsucces["eventMessageraw"]["data"]["codeerror"] = cmd.code_error
        msgoutsucces["eventMessageraw"]["data"]["result"] = cmddecode
        logger.debug(
            "Session %s command ended with code %s", message.get("sessionid"), cmd.code_error
        )
        queue_out_session.put(msgoutsucces)

    except TimeoutError:
        logger.error(
            "Session %s command timed out", message.get("sessionid")
        )
    except KeyboardInterrupt:
        logger.warning(
            "Session %s command interrupted", message.get("sessionid")
        )
        sys.exit(0)
    except BaseException:
        logger.exception(
            "Session %s command failed", message.get("sessionid")
        )
        sys.exit(0)


def processstepcommand(command, queue_out_session, messagestr, timeout, step):
    command = decode_strconsole(command)
    try:
        message = json.loads(decode_strconsole(messagestr))
    except BaseException:
        logger.exception(
            "Command of step %s not run, its session message is not valid JSON",
            step,
        )
        sys.exit(0)

    try:
        sequence = message["data"]["descriptor"]["sequence"]
        workingstep = next((i for i in sequence if i["step"] == step), {})
        ###
        if len(workingstep) != 0:
            # structure message for msgout
            logger.debug(
                "Deployment %s runs the command of step %s with a timeout of %s seconds",
                message.get("sessionid"),
                step,
                timeout,
            )
            cmd = cmdx(command, timeout)
            workingstep["codereturn"] = cmd.code_error
            message["data"]["oldreturncode"] = str(cmd.code_error)
            workingstep["completed"] = 1
            cmddecode = decode_strconsole(cmd.stdout)
            result = cmddecode.split("\n")
            result = [x.strip() for x in result if x != ""]
            try:
                message["data"]["oldresult"] = decode_strconsole(str(result[-1]))
            except BaseException:
                message["data"]["oldresult"] = ""
            for t in workingstep:
                if t == "@resultcommand":
                    workingstep[t] = os.linesep.join(result)
                elif t.endswith("lastlines"):
                    nb = t.split("@")
                    nb1 = -int(nb[0])
                    workingstep[t] = os.linesep.join(result)
                elif t.endswith("firstlines"):
                    nb = t.split("@")
                    nb1 = int(nb[0])
                    workingstep[t] = os.linesep.join(result)
            if "goto" in workingstep:
                message["data"]["stepcurrent"] = workingstep["goto"]
            elif "success" in workingstep and workingstep["codereturn"] == 0:
                message["data"]["stepcurrent"] = workingstep["success"]
            elif "error" in workingstep and workingstep["codereturn"] != 0:
                message["data"]["stepcurrent"] = workingstep["error"]
            else:
                message["data"]["stepcurrent"] = message["data"]["stepcurrent"] + 1

            logger.debug(
                "Deployment %s command of step %s ended with code %s, next step is %s",
                message.get("sessionid"),
                step,
                cmd.code_error,
                message["data"]["stepcurrent"],
            )
            msgoutsucces = {"eventMessageraw": message}

            msgoutsucces["eventMessageraw"]["data"]["codeerror"] = cmd.code_error
            queue_out_session.put(msgoutsucces)
        else:
            logger.error(
                "Deployment %s command not run: step %s is not in the package descriptor",
                message.get("sessionid"),
                step,
            )

    except TimeoutError:
        logger.error(
            "Deployment %s command of step %s timed out",
            message.get("sessionid"),
            step,
        )
    except KeyboardInterrupt:
        logger.warning(
            "Deployment %s command of step %s interrupted",
            message.get("sessionid"),
            step,
        )
        sys.exit(0)
    except BaseException:
        logger.exception(
            "Deployment %s command of step %s failed",
            message.get("sessionid"),
            step,
        )
        sys.exit(0)


class process_on_end_send_message_xmpp:
    def __init__(self, queue_out_session):
        self.processtable = []
        self.queue_out_session = queue_out_session

    def add_processcommand(
        self,
        command,
        message,
        tosucces=None,
        toerror=None,
        timeout=50,
        step=None,
        on_start=None,
    ):
        """
        Executes a command, captures its output, and returns the return code and result lines.

        - Executes the command with a specified timeout.
        - Returns the command's return code and output lines for further processing.
        - on_start, if given, receives the pid once the process runs.
        """
        message["data"]["tosucces"] = tosucces
        message["data"]["toerror"] = toerror
        messagestr = json.dumps(message)

        if not (step is None or isinstance(step, int)):
            logger.error(
                "Deployment %s command not run: step number %r is not an integer",
                message.get("sessionid"),
                step,
            )
            return -1, ["Error Descriptor Step is not an Integer"]
        if tosucces is None and toerror is None:
            logger.error(
                "Deployment %s command of step %s not run: no agent set to receive its result",
                message.get("sessionid"),
                step,
            )
            return -1, ["No agent to process result from queue"]

        try:
            proc = subprocess.Popen(
                command,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if on_start is not None:
                on_start(proc.pid)
            try:
                stdout, _ = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                logger.error(
                    "Deployment %s command of step %s killed after a timeout of %s seconds",
                    message.get("sessionid"),
                    step,
                    timeout,
                )
                kill_process_tree(proc.pid, parentprocess=True)
                proc.kill()
                try:
                    stdout, _ = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    stdout = ""
                output_lines = stdout.splitlines() if stdout else []
                output_lines.append(f"timeout after {timeout} s")
                return -15, output_lines
            output_lines = stdout.splitlines() if stdout else []
            return proc.returncode, output_lines

        except Exception as e:
            logger.error(
                "Deployment %s command of step %s could not be run: %s",
                message.get("sessionid"),
                step,
                e,
            )
            return -1, [f"Error executing command : {str(e)}"]

    def processstepcommand(self, command, queue_out_session, messagestr, timeout, step):
        try:
            message = json.loads(messagestr)
        except BaseException:
            logger.exception(
                "Command of step %s not run, its session message is not valid JSON",
                step,
            )
            sys.exit(0)

        try:
            sequence = message["data"]["descriptor"]["sequence"]
            workingstep = next((i for i in sequence if i["step"] == step), {})
            if len(workingstep) != 0:
                # structure message for msgout
                logger.debug(
                    "Deployment %s runs the command of step %s with a timeout of %s seconds",
                    message.get("sessionid"),
                    step,
                    timeout,
                )
                cmd = cmdx(command, timeout)
                workingstep["codereturn"] = cmd.code_error
                workingstep["completed"] = 1
                cmddecode = decode_strconsole(cmd.stdout)
                result = cmddecode.split("\n")
                result = [x.strip() for x in result if x != ""]
                for t in workingstep:
                    if t == "@resultcommand":
                        workingstep[t] = os.linesep.join(result)
                    elif t.endswith("lastlines"):
                        nb = t.split("@")
                        nb1 = -int(nb[0])
                        tab = result[nb1:]
                        workingstep[t] = os.linesep.join(tab)
                    elif t.endswith("firstlines"):
                        nb = t.split("@")
                        nb1 = int(nb[0])
                        tab = result[:nb1]
                        workingstep[t] = os.linesep.join(tab)
                if "goto" in workingstep:
                    message["data"]["stepcurrent"] = workingstep["goto"]
                elif "succes" in workingstep and workingstep["codereturn"] == 0:
                    message["data"]["stepcurrent"] = workingstep["succes"]
                elif "error" in workingstep and workingstep["codereturn"] != 0:
                    message["data"]["stepcurrent"] = workingstep["error"]
                else:
                    message["data"]["stepcurrent"] = message["data"]["stepcurrent"] + 1

                logger.debug(
                    "Deployment %s command of step %s ended with code %s, next step is %s",
                    message.get("sessionid"),
                    step,
                    cmd.code_error,
                    message["data"]["stepcurrent"],
                )
                msgoutsucces = {"eventMessageraw": message}

                msgoutsucces["eventMessageraw"]["data"]["codeerror"] = cmd.code_error
                queue_out_session.put(msgoutsucces)
            else:
                logger.error(
                    "Deployment %s command not run: step %s is not in the package descriptor",
                    message.get("sessionid"),
                    step,
                )

        except TimeoutError:
            logger.error(
                "Deployment %s command of step %s timed out",
                message.get("sessionid"),
                step,
            )
        except KeyboardInterrupt:
            logger.warning(
                "Deployment %s command of step %s interrupted",
                message.get("sessionid"),
                step,
            )
            sys.exit(0)
        except BaseException:
            logger.exception(
                "Deployment %s command of step %s failed",
                message.get("sessionid"),
                step,
            )
            sys.exit(0)

    def terminateprocess(self, p):
        p.terminate()

    def processcommand(self, command, queue_out_session, messagestr, timeout):
        try:
            message = json.loads(decode_strconsole(messagestr))
        except BaseException:
            logger.exception(
                "Command not run, its session message is not valid JSON"
            )
            sys.exit(0)
        try:
            # structure message for msgout
            msgoutsucces = {"eventMessageraw": message}
            logger.debug(
                "Session %s runs a command with a timeout of %s seconds",
                message.get("sessionid"),
                timeout,
            )
            cmd = cmdx(command, timeout)
            msgoutsucces["eventMessageraw"]["data"]["codeerror"] = cmd.code_error
            cmddecode = decode_strconsole(cmd.stdout)
            msgoutsucces["eventMessageraw"]["data"]["result"] = cmddecode
            logger.debug(
                "Session %s command ended with code %s",
                message.get("sessionid"),
                cmd.code_error,
            )
            queue_out_session.put(msgoutsucces)

        except TimeoutError:
            logger.error(
                "Session %s command timed out", message.get("sessionid")
            )
        except KeyboardInterrupt:
            logger.warning(
                "Session %s command interrupted", message.get("sessionid")
            )
            sys.exit(0)
        except BaseException:
            logger.exception(
                "Session %s command failed", message.get("sessionid")
            )
            sys.exit(0)


class mannageprocess:
    def __init__(self, queue_out_session):
        self.processtable = []
        self.queue_out_session = queue_out_session

    def add_processcommand(
        self,
        command,
        sessionid,
        eventstart=False,
        eventfinish=False,
        eventerror=False,
        timeout=50,
        keysdescriptor=[],
    ):
        createprocesscommand = Process(
            target=self.processcommand,
            args=(
                command,
                self.queue_out_session,
                sessionid,
                eventstart,
                eventfinish,
                eventerror,
                timeout,
                keysdescriptor,
            ),
        )
        self.processtable.append(createprocesscommand)
        createprocesscommand.start()

    def processcommand(
        self,
        command,
        queue_out_session,
        sessionid,
        eventstart,
        eventfinish,
        eventerror,
        timeout,
        keysdescriptor,
    ):
        # il y a 2 types de messages event ceux de la boucle interne et ceux
        # envoyé en TEVENT
        try:
            # structure message for msgout
            msgout = {
                "event": "",
                "sessionid": sessionid,
                "result": {
                    "codeerror": 0,
                    "resultcommand": "",
                    "command": decode_strconsole(command),
                },
            }
            if eventstart is not False:
                # ecrit dans queue_out_session l'evenement eventstart
                if "_eventype" in eventstart and "_eventype" == "TEVENT":
                    msgout["event"] = eventstart
                    queue_out_session.put(msgout)
                else:
                    queue_out_session.put(eventstart)
            cmd = cmdx(command, timeout)
            cmddecode = decode_strconsole(cmd.stdout)
            if cmd.code_error == 0 and eventfinish is not False:
                ev = eventfinish
            elif cmd.code_error != 0 and eventfinish is not False:
                ev = eventerror
            else:
                ev = False
            logger.debug(
                "Session %s command ended with code %s",
                sessionid,
                cmd.code_error,
            )

            if ev is not False:
                if "_eventype" in ev and "_eventype" == "TEVENT":
                    # ecrit dans queue_out_session le TEVENT
                    msgout["event"] = ev
                    msgout["result"]["resultcommand"] = cmddecode
                    msgout["result"]["codeerror"] = cmd.code_error
                    queue_out_session.put(msgout)
                else:
                    # "10@firstlines" : "",
                    # "10@lastlines": "",
                    # "@resultcommand":""

                    ev["data"]["result"] = {
                        "codeerror": cmd.code_error,
                        "command": command,
                    }
                    for t in keysdescriptor:
                        if t in ["codeerror", "command"]:
                            pass
                        elif t == "@resultcommand":
                            ev["data"]["result"]["@resultcommand"] = cmd.stdout
                        elif t.endswith("lastlines"):
                            nb = t.split("@")
                            nb1 = -int(nb[0])
                            tab = [x for x in cmd.stdout.split(os.linesep) if x != ""]
                            tab = tab[nb1:]
                            ev["data"]["result"][t] = os.linesep.join(tab)
                        elif t.endswith("firstlines"):
                            nb = t.split("@")
                            nb1 = int(nb[0])
                            tab = [x for x in cmd.stdout.split(os.linesep) if x != ""]
                            tab = tab[:nb1]
                            ev["data"]["result"][t] = os.linesep.join(tab)
                    queue_out_session.put(ev)
        except TimeoutError:
            logger.error("Session %s command timed out", sessionid)
        except KeyboardInterrupt:
            logger.warning("Session %s command interrupted", sessionid)
            sys.exit(0)
        except BaseException:
            logger.exception("Session %s command failed", sessionid)
            sys.exit(0)


def encode_terminal(s):
    """
    Encode la chaîne donnée en utilisant l'encodage du terminal.

    Args:
        s (str/bytes): La chaîne à encoder.

    Returns:
        str: La chaîne encodée avec l'encodage du terminal.
    """
    if sys.platform in ["linux", "darwin"]:
        # Si le système d'exploitation est Linux ou macOS, on encode en utf-8
        return s.encode("utf-8").decode("utf-8")
    elif sys.platform == "win32":
        # Si le système d'exploitation est Windows, on encode avec l'encodage Windows spécifique (cp1252)
        return s.encode("cp1252").decode("cp1252")
    else:
        raise NotImplementedError(
            f"Système d'exploitation non pris en charge : {sys.platform}"
        )


class cmdx(object):
    def __init__(self, cmd, timeout):
        self.cmd = encode_terminal(cmd)
        try:
            self.timeout = int(timeout)
        except BaseException:
            logger.warning(
                "Command timeout %r is not a number, 800 seconds used", timeout
            )
            self.timeout = 800
        self.timeoutbool = False
        self.code_error = 0
        self.run()

    def kill_proc(self, proc):
        self.timeoutbool = True
        proc.kill()

    def run(self):
        self.proc = subprocess.Popen(
            self.cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        )
        timer = Timer(self.timeout, self.kill_proc, [self.proc])
        try:
            timer.start()
            stdout, stderr = self.proc.communicate()
        finally:
            timer.cancel()
        self.stdout = decode_strconsole(stdout)

        self.code_error = self.proc.returncode
        if self.timeoutbool:
            self.stdout = f"error : timeout {self.timeout}"
