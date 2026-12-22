# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2026 Medulla-Tech
# SPDX-License-Identifier: GPL-3.0-or-later
"""
Lancement d'un processus dans une session Windows interactive depuis le
service Medulla (compte SYSTEM), sans PAExec.

PAExec (clone de PsExec) est classé « outil d'exécution à distance » par la
plupart des EDR : binaire tiers non signé par Medulla, service temporaire
PAExec-*, named pipes, option -accepteula... Tout cela déclenche les règles
de mouvement latéral alors que nous ne faisons qu'afficher une fenêtre dans
la session de l'utilisateur, sur la machine locale.

Ce module fait la même chose avec les API Windows natives, appelées
directement par l'agent via pywin32 (déjà installé) :

    WTSGetActiveConsoleSessionId / WTSEnumerateSessions   -> trouver la session
    DuplicateTokenEx + SetTokenInformation(TokenSessionId) -> jeton SYSTEM dans
                                                              la session (= paexec -s -i N)
    WTSQueryUserToken                                      -> jeton de l'utilisateur
                                                              (mode as_user=True)
    CreateProcessAsUser(lpDesktop="winsta0\\default")     -> lancement

C'est le mécanisme utilisé par tous les agents de gestion de parc ; il ne
crée ni service, ni pipe, ni binaire supplémentaire.
"""

import logging
import subprocess
import sys

logger = logging.getLogger()

if sys.platform.startswith("win"):
    import win32api
    import win32con
    import win32event
    import win32process
    import win32profile
    import win32security
    import win32ts

PYTHON_DIR = "C:\\Program Files\\Python3"
PYTHONW = PYTHON_DIR + "\\pythonw.exe"
NO_SESSION = 0xFFFFFFFF
WAIT_TIMEOUT_CODE = 124  # même convention que coreutils timeout


MEDULLA_EXE = PYTHON_DIR + "\\medulla.exe"


def is_medulla_launcher(path=MEDULLA_EXE):
    """Vrai si path est le lanceur natif Medulla (OriginalFilename = nom du
    fichier), et non une ancienne copie renommée de python.exe."""
    import os

    try:
        lang, codepage = win32api.GetFileVersionInfo(path, "\\VarFileInfo\\Translation")[0]
        original = win32api.GetFileVersionInfo(
            path, "\\StringFileInfo\\%04X%04X\\OriginalFilename" % (lang, codepage)
        )
        return str(original).lower() == os.path.basename(path).lower()
    except Exception:
        return False


def gui_python():
    """Interpréteur des processus lancés dans la session utilisateur
    (notifications, kiosk) : pythonw.exe, signé par la Python Software
    Foundation. Aucun binaire Medulla supplémentaire à signer."""
    return PYTHONW


def active_session_id():
    """Retourne l'id de la session interactive active (console ou RDP), ou None."""
    try:
        sid = win32ts.WTSGetActiveConsoleSessionId()
        if sid != NO_SESSION and _session_has_user(sid):
            return sid
        for s in win32ts.WTSEnumerateSessions(win32ts.WTS_CURRENT_SERVER_HANDLE):
            if s["State"] == win32ts.WTSActive and _session_has_user(s["SessionId"]):
                return s["SessionId"]
    except Exception as e:
        logger.error("winsession: impossible de lister les sessions : %s" % e)
    return None


def active_session_user():
    """(id de session, nom d'utilisateur) de la session interactive active,
    ou (None, None). Une session déconnectée (fenêtre RDP fermée sans
    déconnexion) n'est pas active : aucune fenêtre n'y serait visible."""
    sid = active_session_id()
    if sid is None:
        return None, None
    try:
        user = win32ts.WTSQuerySessionInformation(
            win32ts.WTS_CURRENT_SERVER_HANDLE, sid, win32ts.WTSUserName
        )
    except Exception:
        user = None
    return (sid, user) if user else (None, None)


def _session_has_user(sid):
    try:
        return bool(
            win32ts.WTSQuerySessionInformation(
                win32ts.WTS_CURRENT_SERVER_HANDLE, sid, win32ts.WTSUserName
            )
        )
    except Exception:
        return False


def _system_token_in_session(session_id):
    """Copie du jeton SYSTEM du service, rattachée à la session cible (= paexec -s -i)."""
    access = (
        win32con.TOKEN_DUPLICATE
        | win32con.TOKEN_QUERY
        | win32con.TOKEN_ASSIGN_PRIMARY
        | win32con.TOKEN_ADJUST_DEFAULT
        | win32con.TOKEN_ADJUST_SESSIONID
    )
    own = win32security.OpenProcessToken(win32api.GetCurrentProcess(), access)
    try:
        token = win32security.DuplicateTokenEx(
            own,
            win32security.SecurityImpersonation,
            win32con.MAXIMUM_ALLOWED,
            win32security.TokenPrimary,
            None,
        )
    finally:
        own.Close()
    win32security.SetTokenInformation(token, win32security.TokenSessionId, int(session_id))
    return token


def _user_token_in_session(session_id):
    """Jeton de l'utilisateur connecté (nécessite SeTcbPrivilege : OK sous SYSTEM)."""
    return win32ts.WTSQueryUserToken(int(session_id))


def run_in_session(argv, session_id=None, wait=True, timeout=600, as_user=False, cwd=None, hidden=False):
    """
    Lance argv dans la session interactive.

    argv      : liste [exe, arg1, ...]
    session_id: id de session ; None => session active
    wait      : attendre la fin (comme paexec sans -d) ; False => comme paexec -d
    timeout   : secondes avant arrêt forcé quand wait=True
    as_user   : False => compte SYSTEM dans la session (comportement PAExec -s)
                True  => compte de l'utilisateur connecté (recommandé à terme)
    hidden    : True => the process starts without a visible window

    Retourne un dict compatible avec shellcommandtimeout().run() :
        {"code": int, "result": [], "pid": int|None, "cmd": str}
    """
    cmdline = subprocess.list2cmdline([str(a) for a in argv])
    ret = {"code": 255, "result": [], "pid": None, "cmd": cmdline}

    if session_id in (None, ""):
        session_id = active_session_id()
    if session_id is None:
        logger.warning("winsession: aucune session utilisateur active")
        ret["code"] = 255
        return ret

    token = None
    env = None
    hproc = hthread = None
    try:
        token = _user_token_in_session(session_id) if as_user else _system_token_in_session(session_id)
        try:
            env = win32profile.CreateEnvironmentBlock(token, False)
        except Exception:
            env = None

        si = win32process.STARTUPINFO()
        si.lpDesktop = "winsta0\\default"
        si.dwFlags = win32con.STARTF_USESHOWWINDOW
        si.wShowWindow = win32con.SW_HIDE if hidden else win32con.SW_SHOWNORMAL

        flags = win32con.CREATE_UNICODE_ENVIRONMENT | win32con.CREATE_NEW_PROCESS_GROUP

        hproc, hthread, pid, _tid = win32process.CreateProcessAsUser(
            token, None, cmdline, None, None, False, flags, env, cwd, si
        )
        ret["pid"] = pid
        logger.debug("winsession: pid %s lancé en session %s : %s" % (pid, session_id, cmdline))

        if not wait:
            ret["code"] = 0
            return ret

        rc = win32event.WaitForSingleObject(hproc, int(timeout * 1000))
        if rc == win32event.WAIT_TIMEOUT:
            logger.warning("winsession: délai dépassé (%ss), arrêt du pid %s" % (timeout, pid))
            win32process.TerminateProcess(hproc, WAIT_TIMEOUT_CODE)
            ret["code"] = WAIT_TIMEOUT_CODE
        else:
            ret["code"] = win32process.GetExitCodeProcess(hproc)
    except Exception as e:
        logger.error("winsession: échec du lancement de %s : %s" % (cmdline, e))
        ret["result"] = [str(e)]
        ret["code"] = 255
    finally:
        for h in (hthread, hproc, token):
            try:
                if h is not None:
                    h.Close()
            except Exception:
                pass
    return ret


class SessionCommand:
    """Commande différée, exécutée par run() comme shellcommandtimeout."""

    def __init__(self, argv, session_id=None, as_user=False):
        self.argv = argv
        self.session_id = session_id
        self.as_user = as_user

    def run(self, timeout=600):
        return run_in_session(
            self.argv, session_id=self.session_id, wait=True,
            timeout=timeout, as_user=self.as_user,
        )

    def __str__(self):
        return "[session %s] %s" % (self.session_id, subprocess.list2cmdline([str(a) for a in self.argv]))

    __repr__ = __str__
