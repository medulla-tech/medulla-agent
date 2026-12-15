#!/usr/bin/env python3
# -*- coding: utf-8; -*-
# SPDX-FileCopyrightText: 2016-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later


import sys
import os
import logging
from lib.utils import Env
from lib.agentconffile import (
    conffilename,
    medullaPath,
    directoryconffile,
    pulseTempDir,
    conffilenametmp,
    rotation_file,
)
import lmdb
from lib.manageDb import ManageDb

logger = logging.getLogger()


class manageschedulerdeploy:
    def __init__(self, namebase="BDtimedeploy"):
        name_basecmd = f"{namebase}cmddb"
        name_basesession = f"{namebase}sessiondb"
        self.openbool = False
        path_bd = self.bddir()
        if path_bd is not None:
            if not os.path.exists(path_bd):
                os.makedirs(path_bd, mode=0o700)
            self.name_basesession = os.path.join(path_bd, name_basesession)
            self.name_basecmd = os.path.join(path_bd, name_basecmd)
            # on del base if name prefix underscore
            self.name_basesessioncorrup = os.path.join(
                path_bd, f"__db.{name_basesession}"
            )
            self.name_basecmdcorrup = os.path.join(path_bd, f"__db.{name_basecmd}")
            if os.path.exists(self.name_basesessioncorrup):
                logger.warning(
                    "Deployment schedule database %s may be corrupted, %s exists",
                    self.name_basesession,
                    self.name_basesessioncorrup,
                )
            if os.path.exists(self.name_basecmdcorrup):
                logger.warning(
                    "Deployment schedule database %s may be corrupted, %s exists",
                    self.name_basecmd,
                    self.name_basecmdcorrup,
                )

            if sys.platform.startswith("darwin"):
                if not os.path.isdir(self.name_basesession):
                    os.makedirs(self.name_basesession, mode=0o700)
                if not os.path.isdir(self.name_basecmd):
                    os.makedirs(self.name_basecmd, mode=0o700)

    def bddir(self):
        """
        This function is used to provide the sql file used.
        Returns:
            It returns the path + name of the sql file.
        """
        if sys.platform.startswith("linux"):
            return os.path.join(Env.user_dir(), "BDDeploy")
        elif sys.platform.startswith("win"):
            return os.path.join(medullaPath(), "var", "tmp", "BDDeploy")
        elif sys.platform.startswith("darwin"):
            return os.path.join("/opt", "medulla", "BDDeploy")
        else:
            return None

    def openbase(self):
        """
        This function is used to open and give acces to the
        database.
        If the database does not exist it will create it.
        And if we fail to read the database, we delete it
        and recreate a new one.
        """
        try:
            self.dbsessionscheduler = lmdb.open(
                self.name_basesession, map_size=10485760
            )
            self.dblaunchcmd = self.dbsessionscheduler.begin(write=True)
        except Exception:
            logger.exception(
                "Failed to open deployment schedule database %s, database recreated",
                self.name_basesession,
            )
            os.remove(self.name_basesession)
            self.dbsessionscheduler = lmdb.open(
                self.name_basesession, map_size=10485760
            )
            self.dblaunchcmd = self.dbsessionscheduler.begin(write=True)

        try:
            self.dbcmdscheduler = lmdb.open(self.name_basesession, map_size=10485760)
            self.dblaunchcmd = self.dbcmdscheduler.begin(write=True)
        except Exception:
            logger.exception(
                "Failed to open deployment schedule database %s, database recreated",
                self.name_basecmd,
            )
            os.remove(self.name_basecmd)
            self.dbcmdscheduler = lmdb.open(self.name_basesession, map_size=10485760)
            self.dblaunchcmd = self.dbcmdscheduler.begin(write=True)

    def closebase(self):
        """
        This function is used to correctly close the database.
        """
        self.dbcmdscheduler.close()
        self.dbsessionscheduler.close()

    def set_sesionscheduler(self, sessionid, objsession):
        sessionid = str(sessionid)
        try:
            self.openbase()
            self.dbsessionscheduler.put(bytearray(sessionid), bytearray(objsession))
        except Exception as exception_error:
            logger.error(
                "Failed to store scheduled deployment %s in %s: %s",
                sessionid,
                self.name_basesession,
                exception_error,
            )
        finally:
            self.closebase()

    def get_sesionscheduler(self, sessionid):
        sessionid = str(sessionid)
        data = ""
        try:
            self.openbase()
            data = self.dbsessionscheduler.get(bytearray(sessionid))
            if data is None:
                data = ""
        except Exception as exception_error:
            logger.error(
                "Failed to read scheduled deployment %s from %s: %s",
                sessionid,
                self.name_basesession,
                exception_error,
            )
        finally:
            self.closebase()
        return data

    def del_sesionscheduler(self, sessionid):
        data = ""
        sessionid = str(sessionid)
        try:
            self.openbase()
            if sys.platform.startswith("darwin"):
                data = self.dbsessionscheduler.delete(bytearray(sessionid))
            elif sessionid in self.dbsessionscheduler:
                del self.dbsessionscheduler[sessionid]
                self.dbsessionscheduler.sync()
            self.closebase()
        except Exception as exception_error:
            logger.error(
                "Failed to delete scheduled deployment %s from %s: %s",
                sessionid,
                self.name_basesession,
                exception_error,
            )
        finally:
            self.closebase()

        return data

class ManageDbScheduler(ManageDb):
    """
    Manage the Scheduler SQLite database.

    This class is a per-class singleton (inherited from ManageDb).
    Only one instance of ManageDbScheduler can exist per Python process.

    ⚠ IMPORTANT:
    - The first instantiation defines the agenttype and database path.
    - Subsequent instantiations will return the same instance and will NOT
      reconfigure the database, even if a different agenttype is provided.
    - This design assumes a single agent context per process.
    """


    tablename = "scheduler"   # ✅ NOM DE TABLE
    filename = "scheduler.db"

    def __init__(self, agenttype: str):
        """
        Initialize the Scheduler database manager.

        Parameters
        ----------
        agenttype : str
            Type of agent running the process.
            Expected values:
            - "machine"
            - "relayserver"

        Raises
        ------
        RuntimeError
            If the operating system is not supported.

        Notes
        -----
        This initializer is protected against multiple executions due to the
        singleton pattern. Only the first call has effect.
        """

        if getattr(self, "_initialized", False):
            return  # Prevent singleton reinitialization

        self._initialized = True

        # Global runtime context (required by Env)
        Env.agenttype = agenttype

        # Compute and prepare database directory
        bddir = self.create_bddir()
        self._ensure_directory(bddir)

        # Full database path
        self.path = os.path.join(bddir, self.filename)

        super().__init__()



    def create_bddir(self):
        """
        Return the BDDeploy directory depending on the operating system
        and the current agent type.

        Returns
        -------
        str
            Absolute path to the BDDeploy directory.

        Raises
        ------
        RuntimeError
            If the platform is not supported.

        Warnings
        --------
        - On Linux, this method relies on Env.agenttype being initialized.
        - The returned path does NOT guarantee that the directory exists.
          Use `_ensure_directory()` before accessing the database.
        """
        if sys.platform.startswith("linux"):
            return os.path.join(Env.user_dir(), "BDDeploy")

        elif sys.platform.startswith("win"):
            return os.path.join(
                medullaPath(), "var", "tmp", "BDDeploy"
            )

        elif sys.platform.startswith("darwin"):
            return os.path.join("/opt", "medulla", "BDDeploy")

        else:
            raise RuntimeError(f"Unsupported platform: {sys.platform}")



    def _ensure_directory(self, path):
        """
        Ensure that the given directory exists.

        Parameters
        ----------
        path : str
            Directory path to create if it does not exist.

        Raises
        ------
        OSError
            If the directory cannot be created.

        Notes
        -----
        - Directory permissions are set to 0700.
        - This method is safe to call multiple times.
        """
        if not os.path.exists(path):
            try:
                os.makedirs(path, mode=0o700)
                logger.debug("Scheduler database folder %s created", path)
            except Exception as e:
                logger.error(
                    "Failed to create scheduler database folder %s: %s", path, e
                )
                raise
