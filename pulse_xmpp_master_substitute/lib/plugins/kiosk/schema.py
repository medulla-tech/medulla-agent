# -*- coding: utf-8; -*-
# SPDX-FileCopyrightText: 2018-2023 Siveo <support@siveo.net>
# SPDX-License-Identifier: GPL-3.0-or-later

from sqlalchemy import Column, String, Integer, DateTime, Text, Enum
from sqlalchemy.dialects.mysql import INTEGER, TINYINT
from sqlalchemy.ext.declarative import declarative_base

Base = declarative_base()


class DBObj(object):
    # Function to convert mapped object to Dict
    # TODO : Do the same for relations [convert relations to subdicts]
    def toDict(self, relations=True):
        d = self.__dict__
        # Convert relations to dict, if 'relations'
        for k in d.copy():
            if isinstance(d[k], DBObj):
                if relations:
                    d[k] = d[k].toDict()
                else:
                    del d[k]
        # Delete Sqlachemy instance state
        if "_sa_instance_state" in d:
            del d["_sa_instance_state"]
        return d

    def fromDict(self, d, relations=False):
        # TODO: Test if d is dict
        if "_sa_instance_state" in d:
            del d["_sa_instance_state"]
        # Actually we don't support relations
        for key, value in d.items():
            if key and type(value) not in [type({}), type([])]:
                setattr(self, key, value)

    def __str__(self):
        return str(self.toDict())


class KioskDBObj(DBObj):
    # All Kiosk tables have id colmun as primary key
    id = Column(Integer, primary_key=True)


class Profiles(Base, KioskDBObj):
    # ====== Table name =========================
    __tablename__ = "profiles"
    # ====== Fields =============================
    name = Column(String(50))
    owner = Column(String(255), nullable=False, default="root")
    source = Column(String(255), nullable=False, default="ou")
    # GLPI entity owning the profile; without one it applies to no machine
    entity_id = Column(INTEGER(unsigned=True), nullable=True)
    active = Column(TINYINT)
    creation_date = Column(DateTime)


class Profile_has_package(Base, KioskDBObj):
    # ====== Table name =========================
    __tablename__ = "package_has_profil"
    # ====== Fields =============================
    package_uuid = Column(String(255), nullable=False)
    profil_id = Column(Integer, nullable=False)
    package_status = Column(Enum("allowed", "restricted"))


class Profile_has_ou(Base, KioskDBObj):
    # ====== Table name =========================
    __tablename__ = "profile_has_ous"
    # ====== Fields =============================
    profile_id = Column(Integer, nullable=False)
    ou = Column(Text)


class Machine_adgroups(Base, DBObj):
    # ====== Table name =========================
    __tablename__ = "machine_adgroups"
    # ====== Fields =============================
    # id of the machine in xmppmaster.machines
    machine_id = Column(Integer, primary_key=True, autoincrement=False)
    adname = Column(String(255), primary_key=True)
