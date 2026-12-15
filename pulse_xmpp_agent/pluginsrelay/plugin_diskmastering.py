# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2025-2026 Medulla <medulla-tech.io>
# SPDX-License-Identifier: GPL-3.0-or-later

import logging
import json
from lib.utils import set_logging_level

plugin = {"VERSION": "0.2", "NAME": "diskmastering", "TYPE": "relayserver"}  # fmt: skip

logger = logging.getLogger()


@set_logging_level
def action(objectxmpp, action, sessionid, data, message, dataerreur):
    # To complete : for later uses
    pass