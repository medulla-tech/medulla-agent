# SPDX-FileCopyrightText: 2024-2026 Medulla / Natsu, http://www.medulla-tech.io
# SPDX-License-Identifier: GPL-3.0-or-later

from setuptools import setup
import sys
from distutils.command.install import INSTALL_SCHEMES

import os

with open("README.md", "r") as fh:
    long_description = fh.read()

for scheme in list(INSTALL_SCHEMES.values()):
    scheme["data"] = os.path.join(scheme["purelib"], "pulse_xmpp_agent")

if sys.platform == "darwin":
    platform_requires = ["pycryptodome >= 3.15.0"]
elif sys.platform.startswith("win"):
    platform_requires = [
        "pathlib >= 1.0.1",
        "pypiwin32 >= 223",
        "comtypes >= 1.1.14",
        "wmi >= 1.5.1",
        "pycryptodome >= 3.15.0",
        "cryptography >= 41.0.2",
    ]
else:
    platform_requires = [
        "posix_ipc >= 1.0.5",
        "pycryptodomex >= 3.15.0",
        "xmltodict",
        "aiofiles",
        "websockets",
        "distro",
    ]

setup(
    name="pulse_xmpp_agent",
    version="5.6.6",
    author="MEDULLA",
    author_email="contact@medulla-tech.io",
    description="XMPP Agent for Medulla",
    long_description=long_description,
    url="https://medulla-tech.io/",
    include_package_data=True,
    packages=[
        "pulse_xmpp_agent",
        "pulse_xmpp_agent.lib",
        "pulse_xmpp_agent.pluginsmachine",
        "pulse_xmpp_agent.script",
        "pulse_xmpp_agent.descriptor_scheduler_machine",
    ],
    classifiers=[
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.13",
        "License :: OSI Approved :: GNU General Public License v2 or later (GPLv2+)",
        "Operating System :: OS Independent",
    ],
    install_requires=[
        "wheel",
        "slixmpp >= 1.8.5",
        "pycurl >= 7.45.1",
        "lxml >= 4.9.1",
        "croniter >= 1.3.5",
        "psutil >= 5.9.1",
        "requests >= 2.28.1",
        "lmdb",
        "PyYAML",
        "netaddr",
        "packaging",
        "pillow",
        "netifaces_plus",
    ]
    + platform_requires,
)
