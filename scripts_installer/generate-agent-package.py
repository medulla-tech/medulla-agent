#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2024-2026 Medulla / Natsu, http://www.medulla-tech.io
# SPDX-License-Identifier: GPL-3.0-or-later
"""
Generates a Medulla package used to upgrade the Medulla agent on Windows machines.
The generated package is a dynamic package and can be deployed by passing the following json:
    {"SERVER": "Your_Server_Name", "TAG": "Your_Tag_Name"}

The deployment succeeds when the Windows task is scheduled, not when the
installation completes. The task starts two minutes later and records its
installer command and result under Program Files\\Medulla\\tmp\\<run-id>\\upgrade.log.
Before scheduling the task, the package checks that the server's
/medulla_agent/<tag>/parameters.tar URL is accessible over HTTPS.
If the check fails, the deployment log explains what to verify.
The deployment may replace @@@DYNAMIC_PARAM@@@SERVER@@@ and @@@DYNAMIC_PARAM@@@TAG@@@ before execution. If
absent, configuration_server.confserver from
/var/lib/pulse2/clients/config/agentconf.ini and "default" are used respectively.
These values are passed to the BASE installer as /server and /tag.

Usage:
    generate-agent-package.py [--version 5.0.0] [--installer <path>]

By default, the installer is
/var/lib/pulse2/clients/win/Medulla-Agent-windows-BASE-latest.exe.
Without --version, the version preceding "git" in the installed Debian package
pulse-agent-installers is used.

All existing Medulla Agent* package directories in the global share are replaced
or removed; the newest matching global package's UUID is reused.
After generation, the entire package database and package links are rebuilt;
invalid packages can be moved to the package error directory. Rebuild output is
written to /tmp/pulse2-generation_package.log.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid as uuidlib
from datetime import datetime

from packaging.version import InvalidVersion, Version


TASK_SCRIPT_NAME = "medulla-agent-upgrade.ps1"
GLOBAL_PACKAGE_DIR = "/var/lib/pulse2/packages/sharing/global"
PACKAGE_REBUILD_LOG = "/tmp/pulse2-generation_package.log"
PACKAGE_CONFIG = "/etc/mmc/plugins/pkgs.ini.local"
TASK_SCRIPT = r"""param([string]$ServerName, [string]$Tag)
$ErrorActionPreference = 'Stop'
$directory = $PSScriptRoot
$root = Split-Path -Parent $directory
$lock = Join-Path $root 'upgrade.lock'
$log = Join-Path $directory 'upgrade.log'
$installer = Join-Path $root ("medulla-agent-upgrade-{0}.exe" -f (Split-Path -Leaf $directory))
$servicesToRestore = @()
$exitCode = 1

function Write-UpgradeLog([string]$message) {
    Add-Content -LiteralPath $log -Value ("{0} {1}" -f (Get-Date -Format o), $message) -Encoding UTF8
}

try {
    if ((Get-Content -LiteralPath $lock -Raw).Trim() -ne (Split-Path -Leaf $directory)) {
        throw 'Upgrade lock does not match this task'
    }
    if ($ServerName -notmatch '^[A-Za-z0-9][A-Za-z0-9.:-]*$' -or
        $Tag -notmatch '^[A-Za-z0-9][A-Za-z0-9.:-]*$') {
        throw 'Invalid server or tag for the BASE installer'
    }
    Write-UpgradeLog 'Starting scheduled agent upgrade'
    $installerArguments = @('/S', "/server=$ServerName", "/tag=$Tag")
    Write-UpgradeLog ('Installer command: "{0}" {1}' -f $installer, ($installerArguments -join ' '))
    foreach ($name in @('medullaagent', 'medullanetnotify')) {
        $service = Get-Service -Name $name -ErrorAction SilentlyContinue
        if (-not $service) {
            if ($name -eq 'medullaagent') { throw 'medullaagent service not found' }
            continue
        }
        if ($service.Status -ne 'Stopped') {
            $servicesToRestore += $name
            Write-UpgradeLog "Stopping service $name"
            Stop-Service -Name $name -ErrorAction Stop
            $service.WaitForStatus('Stopped', [TimeSpan]::FromMinutes(2))
        }
    }
    Write-UpgradeLog 'Launching installer silently'
    $process = Start-Process -FilePath $installer -ArgumentList $installerArguments -Wait -PassThru `
        -RedirectStandardOutput (Join-Path $directory 'installer-stdout.log') `
        -RedirectStandardError (Join-Path $directory 'installer-stderr.log')
    $exitCode = $process.ExitCode
    Write-UpgradeLog "Installer exit code: $exitCode"
} catch {
    $exitCode = 1
    Write-UpgradeLog ("Upgrade failed: " + $_.Exception.ToString())
} finally {
    foreach ($name in $servicesToRestore) {
        try {
            $service = Get-Service -Name $name -ErrorAction Stop
            if ($service.Status -ne 'Running') {
                Write-UpgradeLog "Starting service $name"
                Start-Service -Name $name -ErrorAction Stop
                $service.WaitForStatus('Running', [TimeSpan]::FromMinutes(2))
            }
        } catch {
            $exitCode = 1
            Write-UpgradeLog ("Could not start service ${name}: " + $_.Exception.ToString())
        }
    }
    if ($exitCode -eq 0) {
        try {
            Remove-Item -LiteralPath $installer -ErrorAction Stop
        } catch {
            $exitCode = 1
            Write-UpgradeLog ("Could not remove staged installer: " + $_.Exception.ToString())
        }
    }
    try {
        if ((Get-Content -LiteralPath $lock -Raw).Trim() -eq (Split-Path -Leaf $directory)) {
            Remove-Item -LiteralPath $lock -ErrorAction Stop
        }
    } catch {
        $exitCode = 1
        Write-UpgradeLog ("Could not remove upgrade lock: " + $_.Exception.ToString())
    }
}
exit $exitCode
"""


def md5sum(path):
    """Return the hexadecimal MD5 digest of a file."""
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def configured_server():
    """Read and validate the default configuration server using crudini."""
    try:
        result = subprocess.run(
            ["crudini", "--get", "/var/lib/pulse2/clients/config/agentconf.ini",
             "configuration_server", "confserver"],
            check=True, capture_output=True, text=True,
        )
    except subprocess.CalledProcessError as exc:
        raise RuntimeError("Could not read configuration_server.confserver (exit %s)" % exc.returncode) from exc
    except OSError as exc:
        raise RuntimeError("Could not run crudini: %s" % exc) from exc
    server = result.stdout.strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]*", server):
        raise ValueError("configuration_server.confserver must contain one valid server")
    return server


def build_parameters_script(server):
    """Build the shared server and tag resolution and validation script."""
    return r"""$serverName = '@@@DYNAMIC_PARAM@@@SERVER@@@'
$tag = '@@@DYNAMIC_PARAM@@@TAG@@@'
$serverPlaceholder = '@@@' + 'DYNAMIC_PARAM' + '@@@' + 'SERVER' + '@@@'
$tagPlaceholder = '@@@' + 'DYNAMIC_PARAM' + '@@@' + 'TAG' + '@@@'
if ([string]::IsNullOrWhiteSpace($serverName) -or $serverName -eq $serverPlaceholder) {
    $serverName = '__GENERATOR_SERVER__'
}
if ([string]::IsNullOrWhiteSpace($tag) -or $tag -eq $tagPlaceholder) {
    $tag = 'default'
}
if ($serverName -notmatch '^[A-Za-z0-9][A-Za-z0-9.:-]*$' -or
    $tag -notmatch '^[A-Za-z0-9][A-Za-z0-9.:-]*$') {
    throw 'Invalid server or tag for the BASE installer'
}
""".replace("__GENERATOR_SERVER__", server)


def build_url_check_script(server):
    """Build a PowerShell script that checks the parameters URL with an HTTPS GET."""
    return r"""$ErrorActionPreference = 'Stop'
$response = $null
$url = ''
try {
__PARAMETERS__
    $url = "https://${serverName}/medulla_agent/${tag}/parameters.tar"
    $request = [System.Net.WebRequest]::Create($url)
    $request.Method = 'GET'
    $request.Timeout = 30000
    $response = $request.GetResponse()
    $status = [int]$response.StatusCode
    if ($status -lt 200 -or $status -ge 300) {
        throw "Unexpected HTTP status $status"
    }
    Write-Output "Parameters URL accessible: $url (HTTP $status)"
} catch {
    Write-Error ("Cannot access parameters URL '{0}': {1}" -f $url, $_.Exception.ToString())
    exit 1
} finally {
    if ($null -ne $response) { $response.Close() }
}
""".replace("__PARAMETERS__", build_parameters_script(server))


def build_script(installer_name, server=None):
    """Build the PowerShell deployment script that stages and schedules the upgrade."""
    installer_name = installer_name.replace("'", "''")
    if server is None:
        server = configured_server()
    return r"""$ErrorActionPreference = 'Stop'
$package = (Get-Location).Path
$programFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
$root = Join-Path $programFiles 'Medulla\tmp'
$runId = [Guid]::NewGuid().ToString()
$directory = Join-Path $root $runId
$installer = Join-Path $root ("medulla-agent-upgrade-{0}.exe" -f $runId)
$lock = Join-Path $root 'upgrade.lock'
$locked = $false
$registered = $false

try {
__PARAMETERS__
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $stream = [System.IO.File]::Open($lock, [System.IO.FileMode]::CreateNew,
        [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    $locked = $true
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($runId)
        $stream.Write($bytes, 0, $bytes.Length)
    } finally {
        $stream.Dispose()
    }
    New-Item -ItemType Directory -Path $directory | Out-Null
    Copy-Item -LiteralPath (Join-Path $package '__INSTALLER__') -Destination $installer
    Copy-Item -LiteralPath (Join-Path $package '__TASK_SCRIPT__') -Destination (Join-Path $directory '__TASK_SCRIPT__')

    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -ServerName "{1}" -Tag "{2}"' -f (Join-Path $directory '__TASK_SCRIPT__'), $serverName, $tag
    $action = New-ScheduledTaskAction -Execute $powershell -Argument $arguments
    $trigger = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(2))
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName 'MedullaAgentUpgrade' -Action $action -Trigger $trigger `
        -Settings $settings -Principal $principal -Force | Out-Null
    $registered = $true
    Write-Output "Upgrade scheduled; installation result will be written to $directory\upgrade.log"
} catch {
    if ($locked -and -not $registered) {
        Remove-Item -LiteralPath $lock -ErrorAction Stop
    }
    Write-Error ("Could not schedule agent upgrade: " + $_.Exception.ToString())
    exit 1
}
""".replace("__PARAMETERS__", build_parameters_script(server)).replace(
    "__TASK_SCRIPT__", TASK_SCRIPT_NAME
).replace("__INSTALLER__", installer_name)


def build_xmppdeploy(name, version, description, installer_name, pkg_uuid):
    """Build the Windows deployment descriptor with a Base64-encoded script."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    server = configured_server()
    check_script = base64.b64encode(build_url_check_script(server).encode("utf-8")).decode("ascii")
    script = base64.b64encode(build_script(installer_name, server).encode("utf-8")).decode("ascii")
    return {
        "info": {
            "name": name,
            "description": description,
            "version": version,
            "software": "Medulla Agent",
            "transferfile": True,
            "methodetransfert": "pushrsync",
            "Dependency": [],
            "metagenerator": "manual",
            "launcher": "",
            "localisation_server": "global",
            "previous_localisation_server": "global",
            "creator": "root",
            "creation_date": now,
            "editor": "",
            "edition_date": "",
            "spooling": "ordinary",
            "packageUuid": pkg_uuid,
        },
        "win": {
            "sequence": [
                {
                    "step": 0,
                    "action": "actionprocessscriptfile",
                    "typescript": "powershell",
                    "script": check_script,
                    "actionlabel": "check_parameters_url",
                    "codereturn": "",
                    "10@lastlines": "10@lastlines",
                    "timeout": "60",
                    "success": 1,
                    "error": 3,
                    "gotoreturncode@!=0": "parameters_url_error",
                },
                {
                    "step": 1,
                    "action": "actionprocessscriptfile",
                    "typescript": "powershell",
                    "script": script,
                    "actionlabel": "upgrade_agent",
                    "codereturn": "",
                    "10@lastlines": "10@lastlines",
                    "timeout": "1800",
                    "success": 2,
                    "error": 4,
                    "gotoreturncode@!=0": "END_ERROR",
                },
                {
                    "step": 2,
                    "action": "actionsuccescompletedend",
                    "actionlabel": "END_SUCCESS",
                    "clear": "False",
                    "inventory": "False",
                },
                {
                    "step": 3,
                    "action": "action_comment",
                    "actionlabel": "parameters_url_error",
                    "comment": (
                        "Parameters check failed; the upgrade task was not scheduled. "
                        "Verify the SERVER and TAG deployment values (or their defaults) "
                        "and that this Windows machine can access "
                        "https://SERVER/medulla_agent/TAG/parameters.tar. "
                        "Check DNS, network connectivity, the TLS certificate and the server's HTTP response."
                    ),
                },
                {
                    "step": 4,
                    "action": "actionerrorcompletedend",
                    "actionlabel": "END_ERROR",
                },
            ]
        },
        "metaparameter": {
            "win": {
                "label": {
                    "check_parameters_url": 0,
                    "upgrade_agent": 1,
                    "END_SUCCESS": 2,
                    "parameters_url_error": 3,
                    "END_ERROR": 4,
                }
            },
            "os": ["win"],
            "uuid": pkg_uuid,
        },
    }


def build_conf(name, version, description, pkg_uuid):
    """Build the package metadata stored in conf.json."""
    return {
        "localisation_server": "global",
        "previous_localisation_server": "global",
        "sub_packages": [],
        "metagenerator": "manual",
        "description": description,
        "creator": "root",
        "edition_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "editor": "",
        "creation_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "targetos": "win",
        "reboot": 0,
        "inventory": {
            "associateinventory": "1",
            "licenses": "",
            "queries": {"Qversion": version, "Qvendor": "Medulla", "boolcnd": "", "Qsoftware": "Medulla Agent"},
        },
        "version": version,
        "entity_id": "0",
        "id": pkg_uuid,
        "name": name,
        "commands": {
            "postCommandSuccess": {"command": "", "name": ""},
            "command": {"command": "", "name": ""},
            "postCommandFailure": {"command": "", "name": ""},
            "installInit": {"command": "", "name": ""},
            "preCommand": {"command": "", "name": ""},
        },
    }


def installed_installer_version():
    """Derive the agent version preceding 'git' from the installed Debian package."""
    try:
        result = subprocess.run(
            ["dpkg-query", "-W", "-f=${db:Status-Status}\t${Version}", "pulse-agent-installers"],
            check=True, capture_output=True, text=True,
        )
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(
            "Could not query pulse-agent-installers (exit %s): %s" %
            (exc.returncode, exc.stderr.strip())
        ) from exc
    except OSError as exc:
        raise RuntimeError("Could not run dpkg-query: %s" % exc) from exc

    fields = result.stdout.strip().split("\t")
    if len(fields) != 2 or fields[0] != "installed":
        raise ValueError("pulse-agent-installers is not installed or its version could not be read")
    version, separator, _ = fields[1].partition("git")
    try:
        if not separator:
            raise InvalidVersion("missing git suffix")
        Version(version)
    except InvalidVersion as exc:
        raise ValueError(
            "Cannot derive an agent version from pulse-agent-installers version %r; use --version" %
            fields[1]
        ) from exc
    return version


def mysql_query(query):
    """Run a query against pkgs using Medulla's MySQL defaults and return its rows."""
    try:
        result = subprocess.run(
            ["mysql", "--defaults-group-suffix=medulla", "--batch",
             "--skip-column-names", "--raw", "--execute", query, "pkgs"],
            check=True, capture_output=True, text=True,
        )
    except subprocess.CalledProcessError as exc:
        raise RuntimeError("MySQL query failed: %s" % exc.stderr.strip()) from exc
    except OSError as exc:
        raise RuntimeError("Could not run mysql: %s" % exc) from exc
    return result.stdout.splitlines()


def read_database_settings():
    """Read and validate package database settings, applying configured defaults."""
    settings = {}
    for key, default in (("dbhost", "localhost"), ("dbport", "3306"),
                         ("dbpasswd", None), ("dbuser", "mmc")):
        try:
            result = subprocess.run(
                ["crudini", "--get", PACKAGE_CONFIG, "database", key],
                check=True, capture_output=True, text=True,
            )
        except subprocess.CalledProcessError as exc:
            if default is None:
                raise RuntimeError("Could not read database %s from %s" % (key, PACKAGE_CONFIG)) from exc
            print("Warning: could not read database %s; using %s" % (key, default), file=sys.stderr)
            settings[key] = default
            continue
        except OSError as exc:
            raise RuntimeError("Could not run crudini: %s" % exc) from exc
        value = result.stdout.rstrip("\r\n")
        if key != "dbpasswd":
            value = value.strip()
        if not value:
            raise ValueError("Database %s in %s is empty" % (key, PACKAGE_CONFIG))
        settings[key] = value
    port = settings["dbport"]
    if not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError("Invalid database port in %s" % PACKAGE_CONFIG)
    return settings


def rebuild_package_database(pkg_uuid, version, name):
    """Rebuild the package database and links, then verify the generated package."""
    settings = read_database_settings()
    command = [
        "/usr/sbin/pulse2-generation_package.py",
        "-H", settings["dbhost"], "-P", settings["dbport"],
        "-u", settings["dbuser"], "-p", settings["dbpasswd"],
        "-g", "-m", "-l", "-r",
    ]
    fd = os.open(PACKAGE_REBUILD_LOG, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise RuntimeError("Unsafe package rebuild log: %s" % PACKAGE_REBUILD_LOG)
        os.fchmod(fd, 0o600)
        os.ftruncate(fd, 0)
        with os.fdopen(fd, "w", encoding="utf-8") as log:
            fd = -1
            try:
                subprocess.run(command, check=True, stdout=log, stderr=subprocess.STDOUT)
            except subprocess.CalledProcessError as exc:
                raise RuntimeError(
                    "Package database rebuild failed (exit %s); see %s" %
                    (exc.returncode, PACKAGE_REBUILD_LOG)
                ) from exc
            except OSError as exc:
                raise RuntimeError("Could not run package database rebuild: %s" % exc) from exc
    finally:
        if fd != -1:
            os.close(fd)

    with open(PACKAGE_REBUILD_LOG, encoding="utf-8", errors="replace") as log:
        if any("PACKAGE ERROR INJECTION" in line or "Traceback (most recent call last):" in line for line in log):
            raise RuntimeError("Package database rebuild reported errors; see %s" % PACKAGE_REBUILD_LOG)
    rows = mysql_query("SELECT uuid, version, label FROM pkgs.packages WHERE uuid = '%s'" % pkg_uuid)
    if rows != ["%s\t%s\t%s" % (pkg_uuid, version, name)]:
        raise RuntimeError("Generated package was not registered correctly; see %s" % PACKAGE_REBUILD_LOG)


def find_previous_packages():
    """Return the global share and matching packages ordered by version and ID.

    Each package is a tuple of parsed version, database ID, UUID, and share ID.
    """
    shares = mysql_query(
        "SELECT id, share_path FROM pkgs.pkgs_shares "
        "WHERE type = 'global' OR name = 'global' ORDER BY id ASC LIMIT 1"
    )
    if len(shares) != 1:
        raise ValueError("Could not find the global package share in pkgs.pkgs_shares")
    share_fields = shares[0].split("\t")
    if len(share_fields) != 2 or not share_fields[0].isdigit() or not os.path.isabs(share_fields[1]):
        raise ValueError("Invalid global share returned by MySQL")
    share_id, global_path = int(share_fields[0]), share_fields[1]

    rows = mysql_query(
        "SELECT id, uuid, version, COALESCE(pkgs_share_id, 0) "
        "FROM pkgs.packages WHERE LOWER(label) LIKE 'medulla agent%%' "
        "AND pkgs_share_id = %d ORDER BY id" % share_id
    )
    packages = []
    for row in rows:
        fields = row.split("\t")
        if len(fields) != 4 or not fields[0].isdigit() or not fields[3].isdigit():
            raise ValueError("Invalid package row returned by MySQL: %s" % row)
        if int(fields[3]) != share_id:
            continue
        try:
            canonical_uuid = str(uuidlib.UUID(fields[1]))
            version = Version(fields[2])
        except (ValueError, InvalidVersion) as exc:
            raise ValueError("Invalid UUID or version in package row: %s" % row) from exc
        if canonical_uuid != fields[1].lower():
            raise ValueError("Non-canonical UUID in package row: %s" % fields[1])
        packages.append((version, int(fields[0]), fields[1], int(fields[3])))
    packages.sort(reverse=True)
    return global_path, share_id, packages


def verify_package_directory(path, pkg_uuid, expected_version=None):
    """Validate a non-symlink package directory and its UUID, name, and optional version."""
    if os.path.islink(path) or not os.path.isdir(path):
        raise ValueError("Not a package directory: %s" % path)
    conf_path = os.path.join(path, "conf.json")
    with open(conf_path, encoding="utf-8") as conf_file:
        conf = json.load(conf_file)
    if (not isinstance(conf, dict) or conf.get("id") != pkg_uuid
            or not isinstance(conf.get("name"), str)
            or not conf["name"].lower().startswith("medulla agent")):
        raise ValueError("Package metadata does not match %s" % path)
    if expected_version is not None:
        try:
            actual_version = Version(conf.get("version", ""))
        except (InvalidVersion, TypeError) as exc:
            raise ValueError("Invalid package version in %s" % path) from exc
        if actual_version != expected_version:
            raise ValueError("Package version differs from MySQL record: %s" % path)


def main():
    """Generate the global upgrade package and rebuild the package database."""
    parser = argparse.ArgumentParser(description="Generate Medulla agent upgrade package")
    parser.add_argument(
        "--installer", default="/var/lib/pulse2/clients/win/Medulla-Agent-windows-BASE-latest.exe",
        help="Path to the Windows agent installer (default: %(default)s)",
    )
    parser.add_argument("--version", help="Agent version (default: derived from pulse-agent-installers)")
    args = parser.parse_args()

    if not os.path.isfile(args.installer):
        sys.exit("Installer not found: %s" % args.installer)

    try:
        if args.version is None:
            args.version = installed_installer_version()
        global_path, _, packages = find_previous_packages()
        output = os.path.abspath(GLOBAL_PACKAGE_DIR)
        if os.path.realpath(global_path) != os.path.realpath(output):
            raise ValueError("Configured global share is not the package rebuild's global directory: %s" % global_path)
        pkg_uuid = packages[0][2] if packages else str(uuidlib.uuid4())
        pkg_dir = os.path.join(output, pkg_uuid)
        old_paths = []
        if packages:
            old_paths = [
                (os.path.join(output, package[2]), package[2], package[0])
                for package in packages[1:]
            ]

        share_parent = os.path.dirname(os.path.normpath(output))
        link_root = None
        if os.path.basename(share_parent) == "sharing":
            link_root = os.path.dirname(share_parent)
        package_link = os.path.join(link_root, pkg_uuid) if link_root else None
        if package_link and os.path.lexists(package_link):
            if not os.path.islink(package_link) or os.path.realpath(package_link) != os.path.realpath(pkg_dir):
                raise ValueError("Package link points elsewhere or is not a link: %s" % package_link)
        old_links = []
        if link_root:
            for path, uid, _ in old_paths:
                link = os.path.join(link_root, uid)
                if os.path.islink(link) and os.path.realpath(link) == os.path.realpath(path):
                    old_links.append((link, path))
        existing = [(pkg_dir, pkg_uuid, None)] + old_paths
        existing = [(path, uid, version) for path, uid, version in existing if os.path.lexists(path)]
        for path, uid, version in existing:
            verify_package_directory(path, uid, version)

        os.makedirs(output, exist_ok=True)
        work_dir = tempfile.mkdtemp(prefix=".medulla-agent-upgrade-", dir=output)
        staged = os.path.join(work_dir, "package")
        backup = os.path.join(work_dir, "previous")
        try:
            os.mkdir(staged)
            installer_name = os.path.basename(args.installer)
            shutil.copy2(args.installer, os.path.join(staged, installer_name))
            with open(os.path.join(staged, TASK_SCRIPT_NAME), "w", encoding="utf-8", newline="\r\n") as f:
                f.write(TASK_SCRIPT)
            name = "Medulla Agent"
            description = "Upgrade Medulla agent to version %s" % (
                args.version,
            )
            with open(os.path.join(staged, "xmppdeploy.json"), "w", encoding="utf-8") as f:
                json.dump(build_xmppdeploy(name, args.version, description, installer_name, pkg_uuid), f, indent=4)
            with open(os.path.join(staged, "conf.json"), "w", encoding="utf-8") as f:
                json.dump(build_conf(name, args.version, description, pkg_uuid), f, indent=4)

            if os.path.lexists(pkg_dir):
                os.rename(pkg_dir, backup)
            try:
                os.rename(staged, pkg_dir)
            except OSError:
                if os.path.exists(backup):
                    os.rename(backup, pkg_dir)
                raise
            if os.path.exists(backup):
                shutil.rmtree(backup)
            if package_link and not os.path.lexists(package_link):
                os.symlink(pkg_dir, package_link)
            for path, uid, version in old_paths:
                if os.path.lexists(path):
                    verify_package_directory(path, uid, version)
                    shutil.rmtree(path)
                    print("Removed previous package directory: %s" % path)
            for link, path in old_links:
                if not os.path.islink(link) or os.path.realpath(link) != os.path.realpath(path):
                    raise ValueError("Package link changed during generation: %s" % link)
                os.unlink(link)
                print("Removed previous package link: %s" % link)
        finally:
            if not os.path.exists(backup):
                shutil.rmtree(work_dir)
            else:
                print("Previous package retained at: %s" % backup, file=sys.stderr)

        print("Package generated: %s" % pkg_dir)
        try:
            rebuild_package_database(pkg_uuid, args.version, name)
        except (OSError, ValueError, RuntimeError) as exc:
            raise RuntimeError("Package generated at %s, but database rebuild failed: %s" % (pkg_dir, exc)) from exc
        print("Package database rebuilt; log: %s" % PACKAGE_REBUILD_LOG)
    except (OSError, ValueError, RuntimeError) as exc:
        sys.exit("Error: %s" % exc)


if __name__ == "__main__":
    main()
