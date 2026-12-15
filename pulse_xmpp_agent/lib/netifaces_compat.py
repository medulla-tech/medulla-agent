# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2026 NATSU SAS (Medulla-Tech)
# SPDX-License-Identifier: GPL-3.0-or-later
"""
Remplaçant de netifaces / netifaces_plus, sans extension compilée.

netifaces_plus n'est publié que pour certaines versions de Python : il
empêchait de passer l'agent à une version récente. Ce module expose la même
API, limitée à ce que Medulla utilise :

    interfaces()      -> liste des noms d'interfaces
    ifaddresses(nom)  -> {AF_LINK: [{"addr": mac}], AF_INET: [{"addr", "netmask",
                          "broadcast"}], AF_INET6: [{"addr", "netmask"}]}
    gateways()        -> {"default": {AF_INET: (passerelle, interface)},
                          AF_INET: [(passerelle, interface, est_defaut)]}
    AF_INET, AF_INET6, AF_LINK

Mêmes formats que netifaces, en particulier :
  - Windows : noms d'interfaces = GUID de l'adaptateur ("{...}"), comme netifaces ;
  - adresses MAC en minuscules "aa:bb:cc:dd:ee:ff".

Windows : API GetAdaptersAddresses (iphlpapi), appelée avec ctypes, comme le
fait netifaces en interne. Linux / macOS : psutil (déjà livré avec l'agent)
et la table de routage du système.

Utilisation (le vrai netifaces reste prioritaire s'il est installé) :
    try:
        import netifaces
    except ImportError:
        from lib import netifaces_compat as netifaces
"""

import socket
import subprocess
import sys

AF_INET = int(socket.AF_INET)
AF_INET6 = int(getattr(socket, "AF_INET6", 23 if sys.platform.startswith("win") else 10))
if sys.platform.startswith("win"):
    AF_LINK = -1000  # valeur de netifaces sous Windows
elif sys.platform.startswith("darwin"):
    AF_LINK = 18
else:
    AF_LINK = 17  # AF_PACKET


def _prefix_to_netmask_v4(prefix):
    prefix = max(0, min(32, int(prefix)))
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF if prefix else 0
    return socket.inet_ntoa(mask.to_bytes(4, "big"))


def _broadcast_v4(addr, netmask):
    a = int.from_bytes(socket.inet_aton(addr), "big")
    m = int.from_bytes(socket.inet_aton(netmask), "big")
    return socket.inet_ntoa(((a | (~m & 0xFFFFFFFF)) & 0xFFFFFFFF).to_bytes(4, "big"))


def _broadcast_v6(addr, prefix):
    """Comme netifaces sous Windows : adresse | ~masque (sans le suffixe %scope)."""
    prefix = max(0, min(128, int(prefix)))
    a = int.from_bytes(socket.inet_pton(socket.AF_INET6, addr), "big")
    hote = (1 << (128 - prefix)) - 1
    return socket.inet_ntop(socket.AF_INET6, (a | hote).to_bytes(16, "big"))


def _prefix_to_netmask_v6(prefix):
    prefix = max(0, min(128, int(prefix)))
    mask = ((1 << 128) - 1) ^ ((1 << (128 - prefix)) - 1) if prefix else 0
    return "%s/%d" % (socket.inet_ntop(socket.AF_INET6, mask.to_bytes(16, "big")), prefix)


# --------------------------------------------------------------------------
# Windows : GetAdaptersAddresses
# --------------------------------------------------------------------------
if sys.platform.startswith("win"):
    import ctypes
    from ctypes import wintypes

    _ERROR_BUFFER_OVERFLOW = 111
    _ERROR_NO_DATA = 232
    _GAA_FLAGS = 0x2 | 0x4 | 0x8 | 0x80  # sans anycast/multicast/DNS, avec passerelles
    _IF_OPER_STATUS_UP = 1

    class _SOCKADDR(ctypes.Structure):
        _fields_ = [("sa_family", ctypes.c_ushort), ("sa_data", ctypes.c_ubyte * 14)]

    class _SOCKET_ADDRESS(ctypes.Structure):
        _fields_ = [("lpSockaddr", ctypes.POINTER(_SOCKADDR)), ("iSockaddrLength", ctypes.c_int)]

    class _UNICAST(ctypes.Structure):
        pass

    _UNICAST._fields_ = [
        ("Length", wintypes.ULONG),
        ("Flags", wintypes.DWORD),
        ("Next", ctypes.POINTER(_UNICAST)),
        ("Address", _SOCKET_ADDRESS),
        ("PrefixOrigin", ctypes.c_int),
        ("SuffixOrigin", ctypes.c_int),
        ("DadState", ctypes.c_int),
        ("ValidLifetime", wintypes.ULONG),
        ("PreferredLifetime", wintypes.ULONG),
        ("LeaseLifetime", wintypes.ULONG),
        ("OnLinkPrefixLength", ctypes.c_ubyte),
    ]

    class _GATEWAY(ctypes.Structure):
        pass

    _GATEWAY._fields_ = [
        ("Length", wintypes.ULONG),
        ("Reserved", wintypes.DWORD),
        ("Next", ctypes.POINTER(_GATEWAY)),
        ("Address", _SOCKET_ADDRESS),
    ]

    class _ADAPTER(ctypes.Structure):
        pass

    _ADAPTER._fields_ = [
        ("Length", wintypes.ULONG),
        ("IfIndex", wintypes.DWORD),
        ("Next", ctypes.POINTER(_ADAPTER)),
        ("AdapterName", ctypes.c_char_p),
        ("FirstUnicastAddress", ctypes.POINTER(_UNICAST)),
        ("FirstAnycastAddress", ctypes.c_void_p),
        ("FirstMulticastAddress", ctypes.c_void_p),
        ("FirstDnsServerAddress", ctypes.c_void_p),
        ("DnsSuffix", ctypes.c_wchar_p),
        ("Description", ctypes.c_wchar_p),
        ("FriendlyName", ctypes.c_wchar_p),
        ("PhysicalAddress", ctypes.c_ubyte * 8),
        ("PhysicalAddressLength", wintypes.ULONG),
        ("Flags", wintypes.ULONG),
        ("Mtu", wintypes.ULONG),
        ("IfType", wintypes.ULONG),
        ("OperStatus", ctypes.c_int),
        ("Ipv6IfIndex", wintypes.DWORD),
        ("ZoneIndices", wintypes.ULONG * 16),
        ("FirstPrefix", ctypes.c_void_p),
        ("TransmitLinkSpeed", ctypes.c_ulonglong),
        ("ReceiveLinkSpeed", ctypes.c_ulonglong),
        ("FirstWinsServerAddress", ctypes.c_void_p),
        ("FirstGatewayAddress", ctypes.POINTER(_GATEWAY)),
        ("Ipv4Metric", wintypes.ULONG),
        ("Ipv6Metric", wintypes.ULONG),
    ]

    _iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
    _GetAdaptersAddresses = _iphlpapi.GetAdaptersAddresses
    _GetAdaptersAddresses.argtypes = [
        wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p,
        ctypes.POINTER(_ADAPTER), ctypes.POINTER(wintypes.ULONG),
    ]
    _GetAdaptersAddresses.restype = wintypes.ULONG

    def _sockaddr_to_str(sockaddr):
        if not sockaddr:
            return None, None
        family = sockaddr.contents.sa_family
        raw = ctypes.cast(sockaddr, ctypes.POINTER(ctypes.c_ubyte * 28)).contents
        if family == socket.AF_INET:
            return AF_INET, socket.inet_ntop(socket.AF_INET, bytes(raw[4:8]))
        if family == AF_INET6:
            return AF_INET6, socket.inet_ntop(socket.AF_INET6, bytes(raw[8:24]))
        return None, None

    def _adapters():
        """Liste de dicts décrivant chaque adaptateur (copie, rien ne pointe vers le tampon)."""
        size = wintypes.ULONG(16 * 1024)
        for _ in range(5):
            buf = ctypes.create_string_buffer(size.value)
            ret = _GetAdaptersAddresses(
                0, _GAA_FLAGS, None, ctypes.cast(buf, ctypes.POINTER(_ADAPTER)), ctypes.byref(size)
            )
            if ret == _ERROR_BUFFER_OVERFLOW:
                continue
            if ret == _ERROR_NO_DATA:
                return []
            if ret != 0:
                raise OSError(ret, "GetAdaptersAddresses a échoué")
            break
        else:
            raise OSError(_ERROR_BUFFER_OVERFLOW, "GetAdaptersAddresses : tampon insuffisant")

        result = []
        node = ctypes.cast(buf, ctypes.POINTER(_ADAPTER))
        while node:
            a = node.contents
            info = {
                "name": (a.AdapterName or b"").decode("ascii", "replace"),
                "mac": "",
                "inet": [],
                "inet6": [],
                "gateways": [],
                "up": a.OperStatus == _IF_OPER_STATUS_UP,
                "metric": a.Ipv4Metric,
            }
            if 0 < a.PhysicalAddressLength <= 8:
                info["mac"] = ":".join(
                    "%02x" % b for b in a.PhysicalAddress[: a.PhysicalAddressLength]
                )
            uni = a.FirstUnicastAddress
            while uni:
                u = uni.contents
                fam, addr = _sockaddr_to_str(u.Address.lpSockaddr)
                if fam == AF_INET:
                    mask = _prefix_to_netmask_v4(u.OnLinkPrefixLength)
                    info["inet"].append(
                        {"addr": addr, "netmask": mask, "broadcast": _broadcast_v4(addr, mask)}
                    )
                elif fam == AF_INET6:
                    # Comme netifaces sous Windows : suffixe %scope pour les
                    # adresses à portée limitée (fe80::...%13) et broadcast.
                    raw6 = ctypes.cast(
                        u.Address.lpSockaddr, ctypes.POINTER(ctypes.c_ubyte * 28)
                    ).contents
                    scope = int.from_bytes(bytes(raw6[24:28]), "little")
                    suffix = "%%%d" % scope if scope else ""
                    info["inet6"].append(
                        {
                            "addr": addr + suffix,
                            "netmask": _prefix_to_netmask_v6(u.OnLinkPrefixLength),
                            "broadcast": _broadcast_v6(addr, u.OnLinkPrefixLength) + suffix,
                        }
                    )
                uni = u.Next
            gw = a.FirstGatewayAddress
            while gw:
                g = gw.contents
                fam, addr = _sockaddr_to_str(g.Address.lpSockaddr)
                if fam is not None:
                    info["gateways"].append((fam, addr))
                gw = g.Next
            result.append(info)
            node = a.Next
        return result

    def interfaces():
        return [a["name"] for a in _adapters()]

    def ifaddresses(name):
        for a in _adapters():
            if a["name"] == name:
                # Comme netifaces sous Windows : AF_LINK toujours présent,
                # adresse vide sans adresse physique (boucle locale).
                res = {AF_LINK: [{"addr": a["mac"]}]}
                if a["inet"]:
                    res[AF_INET] = a["inet"]
                if a["inet6"]:
                    res[AF_INET6] = a["inet6"]
                return res
        raise ValueError("You must specify a valid interface name.")

    def gateways():
        res = {"default": {}}
        candidates = {AF_INET: [], AF_INET6: []}
        for a in _adapters():
            for fam, addr in a["gateways"]:
                res.setdefault(fam, []).append([addr, a["name"], False])
                if a["up"]:
                    candidates[fam].append((a["metric"], addr, a["name"]))
        for fam, lst in candidates.items():
            if lst:
                _, addr, name = min(lst, key=lambda x: x[0])
                res["default"][fam] = (addr, name)
                for entry in res[fam]:
                    if entry[0] == addr and entry[1] == name:
                        entry[2] = True
        for fam in (AF_INET, AF_INET6):
            if fam in res:
                res[fam] = [tuple(e) for e in res[fam]]
        return res

# --------------------------------------------------------------------------
# Linux / macOS : psutil + table de routage
# --------------------------------------------------------------------------
else:
    import psutil

    def interfaces():
        return list(psutil.net_if_addrs().keys())

    def ifaddresses(name):
        addrs = psutil.net_if_addrs()
        if name not in addrs:
            raise ValueError("You must specify a valid interface name.")
        res = {}
        try:
            flags = getattr(psutil.net_if_stats()[name], "flags", "") or ""
        except Exception:
            flags = ""
        # Comme netifaces : "peer" sur les liens point à point et le bouclage
        p2p = "loopback" in flags or "pointopoint" in flags
        for a in addrs[name]:
            if a.family == psutil.AF_LINK:
                entry = {"addr": (a.address or "").lower()}
                if a.broadcast and not p2p:
                    entry["broadcast"] = a.broadcast.lower()
                elif p2p:
                    entry["peer"] = (a.ptp or a.address or "").lower()
                res.setdefault(AF_LINK, []).append(entry)
            elif a.family == socket.AF_INET:
                entry = {"addr": a.address}
                if a.netmask:
                    entry["netmask"] = a.netmask
                if a.broadcast and not p2p:
                    entry["broadcast"] = a.broadcast
                elif p2p:
                    entry["peer"] = a.ptp or a.address
                res.setdefault(AF_INET, []).append(entry)
            elif a.family == socket.AF_INET6:
                entry = {"addr": a.address}
                if a.netmask:
                    prefix = sum(bin(int(x, 16)).count("1") for x in a.netmask.split(":") if x)
                    entry["netmask"] = "%s/%d" % (a.netmask, prefix)
                res.setdefault(AF_INET6, []).append(entry)
        return res

    def _linux_default_v4():
        routes = []
        with open("/proc/net/route") as f:
            next(f)
            for line in f:
                p = line.split()
                if len(p) < 8 or p[1] != "00000000" or p[7] != "00000000":
                    continue
                if not int(p[3], 16) & 0x2:  # RTF_GATEWAY
                    continue
                gw = socket.inet_ntoa(int(p[2], 16).to_bytes(4, "little"))
                routes.append((int(p[6]), gw, p[0]))
        return routes

    def _darwin_default_v4():
        out = subprocess.run(
            ["route", "-n", "get", "default"], capture_output=True, text=True, timeout=10
        ).stdout
        gw = iface = None
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("gateway:"):
                gw = line.split(":", 1)[1].strip()
            elif line.startswith("interface:"):
                iface = line.split(":", 1)[1].strip()
        return [(0, gw, iface)] if gw and iface else []

    def gateways():
        res = {"default": {}}
        try:
            routes = (
                _darwin_default_v4() if sys.platform.startswith("darwin") else _linux_default_v4()
            )
        except Exception:
            routes = []
        if routes:
            routes.sort()
            res[AF_INET] = [(gw, iface, i == 0) for i, (_, gw, iface) in enumerate(routes)]
            res["default"][AF_INET] = (routes[0][1], routes[0][2])
        return res
