"""The furiosa-smi surface, answered by polylogy.

Every device is a PCI function of class `furiosa.ai/rngd` in
`GET <endpoint>/polylogy/v1/devices`, the availability polylogy observes on
each machine of its cluster; the `endpoint` argument of `list_devices` is by
default `http://127.0.0.1:8000`, and a program hands its own endpoint over as
that argument.
Polylogy is the one path to the hardware, so every answer comes from its
read-only status.
"""

import enum
import http.client
import json
import urllib.parse

__all__ = [
    "Arch",
    "CoreStatus",
    "CoreStatuses",
    "Device",
    "DeviceInfo",
    "PeStatus",
    "init",
    "list_devices",
]

CLASS = "furiosa.ai/rngd"
DEFAULT_ENDPOINT = "http://127.0.0.1:8000"
DEVICES = "/polylogy/v1/devices"
PES = 8
TIMEOUT = 60.0


class Arch(enum.Enum):
    """A device architecture."""

    Rngd = "rngd"


class CoreStatus(enum.Enum):
    """Whether a processing element takes work."""

    Available = 0
    Occupied = 1


class PeStatus:
    """The status of one processing element."""

    def __init__(self, core, status):
        self._core = core
        self._status = status

    def __repr__(self):
        return f"PeStatus(core={self._core}, status={self._status})"

    def core(self):
        """Its index on the device."""
        return self._core

    def status(self):
        """Its `CoreStatus`."""
        return self._status


class CoreStatuses:
    """The processing elements of one device."""

    def __init__(self, statuses):
        self._statuses = statuses

    def pe_status(self):
        """One `PeStatus` per processing element."""
        return list(self._statuses)


class DeviceInfo:
    """What polylogy reports of one device."""

    def __init__(self, name, function, peer):
        self._name = name
        self._function = function
        self._peer = peer

    def __repr__(self):
        return f"DeviceInfo(name={self._name!r}, bdf={self.bdf()!r}, peer={self._peer!r})"

    def name(self):
        """`npu<index>`, in the order of `list_devices`."""
        return self._name

    def arch(self):
        """The device architecture."""
        return Arch.Rngd

    def core_num(self):
        """The number of processing elements."""
        return self._function.get("pes") or PES

    def numa_node(self):
        """The NUMA node of the device, when polylogy reports it."""
        return self._function.get("numa_node")

    def bdf(self):
        """The PCI address."""
        return self._function.get("bdf", "")

    def serial(self):
        """The serial number when polylogy reports one, else ``""``."""
        return self._function.get("serial", "")

    def uuid(self):
        """The UUID when polylogy reports one, else ``""``."""
        return self._function.get("uuid", "")

    def firmware_version(self):
        """The firmware version when polylogy reports one, else ``""``."""
        return self._function.get("firmware_version", "")

    def peer(self):
        """The polylogy peer of the machine; ``""`` names the local one."""
        return self._peer


class Device:
    """One RNGD card."""

    def __init__(self, name, function, peer):
        self._info = DeviceInfo(name, function, peer)
        self._function = function

    def __repr__(self):
        return f"Device({self._info!r})"

    def device_info(self):
        """Its `DeviceInfo`."""
        return self._info

    def liveness(self):
        """Whether the device answers healthy."""
        return self._availability() != "faulted"

    def core_status(self):
        """Its `CoreStatuses`: a held or faulted card has every element
        occupied, a free card its busy elements."""
        total = self._info.core_num()
        busy = total if self._availability() in ("held", "faulted") else self._function.get("pes_busy") or 0
        return CoreStatuses(
            [PeStatus(core, CoreStatus.Occupied if core < busy else CoreStatus.Available) for core in range(total)])

    def _availability(self):
        return (self._function.get("availability") or {}).get("state", "free")


def init():
    """Polylogy holds the device state, so `init` completes at once."""


def list_devices(endpoint=DEFAULT_ENDPOINT):
    """Every RNGD card polylogy reports at `endpoint`, local machine first."""
    url = urllib.parse.urlsplit(endpoint)
    connection = http.client.HTTPConnection(url.hostname or "127.0.0.1", url.port or 80, timeout=TIMEOUT)
    try:
        connection.request("GET", url.path.rstrip("/") + DEVICES, headers={"Accept": "application/json"})
        response = connection.getresponse()
        text = response.read().decode("utf-8", "replace")
    finally:
        connection.close()
    if response.status != 200:
        raise RuntimeError(f"GET {DEVICES}: {response.status} {text}")
    machines = json.loads(text)
    functions = [(machine.get("peer", ""), function)
                 for machine in machines
                 for function in (machine.get("status") or {}).get("functions", [])
                 if function.get("class") == CLASS]
    return [Device(f"npu{index}", function, peer) for index, (peer, function) in enumerate(functions)]
