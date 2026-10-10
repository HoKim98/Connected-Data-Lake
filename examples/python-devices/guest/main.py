import sys

import furiosa_smi_py
from furiosa_smi_py import CoreStatus

furiosa_smi_py.init()
devices = furiosa_smi_py.list_devices(*sys.argv[1:2])

available = []
for device in devices:
    name = device.device_info().name()
    for pe in device.core_status().pe_status():
        if pe.status() == CoreStatus.Available:
            available.append(f"{name}:{pe.core()}")

print(f"devices: {[device.device_info().name() for device in devices]}")
print(f"available cores: {available}")
