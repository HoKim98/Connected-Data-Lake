import os
import pathlib

root = "python-files"
os.makedirs(f"{root}/notes", exist_ok=True)
print(f"makedirs: {root}/notes")

with open(f"{root}/notes/hello.txt", "w") as file:
    file.write("Hello from PolyASM Python\n")
print("write text: notes/hello.txt")

with open(f"{root}/numbers.bin", "wb") as file:
    file.write(bytes(range(16)))
print("write binary: numbers.bin")

with open(f"{root}/notes/hello.txt") as file:
    print(f"read text: {file.read()!r}")

with open(f"{root}/numbers.bin", "rb") as file:
    print(f"read binary: {list(file.read())}")

print(f"listdir: {sorted(os.listdir(root))}")
print(f"stat sizes: {os.stat(f'{root}/notes/hello.txt').st_size}, {os.stat(f'{root}/numbers.bin').st_size}")

os.rename(f"{root}/notes/hello.txt", f"{root}/notes/greeting.txt")
print(f"rename: {sorted(os.listdir(f'{root}/notes'))}")

print(f"pathlib read_text: {pathlib.Path(root, 'notes', 'greeting.txt').read_text()!r}")

os.remove(f"{root}/numbers.bin")
os.remove(f"{root}/notes/greeting.txt")
print(f"remove: {sorted(os.listdir(root))}")
