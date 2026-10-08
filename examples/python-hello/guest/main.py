import json
import sys


def fibonacci(count):
    numbers = [0, 1]
    while len(numbers) < count:
        numbers.append(numbers[-1] + numbers[-2])
    return numbers[:count]


class Greeter:
    def __init__(self, name):
        self.name = name

    def greet(self):
        return f"Hello, {self.name}!"


print(Greeter("PolyASM").greet())
print(f"platform: {sys.platform}")
print(f"argv: {sys.argv}")
print(f"fibonacci: {fibonacci(10)}")

document = {"interpreter": "RustPython", "host": "wasm-direct", "numbers": fibonacci(5)}
text = json.dumps(document, sort_keys=True)
print(f"json: {text}")
print(f"round trip: {json.loads(text) == document}")
