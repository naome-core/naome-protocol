"""Small executable subset of the portable ABI for unary numeric predicates.

Only the two declared exports, one memory and straight-line integer instructions
are implemented. No generated module or external interpreter is loaded as code.
"""

from io import BytesIO
from struct import pack

from wire import require


def block(raw):
    require(len(raw) < 128, "single-byte vector length")
    return bytes([len(raw)]) + raw


def section(tag, raw):
    return bytes([tag]) + block(raw)


# Canonical header shared by this deliberately narrow module writer and reader.
PREFIX = (b"\x00asm\x01\x00\x00\x00"
          + section(1, bytes.fromhex("0260017f017f60027f7f017e"))
          + section(3, bytes.fromhex("020001"))
          + section(5, bytes.fromhex("010001"))
          + section(7, b"\x03" + block(b"memory") + b"\x02\x00"
                    + block(b"nao_alloc") + b"\x00\x00" + block(b"nao_eval") + b"\x00\x01"))


def predicate(expression):
    # Return offset 16 from the allocator. Store the truth byte at zero.
    alloc = bytes.fromhex("0041100b")
    evaluate = bytes.fromhex("004100") + expression + bytes.fromhex("3a000042010b")
    return PREFIX + section(10, b"\x02" + block(alloc) + block(evaluate))


def run(module, x, limits):
    if not module.startswith(PREFIX):
        raise NotImplementedError("Wasm module outside straight-line numeric subset")
    reader = BytesIO(module[len(PREFIX):])
    require(reader.read(1) == b"\x0a", "missing code")
    require(reader.read(1) == bytes([len(module) - len(PREFIX) - 2]), "code length")
    require(reader.read(1) == b"\x02", "function count")
    memory = bytearray(limits["page_bytes"])
    fuel = 0

    def execute(args):
        nonlocal fuel
        size = reader.read(1)[0]
        body = BytesIO(reader.read(size))
        require(body.read(1) == b"\0", "local declarations")
        fuel += 1
        stack = []
        while True:
            opcode = body.read(1)
            if opcode == b"\x0b":
                require(len(stack) == 1 and not body.read(), "function result")
                return stack.pop()
            fuel += 1
            if opcode in (b"\x41", b"\x42"):  # i32.const, i64.const
                value = body.read(1)[0]
                require(value < 64, "small positive constant")
                stack.append(value)
            elif opcode == b"\x20":  # local.get
                stack.append(args[body.read(1)[0]])
            elif opcode == b"\x29":  # i64.load
                alignment, offset = body.read(2)
                address = stack.pop() + offset
                require(alignment <= 3 and address + 8 <= len(memory), "load")
                stack.append(int.from_bytes(memory[address:address + 8], "little", signed=True))
            elif opcode == b"\x55":  # i64.gt_s
                right = stack.pop()
                stack.append(int(stack.pop() > right))
            elif opcode == b"\x3a":  # i32.store8
                alignment, offset = body.read(2)
                value, address = stack.pop(), stack.pop() + offset
                require(not alignment and address < len(memory), "store")
                memory[address] = value & 255
            else:
                raise NotImplementedError(f"Wasm opcode {opcode.hex()}")

    frame = pack("<Iqq", 16, x.numerator, x.denominator)
    start = execute([len(frame)])
    require(start + len(frame) <= len(memory), "input slice")
    memory[start:start + len(frame)] = frame
    result = execute([start, len(frame)])
    require(not reader.read(1), "trailing module bytes")
    offset, length = divmod(result, 2**32)
    require(length == 1 and offset < len(memory) and memory[offset] <= 2, "Boolean result")
    return (False, True, None)[memory[offset]], fuel
