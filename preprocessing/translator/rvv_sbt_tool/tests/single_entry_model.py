# SPDX-License-Identifier: Apache-2.0
"""Execute the small scalar control-flow snippets used by these experiments."""

import re


MASK64 = (1 << 64) - 1


def execute(lines, registers, memory, csrs=None, *, stop_before_vector_data=False, vector_step=None):
    registers = dict(registers, zero=0)
    memory = dict(memory)
    csrs = dict(csrs or {})
    code = [line.split("#", 1)[0].strip() for line in lines]
    code = [line for line in code if line]
    labels = {line[:-1]: index for index, line in enumerate(code) if line.endswith(":")}
    pc = 0
    for _ in range(1000):
        if pc == len(code):
            return False, registers, memory, csrs
        line = code[pc]
        pc += 1
        if line.endswith(":"):
            continue
        opcode, *tail = line.split(None, 1)
        operands = [part.strip() for part in tail[0].split(",")] if tail else []
        if opcode == "ebreak":
            return True, registers, memory, csrs
        if opcode.startswith("v") and opcode not in {"vsetvli", "vsetivli"} and stop_before_vector_data:
            return False, registers, memory, csrs
        if opcode.startswith("v") and opcode not in {"vsetvli", "vsetivli"} and vector_step is not None:
            vector_step(opcode, operands, registers, memory, csrs)
            continue
        if opcode in {"ld", "sd"}:
            offset, base = re.fullmatch(r"(-?\d+)\((\w+)\)", operands[1]).groups()
            address = registers[base] + int(offset)
            if opcode == "ld":
                registers[operands[0]] = memory[address]
            else:
                memory[address] = registers[operands[0]]
        elif opcode == "csrr":
            registers[operands[0]] = csrs[operands[1]]
        elif opcode == "csrw":
            csrs[operands[0]] = registers[operands[1]]
        elif opcode in {"vsetvli", "vsetivli"}:
            sew = int(operands[2][1:])
            token = operands[3]
            exponent = -int(token[2:]).bit_length() + 1 if token.startswith("mf") else int(token[1:]).bit_length() - 1
            vlmax = int(1024 / sew * 2 ** exponent)
            avl = int(operands[1], 0) if opcode == "vsetivli" else registers[operands[1]]
            csrs["vl"] = min(avl, vlmax)
            csrs["vtype"] = ((sew.bit_length() - 4) << 3) | (exponent & 7)
            csrs["vtype"] |= (int(operands[4] == "ta") << 6) | (int(operands[5] == "ma") << 7)
            csrs["vstart"] = 0
            if operands[0] != "zero":
                registers[operands[0]] = csrs["vl"]
        elif opcode == "li":
            registers[operands[0]] = int(operands[1], 0) & MASK64
        elif opcode == "mv":
            registers[operands[0]] = registers[operands[1]]
        elif opcode == "add":
            registers[operands[0]] = (registers[operands[1]] + registers[operands[2]]) & MASK64
        elif opcode in {"addi", "andi", "xori"}:
            value, immediate = registers[operands[1]], int(operands[2], 0)
            registers[operands[0]] = {
                "addi": lambda: value + immediate,
                "andi": lambda: value & immediate,
                "xori": lambda: value ^ immediate,
            }[opcode]() & MASK64
        elif opcode in {"beqz", "bnez"}:
            equal = registers[operands[0]] == 0
            if equal == (opcode == "beqz"):
                pc = labels[operands[1]]
        elif opcode == "beq":
            if registers[operands[0]] == registers[operands[1]]:
                pc = labels[operands[2]]
        elif opcode == "j":
            pc = labels[operands[0]]
        else:
            raise AssertionError(f"Unsupported test instruction: {line}")
    raise AssertionError("Generated scalar control flow did not terminate")
