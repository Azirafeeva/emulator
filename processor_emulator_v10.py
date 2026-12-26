#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import re
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext


OPCODES = {
    "NOP":  0b000000,
    "MOV":  0b000001,
    "ADD":  0b000010,
    "ADC":  0b000011,
    "SUB":  0b000100,
    "MUL":  0b000101,
    "IMUL": 0b000110,
    "CMP":  0b000111,
    "JMP":  0b001000,
    "JAE":  0b001001,
    "JB":   0b001010,
    "JZ":   0b001011,
    "JO":   0b001100,
    "LOOP": 0b001101,
    "HLT":  0b111111,
}

REV_OPCODES = {v: k for k, v in OPCODES.items()}

MOD_NAMES = {
    0: "Регистровая (00)",
    1: "Непосредственная (01)",
    2: "Прямая (10)",
    3: "Косвенно-рег. (11)",
}

REG_MAP = {"R0": 0, "R1": 1, "R2": 2, "R3": 3}
REV_REG_MAP = {0: "R0", 1: "R1", 2: "R2", 3: "R3"}

MASK32 = 0xFFFFFFFF
MASK18 = 0x3FFFF

# Стадии выполнения инструкции
FETCH, DECODE, EXECUTE, SAVE = range(4)
STAGE_NAMES = {
    FETCH: "FETCH (Выборка)",
    DECODE: "DECODE (Декодирование)",
    EXECUTE: "EXECUTE (Исполнение)",
    SAVE: "SAVE (Сохранение)",
}
STAGE_SHORT = {
    FETCH: "FETCH",
    DECODE: "DECODE",
    EXECUTE: "EXECUTE",
    SAVE: "SAVE",
}


def encode_instruction(opcode: int, mod1: int, mod2: int, op1: int, op2: int) -> int:
    """Упаковка полей команды в 32-битное машинное слово."""
    return (
        ((opcode & 0x3F) << 26)
        | ((mod1 & 0x03) << 24)
        | ((mod2 & 0x03) << 22)
        | ((op1 & 0x0F) << 18)
        | (op2 & MASK18)
    )


def decode_instruction(word: int) -> dict:
    """Распаковка 32-битного машинного слова в отдельные поля."""
    opcode = (word >> 26) & 0x3F
    mod1 = (word >> 24) & 0x03
    mod2 = (word >> 22) & 0x03
    op1 = (word >> 18) & 0x0F
    op2 = word & MASK18
    mnemonic = REV_OPCODES.get(opcode, f"UNK({opcode:02X})")
    return {
        "word": word & MASK32,
        "opcode": opcode,
        "mnemonic": mnemonic,
        "mod1": mod1,
        "mod2": mod2,
        "op1": op1,
        "op2": op2,
    }


def format_operand(mod: int, op_reg: int, op2_val: int, is_first: bool) -> str:
    """Форматирование операнда в читаемый ассемблерный вид."""
    if mod == 0:
        reg_idx = op_reg if is_first else (op2_val & 0x3)
        return REV_REG_MAP.get(reg_idx, f"R{reg_idx}")
    elif mod == 1:
        return str(op2_val)
    elif mod == 2:
        return f"[{op2_val}]"
    elif mod == 3:
        if op2_val == 0:
            return "[R1]"
        return f"[R1+{op2_val}]"
    return "?"


def disassemble_word(word: int) -> str:
    """Дизассемблирование 32-битного слова в мнемонику ассемблера."""
    d = decode_instruction(word)
    mnem = d["mnemonic"]
    if mnem in ("NOP", "HLT"):
        return mnem
    if mnem in ("JMP", "JAE", "JB", "JZ", "JO", "LOOP"):
        return f"{mnem} {d['op2']}"
    op1_str = format_operand(d["mod1"], d["op1"], d["op2"], is_first=True)
    op2_str = format_operand(d["mod2"], d["op1"], d["op2"], is_first=False)
    return f"{mnem} {op1_str}, {op2_str}"


# =====================================================================
# АССЕМБЛЕР (ТРАНСЛЯТОР В МАШИННЫЙ КОД)
# =====================================================================
class AssemblerError(Exception):
    pass


def parse_number(token: str) -> int:
    token = token.strip()
    if token.lower().startswith("0x"):
        return int(token, 16)
    if token.lower().endswith("h"):
        return int(token[:-1], 16)
    if token.lower().endswith("b") and all(c in "01" for c in token[:-1]):
        return int(token[:-1], 2)
    return int(token, 10)


def parse_operand(token: str, labels: dict) -> tuple:
    """
    Возвращает (mod, reg_num, imm_or_addr).
    Поддерживаемые формы:
      Rn           -> (0, n, n)
      imm / label  -> (1, 0, val)
      [addr/label] -> (2, 0, addr)
      [R1]         -> (3, 1, 0)
      [R1 + off]   -> (3, 1, off)
    """
    t = token.strip()
    upper = t.upper()

    if upper in REG_MAP:
        r = REG_MAP[upper]
        return (0, r, r)

    if t.startswith("[") and t.endswith("]"):
        inner = t[1:-1].strip()
        m = re.match(r"^R1(?:\s*\+\s*(.+))?$", inner, flags=re.IGNORECASE)
        if m:
            off_str = m.group(1)
            if off_str is None:
                offset = 0
            else:
                off_clean = off_str.strip()
                offset = labels[off_clean] if off_clean in labels else parse_number(off_clean)
            return (3, 1, offset)

        if inner in labels:
            addr = labels[inner]
        else:
            try:
                addr = parse_number(inner)
            except ValueError:
                raise AssemblerError(f"Неизвестный адрес или метка в скобках: {t}")
        return (2, 0, addr)

    if t in labels:
        return (1, 0, labels[t])
    try:
        val = parse_number(t)
        return (1, 0, val)
    except ValueError:
        raise AssemblerError(f"Неизвестный операнд или метка: '{t}'")


def assemble_program(source_text: str, ram_size: int = 256) -> tuple:
    """
    Двухпроходный ассемблер.
    Поддерживает метки `L1:`, директивы `.ORG <addr>`, `.DATA <v1>, <v2>, ...`, комментарии `; ...`.
    """
    ram = [0] * ram_size
    source_map = {}
    labels = {}
    parsed_items = []

    raw_lines = source_text.splitlines()
    for line_no, raw in enumerate(raw_lines, start=1):
        clean = raw.split(";")[0].strip()
        if not clean:
            continue

        while ":" in clean:
            label_part, rest = clean.split(":", 1)
            label_name = label_part.strip()
            if not label_name:
                raise AssemblerError(f"Строка {line_no}: пустое имя метки")
            parsed_items.append(("LABEL", label_name, line_no, raw.strip()))
            clean = rest.strip()

        if not clean:
            continue

        parts = clean.split(None, 1)
        head = parts[0].upper()
        tail = parts[1].strip() if len(parts) > 1 else ""

        if head == ".ORG":
            addr = parse_number(tail)
            parsed_items.append(("ORG", addr, line_no, raw.strip()))
        elif head == ".DATA":
            vals = [parse_number(v) for v in tail.split(",") if v.strip()]
            parsed_items.append(("DATA", vals, line_no, raw.strip()))
        else:
            if head not in OPCODES:
                raise AssemblerError(f"Строка {line_no}: неизвестная команда '{head}'")
            operands = [op.strip() for op in tail.split(",")] if tail else []
            parsed_items.append(("CMD", (head, operands), line_no, raw.strip()))

    # Проход 1: вычисление адресов меток
    pc = 0
    for kind, payload, line_no, raw in parsed_items:
        if kind == "LABEL":
            if payload in labels:
                raise AssemblerError(f"Строка {line_no}: повторное объявление метки '{payload}'")
            labels[payload] = pc
        elif kind == "ORG":
            pc = payload
        elif kind == "DATA":
            pc += len(payload)
        elif kind == "CMD":
            pc += 1

    # Проход 2: генерация машинных слов и заполнение ОЗУ
    pc = 0
    for kind, payload, line_no, raw in parsed_items:
        if kind == "LABEL":
            continue
        elif kind == "ORG":
            pc = payload
        elif kind == "DATA":
            for v in payload:
                if not (0 <= pc < ram_size):
                    raise AssemblerError(f"Строка {line_no}: выход за пределы ОЗУ (адрес {pc})")
                ram[pc] = v & MASK32
                source_map[pc] = f"DATA: {v & MASK32}"
                pc += 1
        elif kind == "CMD":
            if not (0 <= pc < ram_size):
                raise AssemblerError(f"Строка {line_no}: выход за пределы ОЗУ (адрес {pc})")
            mnem, ops = payload
            opcode = OPCODES[mnem]

            if mnem in ("NOP", "HLT"):
                if ops:
                    raise AssemblerError(f"Строка {line_no}: команда {mnem} не принимает операндов")
                word = encode_instruction(opcode, 0, 0, 0, 0)

            elif mnem in ("JMP", "JAE", "JB", "JZ", "JO", "LOOP"):
                if len(ops) != 1:
                    raise AssemblerError(f"Строка {line_no}: команда {mnem} требует 1 операнд (адрес)")
                mod, _, target = parse_operand(ops[0], labels)
                if mod != 1:
                    raise AssemblerError(f"Строка {line_no}: адрес перехода должен быть меткой или числом")
                reg_field = 2 if mnem == "LOOP" else 0
                word = encode_instruction(opcode, 1, 0, reg_field, target)

            else:
                if len(ops) != 2:
                    raise AssemblerError(f"Строка {line_no}: команда {mnem} требует 2 операнда")
                mod1, reg1, addr1 = parse_operand(ops[0], labels)
                mod2, reg2, val2 = parse_operand(ops[1], labels)

                if mod1 in (2, 3) and mod2 in (2, 3):
                    raise AssemblerError(
                        f"Строка {line_no}: нарушение RISC — оба операнда не могут обращаться к памяти"
                    )
                if mod1 == 1:
                    raise AssemblerError(
                        f"Строка {line_no}: первый операнд не может быть непосредственным числом"
                    )

                if mod1 == 0:
                    word = encode_instruction(opcode, mod1, mod2, reg1, val2)
                else:
                    if mod2 == 0:
                        word = encode_instruction(opcode, mod1, mod2, reg2, addr1)
                    elif mod1 == 2 and mod2 == 1 and val2 == 0:
                        word = encode_instruction(opcode, mod1, mod2, 0, addr1)
                    else:
                        raise AssemblerError(
                            f"Строка {line_no}: при записи в память второй операнд должен быть регистром (или 0)"
                        )

            ram[pc] = word
            source_map[pc] = raw
            pc += 1

    return ram, source_map


class CPU:
    def __init__(self, ram_size: int = 256):
        self.ram_size = ram_size
        self.ram = [0] * ram_size
        self.source_map = {}
        self.reset_state()

    def reset_state(self):
        self.regs = [0, 0, 0, 0]  # R0, R1, R2, R3 (32 бита)
        self.pc = 0               # Счетчик команд (16 бит)
        self.ir = 0               # Регистр команд (32 бита)
        self.flags = {"ZF": 0, "CF": 0, "SF": 0, "OF": 0}
        self.halted = False
        self.steps_count = 0      # Количество завершённых команд
        self.stage_count = 0      # Общее количество выполненных стадий
        self.stage = FETCH        # Текущая (следующая) стадия
        self.last_stage = None    # Последняя выполненная стадия
        self.curr_cmd_pc = 0      # Адрес текущей разбираемой команды

        # Внутренние буферы стадий (DECODE / EXECUTE)
        self.decoded = decode_instruction(0)
        self.op1_val = None
        self.op2_val = None
        self.eff_addr = None
        self.alu_res = None
        self.alu_res_hi = None
        self.next_flags = None
        self.branch_target = None

        self.last_event = "Процессор готов к работе. Следующая стадия: FETCH."

    def load_image(self, ram: list, source_map: dict):
        self.ram = list(ram)
        self.source_map = dict(source_map)
        self.reset_state()

    def _calc_flags_add(self, a: int, b: int, carry_in: int = 0) -> tuple:
        res_full = (a & MASK32) + (b & MASK32) + carry_in
        res = res_full & MASK32
        sa = (a >> 31) & 1
        sb = (b >> 31) & 1
        sr = (res >> 31) & 1
        fl = {
            "ZF": int(res == 0),
            "CF": int(res_full > MASK32),
            "SF": int(sr),
            "OF": int((sa == sb) and (sr != sa)),
        }
        return res, fl

    def _calc_flags_sub(self, a: int, b: int) -> tuple:
        ua = a & MASK32
        ub = b & MASK32
        res = (ua - ub) & MASK32
        sa = (ua >> 31) & 1
        sb = (ub >> 31) & 1
        sr = (res >> 31) & 1
        fl = {
            "ZF": int(res == 0),
            "CF": int(ua < ub),
            "SF": int(sr),
            "OF": int((sa != sb) and (sr != sa)),
        }
        return res, fl

    def _read_op2(self, mod2: int, op2: int) -> int:
        if mod2 == 0:
            return self.regs[op2 & 0x3]
        elif mod2 == 1:
            return op2 & MASK32
        elif mod2 == 2:
            return self.ram[op2 % self.ram_size]
        elif mod2 == 3:
            addr = (self.regs[1] + op2) % self.ram_size
            return self.ram[addr]
        return 0

    def step_stage(self) -> bool:
        """Выполняет ровно одну стадию: FETCH -> DECODE -> EXECUTE -> SAVE."""
        if self.halted:
            self.last_event = "Процессор остановлен (HLT)."
            return False

        self.stage_count += 1

        if self.stage == FETCH:
            if not (0 <= self.pc < self.ram_size):
                self.halted = True
                self.last_event = f"Ошибка: PC={self.pc} вышел за границы ОЗУ."
                return False

            self.curr_cmd_pc = self.pc
            self.ir = self.ram[self.curr_cmd_pc]
            # Сбрасываем буферы прошлой инструкции
            self.op1_val = None
            self.op2_val = None
            self.eff_addr = None
            self.alu_res = None
            self.alu_res_hi = None
            self.next_flags = None
            self.branch_target = None

            self.last_stage = FETCH
            self.stage = DECODE
            self.last_event = (
                f"[PC={self.curr_cmd_pc}] FETCH: загружено слово 0x{self.ir:08X} "
                f"({disassemble_word(self.ir)}) в IR"
            )
            return True

        if self.stage == DECODE:
            d = decode_instruction(self.ir)
            self.decoded = d
            mnem = d["mnemonic"]
            mod1, mod2, op1, op2 = d["mod1"], d["mod2"], d["op1"], d["op2"]

            if mnem in ("NOP", "HLT"):
                self.op1_val = None
                self.op2_val = None
            elif mnem in ("JMP", "JAE", "JB", "JZ", "JO"):
                self.op1_val = None
                self.op2_val = op2  # целевой адрес перехода
            elif mnem == "LOOP":
                self.op1_val = self.regs[2]  # счетчик R2
                self.op2_val = op2           # целевой адрес перехода
            else:
                if mod1 == 0:
                    self.op1_val = self.regs[op1 & 0x3]
                    self.op2_val = self._read_op2(mod2, op2)
                    if mod2 == 2:
                        self.eff_addr = op2 % self.ram_size
                    elif mod2 == 3:
                        self.eff_addr = (self.regs[1] + op2) % self.ram_size
                elif mod1 == 2:
                    self.eff_addr = op2 % self.ram_size
                    self.op1_val = self.ram[self.eff_addr]
                    self.op2_val = 0 if mod2 == 1 else self.regs[op1 & 0x3]
                elif mod1 == 3:
                    self.eff_addr = (self.regs[1] + op2) % self.ram_size
                    self.op1_val = self.ram[self.eff_addr]
                    self.op2_val = 0 if mod2 == 1 else self.regs[op1 & 0x3]

            self.last_stage = DECODE
            self.stage = EXECUTE
            self.last_event = (
                f"[PC={self.curr_cmd_pc}] DECODE: {mnem}, "
                f"op1={self.op1_val}, op2={self.op2_val}"
                + (f", addr={self.eff_addr}" if self.eff_addr is not None else "")
            )
            return True

        if self.stage == EXECUTE:
            d = self.decoded
            mnem = d["mnemonic"]
            self.branch_target = None
            self.next_flags = None
            self.alu_res_hi = None

            if mnem == "NOP":
                self.alu_res = None
                msg = "пустая операция"
            elif mnem == "HLT":
                self.alu_res = None
                msg = "подготовка к останову процессора"
            elif mnem == "MOV":
                self.alu_res = self.op2_val & MASK32
                msg = f"подготовлено значение {self.alu_res}"
            elif mnem == "ADD":
                res, fl = self._calc_flags_add(self.op1_val, self.op2_val, 0)
                self.alu_res = res
                self.next_flags = fl
                msg = f"{self.op1_val} + {self.op2_val} = {res} (CF={fl['CF']}, ZF={fl['ZF']})"
            elif mnem == "ADC":
                cin = self.flags["CF"]
                res, fl = self._calc_flags_add(self.op1_val, self.op2_val, cin)
                self.alu_res = res
                self.next_flags = fl
                msg = f"{self.op1_val} + {self.op2_val} + CF({cin}) = {res} (CF={fl['CF']})"
            elif mnem == "SUB":
                res, fl = self._calc_flags_sub(self.op1_val, self.op2_val)
                self.alu_res = res
                self.next_flags = fl
                msg = f"{self.op1_val} - {self.op2_val} = {res} (CF={fl['CF']}, ZF={fl['ZF']})"
            elif mnem == "CMP":
                res, fl = self._calc_flags_sub(self.op1_val, self.op2_val)
                self.alu_res = res
                self.next_flags = fl
                msg = f"сравнение {self.op1_val} - {self.op2_val} (ZF={fl['ZF']}, CF={fl['CF']})"
            elif mnem == "MUL":
                prod = (self.op1_val & MASK32) * (self.op2_val & MASK32)
                self.alu_res = prod & MASK32
                self.alu_res_hi = (prod >> 32) & MASK32
                self.next_flags = {
                    "ZF": int(prod == 0),
                    "CF": int(self.alu_res_hi != 0),
                    "SF": self.flags["SF"],
                    "OF": int(self.alu_res_hi != 0),
                }
                msg = f"{self.op1_val} * {self.op2_val} = {prod} (R3={self.alu_res_hi}, R0={self.alu_res})"
            elif mnem == "IMUL":
                a = self.op1_val & MASK32
                b = self.op2_val & MASK32
                sa = a - 0x100000000 if (a & 0x80000000) else a
                sb = b - 0x100000000 if (b & 0x80000000) else b
                prod = (sa * sb) & 0xFFFFFFFFFFFFFFFF
                self.alu_res = prod & MASK32
                self.alu_res_hi = (prod >> 32) & MASK32
                msg = f"signed mul -> R3={self.alu_res_hi}, R0={self.alu_res}"
            elif mnem == "JMP":
                self.branch_target = self.op2_val
                msg = f"безусловный переход на {self.branch_target}"
            elif mnem == "JAE":
                if self.flags["CF"] == 0:
                    self.branch_target = self.op2_val
                    msg = f"CF=0 -> переход на {self.branch_target}"
                else:
                    msg = "CF=1 -> переход не выполнен"
            elif mnem == "JB":
                if self.flags["CF"] == 1:
                    self.branch_target = self.op2_val
                    msg = f"CF=1 -> переход на {self.branch_target}"
                else:
                    msg = "CF=0 -> переход не выполнен"
            elif mnem == "JZ":
                if self.flags["ZF"] == 1:
                    self.branch_target = self.op2_val
                    msg = f"ZF=1 -> переход на {self.branch_target}"
                else:
                    msg = "ZF=0 -> переход не выполнен"
            elif mnem == "JO":
                if self.flags["OF"] == 1:
                    self.branch_target = self.op2_val
                    msg = f"OF=1 -> переход на {self.branch_target}"
                else:
                    msg = "OF=0 -> переход не выполнен"
            elif mnem == "LOOP":
                new_cnt = (self.op1_val - 1) & MASK32
                self.alu_res = new_cnt
                if new_cnt != 0:
                    self.branch_target = self.op2_val
                    msg = f"R2-1={new_cnt} != 0 -> переход на {self.branch_target}"
                else:
                    msg = "R2-1=0 -> выход из цикла"
            else:
                self.halted = True
                self.last_event = f"[PC={self.curr_cmd_pc}] Неизвестная инструкция: 0x{self.ir:08X}"
                return False

            self.last_stage = EXECUTE
            self.stage = SAVE
            self.last_event = f"[PC={self.curr_cmd_pc}] EXECUTE ({mnem}): {msg}"
            return True

        if self.stage == SAVE:
            d = self.decoded
            mnem = d["mnemonic"]
            mod1, op1 = d["mod1"], d["op1"]

            if self.next_flags is not None:
                self.flags.update(self.next_flags)

            if mnem == "HLT":
                self.halted = True
                self.steps_count += 1
                self.last_stage = SAVE
                self.last_event = (
                    f"[PC={self.curr_cmd_pc}] SAVE: HLT — процессор остановлен. "
                    f"Итог в R0 = {self.regs[0]}"
                )
                return False

            elif mnem in ("MOV", "ADD", "ADC", "SUB"):
                if mod1 == 0:
                    self.regs[op1 & 0x3] = self.alu_res & MASK32
                elif mod1 in (2, 3) and self.eff_addr is not None:
                    self.ram[self.eff_addr] = self.alu_res & MASK32

            elif mnem in ("MUL", "IMUL"):
                self.regs[0] = self.alu_res & MASK32
                self.regs[3] = self.alu_res_hi & MASK32

            elif mnem == "LOOP":
                self.regs[2] = self.alu_res & MASK32

            # Обновление счетчика команд PC
            if self.branch_target is not None:
                self.pc = self.branch_target
            else:
                self.pc = self.curr_cmd_pc + 1

            self.steps_count += 1
            self.last_stage = SAVE
            self.stage = FETCH
            self.last_event = (
                f"[PC={self.curr_cmd_pc}] SAVE: запись выполнена, следующий PC = {self.pc}"
            )
            return True

        return False

    def step(self) -> bool:
        """Выполняет 1 полную команду (до завершения стадии SAVE)."""
        if self.halted:
            self.last_event = "Процессор остановлен (HLT)."
            return False

        # Выполняем оставшиеся стадии текущей команды
        while not self.halted:
            self.step_stage()
            if self.last_stage == SAVE:
                break
        return not self.halted


PROGRAM_1_MAX = """; Программа 1 (Вариант 10): Поиск максимума в беззнаковом массиве
; Первый элемент массива по адресу 20 хранит размер N = 7

MOV R2, [20]        ; R2 (счетчик) = N = 7
MOV R1, 21          ; R1 (указатель) = адрес первого элемента массива
MOV R0, [R1]        ; R0 (аккумулятор) = текущий максимум = ARR[1]
ADD R1, 1           ; Переход к ARR[2]
SUB R2, 1           ; Осталось проверить N - 1 элементов

L1:
MOV R3, [R1]        ; Загружаем очередной элемент в R3
CMP R0, R3          ; Сравниваем без знака R0 и R3
JAE NEXT            ; Если R0 >= R3 (CF=0), замена не требуется
MOV R0, R3          ; Иначе обновляем максимум: R0 = R3

NEXT:
ADD R1, 1           ; Сдвигаем указатель на следующий элемент
LOOP L1             ; R2--; если R2 != 0, повторяем цикл
HLT                 ; Остановка (результат 89 в R0)

.ORG 20
.DATA 7, 14, 3, 45, 12, 89, 31, 5
"""

PROGRAM_2_CONV = """; Программа 2 (Вариант 10): Свертка двух беззнаковых массивов (N = 6)
; S = sum(A[i] * B[i]), результат 64-битный (ячейки 40 и 41, младшая часть в R0)

MOV R2, [20]        ; R2 (счетчик) = размер массивов N = 6
MOV R1, 0           ; R1 (индекс смещения) = 0
MOV [40], 0         ; Младшие 32 бита суммы S_low = 0
MOV [41], 0         ; Старшие 32 бита суммы S_high = 0

L1:
MOV R0, [R1+21]     ; Загружаем A[i] в аккумулятор R0
MUL R0, [R1+31]     ; Беззнаковое умножение: R3:R0 = A[i] * B[i]
ADD [40], R0        ; Прибавляем младшие 32 бита произведения (установка CF)
ADC [41], R3        ; Прибавляем старшие 32 бита с учетом переноса CF
ADD R1, 1           ; Увеличиваем индекс R1++
LOOP L1             ; R2--; если R2 != 0, переходим на L1

MOV R0, [40]        ; Загружаем младшую часть результата (322) в R0
MOV R3, [41]        ; Загружаем старшую часть результата (0) в R3
HLT                 ; Остановка процессора

.ORG 20
.DATA 6, 2, 4, 6, 8, 10, 12
.ORG 30
.DATA 6, 1, 3, 5, 7, 9, 11
"""


class EmulatorGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Эмулятор 32-битного RISC-процессора (Фон-Нейман, Вариант 10 — Стадии выполнения)")
        self.geometry("1280x810")
        self.minsize(1140, 720)

        self.cpu = CPU(ram_size=128)
        self.prev_regs = [0, 0, 0, 0]
        self.prev_flags = {"ZF": 0, "CF": 0, "SF": 0, "OF": 0}

        self._build_ui()
        self.load_preset(PROGRAM_1_MAX)

    def _build_ui(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except Exception:
            pass

        # Верхняя панель управления
        top_bar = ttk.Frame(self, padding=8)
        top_bar.pack(fill=tk.X)

        ttk.Button(
            top_bar,
            text="Задание 1: Максимум массива",
            command=lambda: self.load_preset(PROGRAM_1_MAX),
        ).pack(side=tk.LEFT, padx=3)

        ttk.Button(
            top_bar,
            text="Задание 2: Свертка массивов (N=6)",
            command=lambda: self.load_preset(PROGRAM_2_CONV),
        ).pack(side=tk.LEFT, padx=3)

        ttk.Separator(top_bar, orient=tk.VERTICAL).pack(side=tk.LEFT, fill=tk.Y, padx=8)

        ttk.Button(
            top_bar,
            text="Ассемблировать в ОЗУ",
            command=self.assemble_and_load,
        ).pack(side=tk.LEFT, padx=3)

        ttk.Button(top_bar, text="1 стадия", command=self.step_stage_gui).pack(side=tk.LEFT, padx=3)
        ttk.Button(top_bar, text="Шаг (1 такт / команда)", command=self.step_cpu).pack(side=tk.LEFT, padx=3)
        ttk.Button(top_bar, text="Выполнить всё", command=self.run_all).pack(side=tk.LEFT, padx=3)
        ttk.Button(top_bar, text="Сброс регистров", command=self.reset_cpu).pack(side=tk.LEFT, padx=3)

        # Основная рабочая область (3 колонки)
        main_pane = ttk.PanedWindow(self, orient=tk.HORIZONTAL)
        main_pane.pack(fill=tk.BOTH, expand=True, padx=8, pady=4)

        # Колонка 1: Редактор ассемблера
        left_frame = ttk.LabelFrame(main_pane, text="Программа на ассемблере (ввод и редактирование)", padding=6)
        main_pane.add(left_frame, weight=3)

        self.code_editor = scrolledtext.ScrolledText(
            left_frame, font=("Consolas", 10), width=46, height=34, undo=True
        )
        self.code_editor.pack(fill=tk.BOTH, expand=True)

        # Колонка 2: Состояние процессора
        mid_frame = ttk.Frame(main_pane, padding=4)
        main_pane.add(mid_frame, weight=3)

        # Блок стадий выполнения
        stage_box = ttk.LabelFrame(mid_frame, text="Стадии выполнения команды", padding=8)
        stage_box.pack(fill=tk.X, pady=(0, 6))

        pills_row = ttk.Frame(stage_box)
        pills_row.pack(fill=tk.X, pady=(0, 4))
        self.stage_labels = {}
        for st in (FETCH, DECODE, EXECUTE, SAVE):
            lbl = tk.Label(
                pills_row,
                text=STAGE_NAMES[st],
                font=("Segoe UI", 9, "bold"),
                relief=tk.GROOVE,
                bd=1,
                padx=6,
                pady=4,
                bg="#EEEEEE",
                fg="#333333",
            )
            lbl.pack(side=tk.LEFT, padx=2, expand=True, fill=tk.X)
            self.stage_labels[st] = lbl

        self.alu_buf_var = tk.StringVar(
            value="Буферы АЛУ: op1 = — | op2 = — | alu_res = — | next_stage = FETCH"
        )
        ttk.Label(stage_box, textvariable=self.alu_buf_var, font=("Consolas", 9)).pack(anchor=tk.W)

        # Блок РОН
        ron_box = ttk.LabelFrame(mid_frame, text="Регистры общего назначения (32 бита)", padding=6)
        ron_box.pack(fill=tk.X, pady=(0, 6))

        reg_descriptions = [
            ("R0 (Аккумулятор / EAX):", "reg0"),
            ("R1 (Базовый / Индексный EBX):", "reg1"),
            ("R2 (Счетчик циклов ECX):", "reg2"),
            ("R3 (Регистр данных EDX):", "reg3"),
        ]
        self.reg_vars = {}
        for idx, (label_text, key) in enumerate(reg_descriptions):
            ttk.Label(ron_box, text=label_text, font=("Segoe UI", 9, "bold")).grid(
                row=idx, column=0, sticky=tk.W, pady=2
            )
            var = tk.StringVar(value="0 (0x00000000)")
            lbl = ttk.Label(ron_box, textvariable=var, font=("Consolas", 10))
            lbl.grid(row=idx, column=1, sticky=tk.E, padx=8)
            self.reg_vars[key] = (var, lbl)
        ron_box.columnconfigure(1, weight=1)

        # Блок управляющих регистров и флагов
        ctrl_box = ttk.LabelFrame(mid_frame, text="Счетчик команд (PC) и Регистр флагов (FLAGS)", padding=6)
        ctrl_box.pack(fill=tk.X, pady=(0, 6))

        self.pc_var = tk.StringVar(value="PC (Счетчик команд): 0 (0x0000)")
        ttk.Label(ctrl_box, textvariable=self.pc_var, font=("Consolas", 10, "bold")).pack(anchor=tk.W)

        self.steps_var = tk.StringVar(value="Завершено команд: 0  |  Выполнено стадий: 0")
        ttk.Label(ctrl_box, textvariable=self.steps_var, font=("Segoe UI", 9)).pack(anchor=tk.W, pady=(2, 4))

        flags_row = ttk.Frame(ctrl_box)
        flags_row.pack(fill=tk.X)
        self.flag_vars = {}
        flag_info = [
            ("ZF (Нуль)", "ZF"),
            ("CF (Перенос/Заем)", "CF"),
            ("SF (Знак)", "SF"),
            ("OF (Переполнение)", "OF"),
        ]
        for title, fkey in flag_info:
            var = tk.StringVar(value=f"{title}: 0")
            lbl = ttk.Label(flags_row, textvariable=var, font=("Consolas", 9, "bold"), relief=tk.GROOVE, padding=3)
            lbl.pack(side=tk.LEFT, padx=2, expand=True, fill=tk.X)
            self.flag_vars[fkey] = (title, var, lbl)

        # Блок регистра команд (IR) и декодированных полей
        ir_box = ttk.LabelFrame(mid_frame, text="Регистр команд (IR) и поля машинной инструкции (32 бита)", padding=6)
        ir_box.pack(fill=tk.X, pady=(0, 6))

        self.ir_hex_var = tk.StringVar(value="Машинный код (HEX): 0x00000000")
        self.ir_bin_var = tk.StringVar(value="Двоичный код: 000000 00 00 0000 000000000000000000")
        self.ir_asm_var = tk.StringVar(value="Ассемблерное представление: NOP")

        ttk.Label(ir_box, textvariable=self.ir_hex_var, font=("Consolas", 10, "bold")).pack(anchor=tk.W)
        ttk.Label(ir_box, textvariable=self.ir_bin_var, font=("Consolas", 9)).pack(anchor=tk.W, pady=1)
        ttk.Label(ir_box, textvariable=self.ir_asm_var, font=("Consolas", 10, "bold"), foreground="#0B5394").pack(
            anchor=tk.W, pady=(1, 4)
        )

        fields_table = ttk.Treeview(
            ir_box,
            columns=("field", "bits", "val", "desc"),
            show="headings",
            height=5,
        )
        fields_table.heading("field", text="Поле")
        fields_table.heading("bits", text="Биты")
        fields_table.heading("val", text="Значение")
        fields_table.heading("desc", text="Расшифровка")
        fields_table.column("field", width=65, anchor=tk.CENTER)
        fields_table.column("bits", width=60, anchor=tk.CENTER)
        fields_table.column("val", width=110, anchor=tk.CENTER)
        fields_table.column("desc", width=180, anchor=tk.W)
        fields_table.pack(fill=tk.X)
        self.fields_table = fields_table

        # Журнал выполнения
        log_box = ttk.LabelFrame(mid_frame, text="Журнал выполнения (по стадиям и командам)", padding=6)
        log_box.pack(fill=tk.BOTH, expand=True)

        self.log_text = scrolledtext.ScrolledText(log_box, font=("Consolas", 9), height=8, state=tk.DISABLED)
        self.log_text.pack(fill=tk.BOTH, expand=True)

        # Колонка 3: ОЗУ Фон-Неймана
        right_frame = ttk.LabelFrame(main_pane, text="ОЗУ (Единая память команд и данных)", padding=6)
        main_pane.add(right_frame, weight=3)

        ram_tree = ttk.Treeview(
            right_frame,
            columns=("addr", "hex", "dec", "asm"),
            show="headings",
            height=32,
        )
        ram_tree.heading("addr", text="Адрес")
        ram_tree.heading("hex", text="Значение (HEX)")
        ram_tree.heading("dec", text="Беззнак. (DEC)")
        ram_tree.heading("asm", text="Инструкция / Данные")
        ram_tree.column("addr", width=55, anchor=tk.CENTER)
        ram_tree.column("hex", width=95, anchor=tk.CENTER)
        ram_tree.column("dec", width=95, anchor=tk.E)
        ram_tree.column("asm", width=185, anchor=tk.W)

        scrollbar = ttk.Scrollbar(right_frame, orient=tk.VERTICAL, command=ram_tree.yview)
        ram_tree.configure(yscrollcommand=scrollbar.set)
        ram_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.ram_tree = ram_tree

    def append_log(self, text: str):
        self.log_text.configure(state=tk.NORMAL)
        self.log_text.insert(tk.END, text + "\n")
        self.log_text.see(tk.END)
        self.log_text.configure(state=tk.DISABLED)

    def clear_log(self):
        self.log_text.configure(state=tk.NORMAL)
        self.log_text.delete("1.0", tk.END)
        self.log_text.configure(state=tk.DISABLED)

    def load_preset(self, code_text: str):
        self.code_editor.delete("1.0", tk.END)
        self.code_editor.insert("1.0", code_text)
        self.assemble_and_load()

    def assemble_and_load(self):
        src = self.code_editor.get("1.0", tk.END)
        try:
            ram, source_map = assemble_program(src, ram_size=self.cpu.ram_size)
        except AssemblerError as exc:
            messagebox.showerror("Ошибка ассемблирования", str(exc))
            return

        self.cpu.load_image(ram, source_map)
        self.prev_regs = list(self.cpu.regs)
        self.prev_flags = dict(self.cpu.flags)
        self.clear_log()
        self.append_log("Программа успешно транслирована в машинный код и загружена в ОЗУ.")
        self.refresh_view()

    def reset_cpu(self):
        self.cpu.reset_state()
        self.prev_regs = list(self.cpu.regs)
        self.prev_flags = dict(self.cpu.flags)
        self.clear_log()
        self.append_log("Состояние регистров, флагов и стадий сброшено.")
        self.refresh_view()

    def step_stage_gui(self):
        self.prev_regs = list(self.cpu.regs)
        self.prev_flags = dict(self.cpu.flags)
        self.cpu.step_stage()
        self.append_log(self.cpu.last_event)
        self.refresh_view()

    def step_cpu(self):
        self.prev_regs = list(self.cpu.regs)
        self.prev_flags = dict(self.cpu.flags)
        while not self.cpu.halted:
            self.cpu.step_stage()
            self.append_log(self.cpu.last_event)
            if self.cpu.last_stage == SAVE:
                break
        self.refresh_view()

    def run_all(self):
        max_cycles = 5000
        cycles = 0
        while not self.cpu.halted and cycles < max_cycles:
            self.prev_regs = list(self.cpu.regs)
            self.prev_flags = dict(self.cpu.flags)
            self.cpu.step()
            self.append_log(f"--- Команда #{self.cpu.steps_count}: {self.cpu.last_event}")
            cycles += 1
        if cycles >= max_cycles:
            messagebox.showwarning("Предупреждение", "Достигнут лимит тактов (возможно, бесконечный цикл).")
        self.refresh_view()

    def refresh_view(self):
        # Подсветка стадий выполнения
        for st, lbl in self.stage_labels.items():
            if st == self.cpu.last_stage:
                lbl.configure(bg="#1F4E79", fg="#FFFFFF")
            elif st == self.cpu.stage and not self.cpu.halted:
                lbl.configure(bg="#D9E8F5", fg="#000000")
            else:
                lbl.configure(bg="#EEEEEE", fg="#555555")

        op1_s = "—" if self.cpu.op1_val is None else str(self.cpu.op1_val)
        op2_s = "—" if self.cpu.op2_val is None else str(self.cpu.op2_val)
        res_s = "—" if self.cpu.alu_res is None else str(self.cpu.alu_res)
        next_s = "HLT" if self.cpu.halted else STAGE_SHORT[self.cpu.stage]
        self.alu_buf_var.set(
            f"Буферы АЛУ: op1={op1_s} | op2={op2_s} | alu_res={res_s} | след. стадия: {next_s}"
        )

        # Обновление РОН
        for i in range(4):
            val = self.cpu.regs[i]
            var, lbl = self.reg_vars[f"reg{i}"]
            var.set(f"{val}  (0x{val:08X})")
            lbl.configure(foreground="#B40404" if val != self.prev_regs[i] else "#000000")

        # Обновление PC и счетчиков
        self.pc_var.set(f"PC (Счетчик команд): {self.cpu.pc} (0x{self.cpu.pc:04X})")
        self.steps_var.set(
            f"Завершено команд: {self.cpu.steps_count}  |  Выполнено стадий: {self.cpu.stage_count}"
        )

        # Обновление флагов
        for fkey, (title, var, lbl) in self.flag_vars.items():
            fval = self.cpu.flags[fkey]
            var.set(f"{title}: {fval}")
            lbl.configure(foreground="#B40404" if fval != self.prev_flags[fkey] else "#000000")

        # Обновление IR и его полей
        ir = self.cpu.ir
        d = decode_instruction(ir)
        self.ir_hex_var.set(f"Машинный код (HEX): 0x{ir:08X}")
        self.ir_bin_var.set(
            f"Двоичный код: {d['opcode']:06b} | {d['mod1']:02b} | {d['mod2']:02b} | {d['op1']:04b} | {d['op2']:018b}"
        )
        self.ir_asm_var.set(f"Ассемблерное представление: {disassemble_word(ir)}")

        for item in self.fields_table.get_children():
            self.fields_table.delete(item)

        rows = [
            ("OPCODE", "31..26", f"{d['opcode']:06b} ({d['opcode']})", f"Команда: {d['mnemonic']}"),
            ("MOD1", "25..24", f"{d['mod1']:02b} ({d['mod1']})", MOD_NAMES.get(d['mod1'], "")),
            ("MOD2", "23..22", f"{d['mod2']:02b} ({d['mod2']})", MOD_NAMES.get(d['mod2'], "")),
            ("OP1", "21..18", f"{d['op1']:04b} ({d['op1']})", f"Регистр: {REV_REG_MAP.get(d['op1'], '-')}"),
            ("OP2", "17..0", f"0x{d['op2']:05X} ({d['op2']})", "Адрес / константа / рег."),
        ]
        for r in rows:
            self.fields_table.insert("", tk.END, values=r)

        # Обновление ОЗУ
        for item in self.ram_tree.get_children():
            self.ram_tree.delete(item)

        for addr in range(60):
            word = self.cpu.ram[addr]
            src_note = self.cpu.source_map.get(addr, "")
            if not src_note and word != 0:
                src_note = f"Данные: {word}"
            elif not src_note:
                src_note = "—"
            marker = "-> " if addr == self.cpu.pc and not self.cpu.halted else ""
            self.ram_tree.insert(
                "",
                tk.END,
                values=(f"{marker}{addr}", f"0x{word:08X}", f"{word}", src_note),
            )


if __name__ == "__main__":
    app = EmulatorGUI()
    app.mainloop()