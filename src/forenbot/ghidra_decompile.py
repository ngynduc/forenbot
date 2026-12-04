# Runs inside the SIFT sandbox. The controller prepends SAMPLE (str) and TARGETS (list).
import hashlib
import logging
import pathlib

import pyghidra

logging.disable(logging.CRITICAL)  # pyghidra floods stderr with property warnings at start
pyghidra.start()
from ghidra.app.cmd.function import CreateFunctionCmd  # noqa: E402
from ghidra.app.decompiler import DecompInterface  # noqa: E402
from ghidra.base.project import GhidraProject  # noqa: E402
from ghidra.program.util import DefinedStringIterator  # noqa: E402
from java.io import File  # noqa: E402

logging.disable(logging.NOTSET)

digest = hashlib.sha256(pathlib.Path(SAMPLE).read_bytes()).hexdigest()  # noqa: F821
home = pathlib.Path("/work/ghidra")
home.mkdir(exist_ok=True)
name = "p" + digest[:16]
if (home / (name + ".gpr")).exists():
    project = GhidraProject.openProject(str(home), name, True)
    program = project.openProgram("/", "sample", False)
else:
    project = GhidraProject.createProject(str(home), name, False)
    program = project.importProgram(File(SAMPLE))  # noqa: F821
    GhidraProject.analyze(program)
    project.saveAs(program, "/", "sample", True)

functions = program.getFunctionManager()
references = program.getReferenceManager()
print(f"SAMPLE {SAMPLE} sha256={digest} {program.getLanguageID()}")  # noqa: F821


def callers(address, depth=0):
    found = []
    for ref in references.getReferencesTo(address):
        function = functions.getFunctionContaining(ref.getFromAddress())
        if function and not function.isThunk():
            found.append(function)
        elif depth < 2:  # follow import thunks and pointer tables
            if not function and program.getListing().getInstructionAt(ref.getFromAddress()):
                print(f"REF {ref.getFromAddress()} -> {address}: code outside any function")
            outer = function.getEntryPoint() if function else ref.getFromAddress()
            found += callers(outer, depth + 1)
    return found


def resolve(target):
    if target.lower().startswith("0x"):
        address = program.getAddressFactory().getAddress(target)
        if address is None:
            print(f"BAD ADDRESS {target!r}")
            return []
        function = functions.getFunctionContaining(address)
        if not function and program.getListing().getInstructionAt(address):
            # Auto-analysis misses some pointer-only functions; define one on request.
            transaction = program.startTransaction("create function")
            CreateFunctionCmd(address).applyTo(program)
            program.endTransaction(transaction, True)
            function = functions.getFunctionAt(address)
        return [function] if function else callers(address)
    found = []
    # getAllSymbols includes import (external) symbols and their PLT/IAT thunks.
    for symbol in program.getSymbolTable().getAllSymbols(True):
        if symbol.getName() == target:
            function = functions.getFunctionAt(symbol.getAddress())
            if function and not function.isThunk() and not function.isExternal():
                found.append(function)
            else:
                found += callers(symbol.getAddress())
    for data in DefinedStringIterator.forProgram(program):
        if target.lower() in str(data.getValue()).lower():
            print(f"STRING {data.getAddress()} {str(data.getValue())[:200]!r}")
            found += callers(data.getAddress())
    return found


if not TARGETS:  # noqa: F821
    for symbol in program.getSymbolTable().getExternalSymbols():
        print(f"IMPORT {symbol.getName(True)}")
    for function in functions.getFunctions(True):
        if not function.isThunk():
            size = function.getBody().getNumAddresses()
            print(f"FUNCTION {function.getEntryPoint()} {function.getName()} size={size}")

decompiler = DecompInterface()
decompiler.openProgram(program)
done = set()
for target in TARGETS:  # noqa: F821
    matches = resolve(target)
    entries = sorted({str(f.getEntryPoint()) for f in matches})
    print(f"TARGET {target!r} functions={entries}")
    for function in matches:
        entry = str(function.getEntryPoint())
        if entry in done or len(done) >= 20:
            continue
        done.add(entry)
        result = decompiler.decompileFunction(function, 60, None)
        print(f"=== {function.getName()} @ {entry}")
        code = result.getDecompiledFunction()
        print(code.getC() if code else "DECOMPILE FAILED: " + str(result.getErrorMessage()))

project.close()
