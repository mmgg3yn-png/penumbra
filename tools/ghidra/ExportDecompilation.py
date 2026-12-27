# Export Ghidra decompilation for every function in the loaded PE.
# The output is analysis material; it is not a directly recompilable Rust source tree.

import os
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

args = getScriptArgs()
if len(args) < 1:
    raise RuntimeError("Pass an output directory as the first script argument")

out_dir = args[0]
if not os.path.isdir(out_dir):
    os.makedirs(out_dir)

program_name = currentProgram.getName()
base = os.path.join(out_dir, program_name + ".decompiled.c")
meta = os.path.join(out_dir, program_name + ".functions.txt")

monitor = ConsoleTaskMonitor()
decomp = DecompInterface()
decomp.openProgram(currentProgram)

listing = currentProgram.getListing()
fm = currentProgram.getFunctionManager()
functions = fm.getFunctions(True)

count = 0
failed = 0
with open(base, "w") as out:
    out.write("/* Ghidra decompilation of %s. Not original source. */\n" % program_name)
    for func in functions:
        if monitor.isCancelled():
            break
        result = decomp.decompileFunction(func, 120, monitor)
        out.write("\n/* FUNCTION: %s @ %s */\n" % (func.getName(), func.getEntryPoint()))
        if result is not None and result.decompileCompleted():
            c = result.getDecompiledFunction()
            if c is not None:
                out.write(c.getC())
                out.write("\n")
                count += 1
            else:
                out.write("/* no decompiled body */\n")
                failed += 1
        else:
            out.write("/* decompilation failed */\n")
            failed += 1

with open(meta, "w") as out:
    out.write("Program: %s\n" % program_name)
    out.write("Image base: %s\n" % currentProgram.getImageBase())
    out.write("Functions decompiled: %d\n" % count)
    out.write("Functions failed: %d\n" % failed)
    out.write("\nFunction inventory:\n")
    for func in fm.getFunctions(True):
        out.write("%s\t%s\t%s\n" % (
            func.getEntryPoint(), func.getName(), func.getSignature()
        ))

decomp.dispose()
print("Exported %d functions; %d failed" % (count, failed))
