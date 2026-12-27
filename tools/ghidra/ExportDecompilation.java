// Export Ghidra decompilation for every function in the loaded PE.
// Analysis material only; this is not original/recompilable Rust source.
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.util.importer.MessageLog;
import ghidra.util.task.ConsoleTaskMonitor;

public class ExportDecompilation extends ghidra.app.script.GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            throw new IllegalArgumentException("Pass output directory as first script argument");
        }
        File dir = new File(args[0]);
        if (!dir.exists() && !dir.mkdirs()) {
            throw new IllegalStateException("Cannot create output directory: " + dir);
        }

        String name = currentProgram.getName();
        File cFile = new File(dir, name + ".decompiled.c");
        File metaFile = new File(dir, name + ".functions.txt");
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        int count = 0;
        int failed = 0;
        try (PrintWriter out = new PrintWriter(new FileWriter(cFile))) {
            out.println("/* Ghidra decompilation of " + name + ". Not original source. */");
            var fm = currentProgram.getFunctionManager();
            var monitor = new ConsoleTaskMonitor();
            for (var func : fm.getFunctions(true)) {
                monitor.checkCancelled();
                DecompileResults result = decomp.decompileFunction(func, 120, monitor);
                out.println("\n/* FUNCTION: " + func.getName() + " @ " + func.getEntryPoint() + " */");
                if (result != null && result.decompileCompleted() &&
                    result.getDecompiledFunction() != null) {
                    out.println(result.getDecompiledFunction().getC());
                    count++;
                } else {
                    out.println("/* decompilation failed */");
                    failed++;
                }
            }
        } finally {
            decomp.dispose();
        }

        try (PrintWriter out = new PrintWriter(new FileWriter(metaFile))) {
            out.println("Program: " + name);
            out.println("Image base: " + currentProgram.getImageBase());
            out.println("Functions decompiled: " + count);
            out.println("Functions failed: " + failed);
            out.println("\nFunction inventory:");
            for (var func : currentProgram.getFunctionManager().getFunctions(true)) {
                out.println(func.getEntryPoint() + "\t" + func.getName() + "\t" + func.getSignature());
            }
        }
        println("Exported " + count + " functions; " + failed + " failed");
    }
}
