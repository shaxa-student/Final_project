// Bounded Android native evidence export; never executes the submitted library.
// @category DroidLens
import ghidra.app.util.headless.HeadlessScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import com.google.gson.*;
import java.nio.file.*;

public class AndroidNative extends HeadlessScript {
    public void run() throws Exception {
        JsonObject result = new JsonObject();
        result.addProperty("language", currentProgram.getLanguageID().toString());
        result.addProperty("analysis_timeout", analysisTimeoutOccurred());
        JsonArray external = new JsonArray(), exports = new JsonArray();
        FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        FunctionIterator imports = currentProgram.getFunctionManager().getExternalFunctions();
        while (imports.hasNext() && external.size() < 100) external.add(imports.next().getName());
        int inspected = 0, selected = 0;
        try {
            while (functions.hasNext() && inspected++ < 100000 && !monitor.isCancelled()) {
                Function f = functions.next();
                if (!(f.getName().startsWith("Java_") || f.getName().equals("JNI_OnLoad")) || selected >= 8) continue;
                selected++;
                JsonObject item = new JsonObject();
                item.addProperty("name", f.getName());
                item.addProperty("address", f.getEntryPoint().toString());
                JsonArray calls = new JsonArray();
                for (Function callee: f.getCalledFunctions(monitor)) {
                    if (calls.size() >= 40) break;
                    calls.add(callee.getName());
                }
                item.add("direct_callees", calls);
                JsonArray strings = new JsonArray();
                java.util.HashSet<String> seenStrings = new java.util.HashSet<>();
                InstructionIterator instructions = currentProgram.getListing().getInstructions(f.getBody(), true);
                int instructionCount = 0;
                while (instructions.hasNext() && instructionCount++ < 10000 && strings.size() < 40) {
                    Instruction instruction = instructions.next();
                    for (ghidra.program.model.symbol.Reference ref : instruction.getReferencesFrom()) {
                        Data data = currentProgram.getListing().getDefinedDataAt(ref.getToAddress());
                        if (data != null && data.hasStringValue()) {
                            String value = String.valueOf(data.getValue());
                            if (seenStrings.add(value)) {
                                JsonObject stringRef = new JsonObject();
                                stringRef.addProperty("instruction", instruction.getAddress().toString());
                                stringRef.addProperty("address", ref.getToAddress().toString());
                                stringRef.addProperty("value", value.substring(0, Math.min(500, value.length())));
                                strings.add(stringRef);
                            }
                        }
                    }
                }
                item.add("referenced_strings", strings);
                DecompileResults d = decompiler.decompileFunction(f, 3, monitor);
                if (d.decompileCompleted()) {
                    String c = d.getDecompiledFunction().getC();
                    item.addProperty("decompiled_excerpt", c.substring(0, Math.min(5000, c.length())));
                    item.addProperty("excerpt_truncated", c.length() > 5000);
                } else item.addProperty("decompilation_error", d.getErrorMessage());
                exports.add(item);
            }
        } finally { decompiler.dispose(); }
        result.add("external_functions", external);
        result.add("jni_entries", exports);
        result.addProperty("function_count_inspected", inspected);
        Files.writeString(Path.of(getScriptArgs()[0]), new Gson().toJson(result));
    }
}
