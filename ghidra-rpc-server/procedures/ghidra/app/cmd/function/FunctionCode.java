package procedures.ghidra.app.cmd.function;

import java.util.ArrayList;
import java.util.List;

import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;

import procedures.RpcResponse;

/**
 * Checks for functions that have no code: a function object whose entry was
 * never disassembled (a one-byte body with no instruction).
 *
 * <p>Ghidra's analysis commands walk the instructions of the body, find
 * none, change nothing and return true. Reported as success, that reads as
 * "analysed, nothing to find". The decompiler hides the problem because it
 * decodes the bytes itself instead of reading the listing.
 */
public final class FunctionCode {

    /** How to repair, for error and warning texts. */
    static final String REPAIR = "The entry was never disassembled, so there is nothing to "
        + "analyse (the decompiler still works: it decodes the bytes itself). Repair with "
        + "`function create --address <entry>` (CreateFunctionCmd): on an existing function it "
        + "disassembles the entry and rebuilds the body, keeping name and signature.";

    private FunctionCode() {
    }

    /** True if there is an instruction at the function's entry. */
    public static boolean hasCode(Function f) {
        return f.getProgram().getListing().getInstructionAt(f.getEntryPoint()) != null;
    }

    /** Throws unless {@code f} has an instruction at its entry. */
    static void requireCode(Function f) {
        if (!hasCode(f)) {
            throw new IllegalArgumentException("Function " + describe(f)
                + " has no instructions. " + REPAIR);
        }
    }

    /** The functions whose entry point is in {@code set}. */
    static List<Function> targets(Program program, AddressSetView set) {
        List<Function> out = new ArrayList<>();
        for (Function f : program.getFunctionManager().getFunctions(set, true)) {
            out.add(f);
        }
        return out;
    }

    /**
     * Gate for an analysis over {@code targets}: throws if there is no
     * function to analyse or none of them has code. Otherwise returns a
     * warning naming the ones without code (they will be skipped), or null.
     */
    static String check(List<Function> targets) {
        if (targets.isEmpty()) {
            throw new IllegalArgumentException(
                "No function entry point in the given address(es): nothing to analyse.");
        }
        List<Function> empty = new ArrayList<>();
        for (Function f : targets) {
            if (!hasCode(f)) {
                empty.add(f);
            }
        }
        if (empty.isEmpty()) {
            return null;
        }
        String which = empty.size() + " of " + targets.size() + " function(s) have no instructions: "
            + list(empty) + ". ";
        if (empty.size() == targets.size()) {
            throw new IllegalArgumentException(which + REPAIR);
        }
        return which + "They were skipped. " + REPAIR;
    }

    /** Up to ten functions as "name @ entry", comma separated. */
    static String list(List<Function> functions) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < functions.size() && i < 10; i++) {
            sb.append(i > 0 ? ", " : "").append(describe(functions.get(i)));
        }
        return functions.size() > 10 ? sb.append(", ...").toString() : sb.toString();
    }

    static String describe(Function f) {
        return f.getName() + " @ " + f.getEntryPoint();
    }

    /** Append {@code warning} (may be null) to a successful response. */
    static RpcResponse warn(RpcResponse resp, String warning) {
        if (warning != null && resp.success) {
            resp.warning = resp.warning == null ? warning : resp.warning + " " + warning;
        }
        return resp;
    }
}
