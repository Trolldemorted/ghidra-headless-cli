package procedures.ghidra.app.cmd.function;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighLocal;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

import procedures.RpcContext;

/**
 * The merge groups of a decompiler variable.
 *
 * <p>The decompiler shows several values as ONE variable when it merged them
 * on speculation (typically one stack slot or register reused for unrelated
 * values). Each such value is a "merge group" of varnode instances. The
 * GUI's "Split Out As New Variable" takes the group under the cursor and
 * gives it its own name; here a group is picked by an address at which one
 * of its instances is written or read.
 */
final class DecompilerVariableGroups {

    private static final int DECOMPILER_TIMEOUT_SECS = 60;

    /** One merge group of one variable. */
    public static final class Group {
        public int group;
        public List<String> writes = new ArrayList<>();
        public List<String> reads = new ArrayList<>();
        transient Varnode representative;
        transient TreeSet<Address> writeSet = new TreeSet<>();
        transient TreeSet<Address> readSet = new TreeSet<>();
    }

    /** One decompiler variable with its groups. */
    public static final class Variable {
        public String name;
        public String kind;
        public String type;
        public String storage;
        public boolean splittable;
        public String whyNot;
        public List<Group> groups = new ArrayList<>();
        transient HighSymbol symbol;
    }

    private DecompilerVariableGroups() {
    }

    /** Decompile {@code f}; the caller must not use the result after another decompile. */
    static HighFunction decompile(RpcContext ctx, Function f) {
        DecompInterface di = ctx.openedDecompiler();
        try {
            DecompileResults results = di.decompileFunction(f, DECOMPILER_TIMEOUT_SECS, ctx.monitor());
            if (results == null || !results.decompileCompleted() || results.getHighFunction() == null) {
                String why = results == null ? null : results.getErrorMessage();
                throw new IllegalArgumentException("The decompiler did not complete for " + f.getName()
                    + (why == null || why.isBlank() ? "." : ": " + why.trim()));
            }
            return results.getHighFunction();
        } finally {
            di.dispose();
        }
    }

    /** Every named variable of the function, in name order. */
    static List<Variable> of(HighFunction hf) {
        List<Variable> out = new ArrayList<>();
        Map<String, HighSymbol> byName = new TreeMap<>(hf.getLocalSymbolMap().getNameToSymbolMap());
        for (HighSymbol sym : byName.values()) {
            HighVariable hv = sym.getHighVariable();
            if (hv == null) {
                continue;
            }
            out.add(describe(sym, hv));
        }
        return out;
    }

    private static Variable describe(HighSymbol sym, HighVariable hv) {
        Variable v = new Variable();
        v.symbol = sym;
        v.name = sym.getName();
        v.kind = sym.isParameter() ? "parameter" : hv instanceof HighLocal ? "local" : "other";
        v.type = sym.getDataType() == null ? null : sym.getDataType().getDisplayName();
        v.storage = sym.getStorage() == null ? null : sym.getStorage().toString();
        Map<Integer, Group> groups = new TreeMap<>();
        for (Varnode vn : hv.getInstances()) {
            Group g = groups.computeIfAbsent((int) vn.getMergeGroup(), k -> {
                Group fresh = new Group();
                fresh.group = k;
                fresh.representative = vn;
                return fresh;
            });
            PcodeOp def = vn.getDef();
            if (def != null) {
                g.writeSet.add(def.getSeqnum().getTarget());
            }
            Iterator<PcodeOp> uses = vn.getDescendants();
            while (uses != null && uses.hasNext()) {
                g.readSet.add(uses.next().getSeqnum().getTarget());
            }
        }
        for (Group g : groups.values()) {
            g.writeSet.forEach(a -> g.writes.add(a.toString()));
            g.readSet.forEach(a -> g.reads.add(a.toString()));
            v.groups.add(g);
        }
        if (v.groups.size() < 2) {
            v.whyNot = "it is one value: the decompiler merged nothing into it on speculation"
                + (sym.isParameter() ? " (and Ghidra cannot split a parameter in any case, even when"
                    + " its storage is reused for something else)" : "");
        } else if (!(hv instanceof HighLocal) || sym.isParameter()) {
            // HighFunction.splitOutMergeGroup refuses anything but a local.
            v.whyNot = "it is a " + v.kind + "; Ghidra can split only local variables";
        } else if (sym.isIsolated()) {
            v.whyNot = "it is already split out (isolated)";
        }
        v.splittable = v.whyNot == null;
        return v;
    }

    /** The group of {@code v} that has an instance written or read at {@code at}; writes win. */
    static Group groupAt(Variable v, Address at) {
        List<Group> writing = new ArrayList<>();
        List<Group> reading = new ArrayList<>();
        for (Group g : v.groups) {
            if (g.writeSet.contains(at)) {
                writing.add(g);
            } else if (g.readSet.contains(at)) {
                reading.add(g);
            }
        }
        List<Group> hit = writing.isEmpty() ? reading : writing;
        if (hit.size() == 1) {
            return hit.get(0);
        }
        throw new IllegalArgumentException((hit.isEmpty()
            ? "No value of '" + v.name + "' is written or read at " + at + "."
            : hit.size() + " values of '" + v.name + "' meet at " + at
                + "; pick an address that only one of them uses.")
            + " " + summary(v));
    }

    /** "Values of X: #0 written at ..., read at ...; #1 ..." for error messages. */
    static String summary(Variable v) {
        StringBuilder sb = new StringBuilder("Values of '" + v.name + "': ");
        for (int i = 0; i < v.groups.size(); i++) {
            Group g = v.groups.get(i);
            sb.append(i == 0 ? "" : "; ").append('#').append(g.group)
                .append(" written at ").append(g.writes.isEmpty() ? "(function entry)" : String.join(", ", g.writes))
                .append(", read at ").append(g.reads.isEmpty() ? "(nowhere)" : String.join(", ", g.reads));
        }
        return sb.append('.').toString();
    }
}
