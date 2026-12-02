package procedures.ghidra.app.cmd.function;

import java.util.List;

import com.google.gson.JsonObject;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;

import procedures.RpcContext;
import procedures.RpcProcedure;
import procedures.RpcResponse;

/**
 * Procedure SplitDecompilerVariable: the GUI Decompiler's "Split Out As New
 * Variable". One value of a variable that the decompiler merged from several
 * becomes a variable of its own, with a new name.
 *
 * <p>Follows {@code IsolateVariableTask.commit} of Ghidra 12.1.2:
 * {@link HighFunction#splitOutMergeGroup} on the chosen instance, then
 * {@link HighFunctionDBUtil#updateDBVariable} with the new name and a
 * type-locked data type (an undefined type becomes the unsigned integer of
 * that size, because an undefined type is not considered locked and the
 * split would not hold).
 *
 * <p>The GUI takes the instance under the cursor; here it is the value of
 * {@code decompilerName} that is written (or, failing that, read) at
 * {@code at}. {@code DecompilerVariableGroups} lists the choices.
 */
public final class SplitDecompilerVariableHandler implements RpcProcedure {

    /** Response of SplitDecompilerVariable. */
    public static final class Response extends RpcResponse {
        public String function;
        public String from;
        public String name;
        public String type;
        public String storage;
        public List<String> writes;
        public List<String> reads;
    }

    @Override
    public RpcResponse execute(JsonObject req, RpcContext ctx) throws Exception {
        Function f = ctx.requireFunctionAt(RpcContext.reqStr(req, "address"));
        String oldName = RpcContext.reqStr(req, "decompilerName");
        String newName = RpcContext.reqStr(req, "name");
        Address at = ctx.requireAddress(RpcContext.reqStr(req, "at"));
        SourceType source = ctx.sourceType(RpcContext.optStr(req, "source"));
        if (!f.getBody().contains(at)) {
            return RpcResponse.error(at + " is not inside " + f.getName() + " @ " + f.getEntryPoint() + ".");
        }

        HighFunction hf = DecompilerVariableGroups.decompile(ctx, f);
        List<DecompilerVariableGroups.Variable> variables = DecompilerVariableGroups.of(hf);
        DecompilerVariableGroups.Variable target = null;
        StringBuilder names = new StringBuilder();
        for (DecompilerVariableGroups.Variable v : variables) {
            names.append(names.length() == 0 ? "" : ", ").append(v.name);
            if (v.name.equals(oldName)) {
                target = v;
            }
        }
        if (target == null) {
            return RpcResponse.error("decompiler name '" + oldName + "' not found in " + f.getName()
                + " at " + f.getEntryPoint() + ". Decompiler display names: " + names);
        }
        if (!target.splittable) {
            return RpcResponse.error("'" + oldName + "' cannot be split: " + target.whyNot + "."
                + (target.groups.size() > 1 ? " " + DecompilerVariableGroups.summary(target) : ""));
        }
        if (newName.equals(oldName)) {
            return RpcResponse.error("The split-out value needs a name of its own; '" + oldName
                + "' stays with the rest.");
        }
        for (Symbol s : ctx.program().getSymbolTable().getSymbols(f)) {
            if (s.getName().equals(newName)) {
                return RpcResponse.error("'" + newName + "' is already the name of a "
                    + s.getSymbolType() + " in " + f.getName() + ".");
            }
        }
        for (DecompilerVariableGroups.Variable v : variables) {
            if (v.name.equals(newName)) {
                return RpcResponse.error("'" + newName + "' is already a decompiler variable of "
                    + f.getName() + ".");
            }
        }
        DecompilerVariableGroups.Group group = DecompilerVariableGroups.groupAt(target, at);

        HighVariable whole = target.symbol.getHighVariable();
        HighVariable split = hf.splitOutMergeGroup(whole, group.representative);
        HighSymbol sym = split.getSymbol();
        if (sym == null) {
            return RpcResponse.error("Ghidra produced no symbol for the split-out value of '" + oldName + "'.");
        }
        DataType dt = sym.getDataType();
        if (Undefined.isUndefined(dt)) {
            dt = AbstractIntegerDataType.getUnsignedDataType(dt.getLength(),
                ctx.program().getDataTypeManager());
        }
        final DataType type = dt;
        ctx.runWrite("Split Out As New Variable",
            () -> HighFunctionDBUtil.updateDBVariable(sym, newName, type, source));

        Response resp = new Response();
        resp.success = true;
        resp.function = f.getName();
        resp.from = oldName;
        resp.name = newName;
        resp.type = type.getDisplayName();
        resp.storage = sym.getStorage() == null ? null : sym.getStorage().toString();
        resp.writes = group.writes;
        resp.reads = group.reads;
        return resp;
    }
}
