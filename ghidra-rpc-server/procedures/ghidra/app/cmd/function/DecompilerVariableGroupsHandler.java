package procedures.ghidra.app.cmd.function;

import java.util.ArrayList;
import java.util.List;

import com.google.gson.JsonObject;

import ghidra.program.model.listing.Function;

import procedures.RpcContext;
import procedures.RpcProcedure;
import procedures.RpcResponse;

/**
 * Procedure DecompilerVariableGroups: list the decompiler variables of a
 * function that stand for more than one value, with the addresses where
 * each value is written and read. Read-only companion of
 * {@link SplitDecompilerVariableHandler}.
 */
public final class DecompilerVariableGroupsHandler implements RpcProcedure {

    /** Response of DecompilerVariableGroups. */
    public static final class Response extends RpcResponse {
        public String function;
        public String entry;
        public int count;
        public List<DecompilerVariableGroups.Variable> variables = new ArrayList<>();
    }

    @Override
    public RpcResponse execute(JsonObject req, RpcContext ctx) throws Exception {
        Function f = ctx.requireFunctionAt(RpcContext.reqStr(req, "address"));
        boolean all = RpcContext.reqBool(req, "all");
        Response resp = new Response();
        resp.success = true;
        resp.function = f.getName();
        resp.entry = f.getEntryPoint().toString();
        for (DecompilerVariableGroups.Variable v
                : DecompilerVariableGroups.of(DecompilerVariableGroups.decompile(ctx, f))) {
            if (all || v.groups.size() > 1) {
                resp.variables.add(v);
            }
        }
        resp.count = resp.variables.size();
        return resp;
    }

    @Override
    public boolean mutates() {
        return false;
    }
}
