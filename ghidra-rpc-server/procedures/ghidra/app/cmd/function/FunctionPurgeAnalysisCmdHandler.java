package procedures.ghidra.app.cmd.function;

import ghidra.program.model.listing.Function;
import ghidra.program.model.address.AddressSetView;
import java.util.List;
import java.util.ArrayList;
import com.google.gson.JsonObject;

import procedures.RpcProcedure;
import procedures.RpcContext;
import procedures.RpcResponse;

import ghidra.app.cmd.function.FunctionPurgeAnalysisCmd;

/** Procedure FunctionPurgeAnalysisCmd: compute stack purge for functions in the set. */
public final class FunctionPurgeAnalysisCmdHandler implements RpcProcedure {
    @Override
    public RpcResponse execute(JsonObject req, RpcContext ctx) throws Exception {
        AddressSetView set = ctx.addressSet(req);
        List<Function> targets = FunctionCode.targets(ctx.program(), set);
        String warning = FunctionCode.check(targets);
        RpcResponse resp = ctx.applyCommand(new FunctionPurgeAnalysisCmd(set));
        if (!resp.success) {
            return resp;
        }
        // The command sets nothing when it finds no RET to read the purge
        // from, and returns true all the same.
        List<Function> unknown = new ArrayList<>();
        int analysable = 0;
        for (Function f : targets) {
            if (!FunctionCode.hasCode(f)) {
                continue;
            }
            analysable++;
            int purge = f.getStackPurgeSize();
            if (purge == Function.UNKNOWN_STACK_DEPTH_CHANGE || purge == Function.INVALID_STACK_DEPTH_CHANGE) {
                unknown.add(f);
            }
        }
        if (!unknown.isEmpty()) {
            String which = "The stack purge is still unknown for " + unknown.size() + " of " + analysable
                + " analysed function(s): " + FunctionCode.list(unknown)
                + ". No returning instruction was found in the body; set it with "
                + "`function set-purge` if you know it.";
            if (unknown.size() == analysable) {
                return RpcResponse.error(which);
            }
            warning = warning == null ? which : warning + " " + which;
        }
        return FunctionCode.warn(resp, warning);
    }
}
