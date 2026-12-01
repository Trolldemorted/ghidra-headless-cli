package procedures.ghidra.app.cmd.function;

import com.google.gson.JsonObject;

import procedures.RpcProcedure;
import procedures.RpcContext;
import procedures.RpcResponse;

import ghidra.app.cmd.function.DecompilerParallelConventionAnalysisCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.listing.Function;

/**
 * Procedure DecompilerParallelConventionAnalysisCmd: decompiler-based calling-convention
 * analysis for the function at {@code address}.
 */
public final class DecompilerParallelConventionAnalysisCmdHandler implements RpcProcedure {
    @Override
    public RpcResponse execute(JsonObject req, RpcContext ctx) throws Exception {
        Function f = ctx.requireFunctionAt(RpcContext.reqStr(req, "address"));
        int timeout = RpcContext.reqInt(req, "timeout");
        FunctionCode.requireCode(f);
        DecompInterface di = ctx.openedDecompiler();
        RpcResponse resp;
        try {
            resp = ctx.applyCommand(new DecompilerParallelConventionAnalysisCmd(f, di, timeout));
        } finally {
            di.dispose();
        }
        // The command returns true whether or not it settled on a convention.
        if (resp.success && Function.UNKNOWN_CALLING_CONVENTION_STRING.equals(f.getCallingConventionName())) {
            return RpcResponse.error("The calling convention of " + FunctionCode.describe(f)
                + " is still unknown: the decompiler did not settle on one. Set it with "
                + "`function update --calling-convention` if you know it.");
        }
        return resp;
    }
}
