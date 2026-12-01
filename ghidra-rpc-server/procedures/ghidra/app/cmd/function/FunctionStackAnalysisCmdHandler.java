package procedures.ghidra.app.cmd.function;

import ghidra.program.model.address.AddressSetView;
import com.google.gson.JsonObject;

import procedures.RpcProcedure;
import procedures.RpcContext;
import procedures.RpcResponse;

import ghidra.app.cmd.function.FunctionStackAnalysisCmd;

/** Procedure FunctionStackAnalysisCmd: analyze stack references for functions in the set. */
public final class FunctionStackAnalysisCmdHandler implements RpcProcedure {
    @Override
    public RpcResponse execute(JsonObject req, RpcContext ctx) throws Exception {
        AddressSetView set = ctx.addressSet(req);
        // Ghidra's command returns true on a function without instructions.
        String warning = FunctionCode.check(FunctionCode.targets(ctx.program(), set));
        return FunctionCode.warn(ctx.applyCommand(new FunctionStackAnalysisCmd(
            set, RpcContext.reqBool(req, "forceProcessing"))), warning);
    }
}
