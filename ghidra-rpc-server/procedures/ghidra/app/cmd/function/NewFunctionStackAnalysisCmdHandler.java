package procedures.ghidra.app.cmd.function;

import ghidra.program.model.address.AddressSetView;
import com.google.gson.JsonObject;

import procedures.RpcProcedure;
import procedures.RpcContext;
import procedures.RpcResponse;

import ghidra.app.cmd.function.NewFunctionStackAnalysisCmd;

/** Procedure NewFunctionStackAnalysisCmd: newer stack-analysis pass over the set. */
public final class NewFunctionStackAnalysisCmdHandler implements RpcProcedure {
    @Override
    public RpcResponse execute(JsonObject req, RpcContext ctx) throws Exception {
        AddressSetView set = ctx.addressSet(req);
        // Ghidra's command returns true on a function without instructions.
        String warning = FunctionCode.check(FunctionCode.targets(ctx.program(), set));
        return FunctionCode.warn(ctx.applyCommand(new NewFunctionStackAnalysisCmd(
            set, RpcContext.reqBool(req, "forceProcessing"))), warning);
    }
}
