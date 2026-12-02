package procedures.ghidra.app.cmd.function;

import com.google.gson.JsonObject;

import procedures.RpcProcedure;
import procedures.RpcContext;
import procedures.RpcResponse;

import ghidra.app.cmd.function.DeleteFunctionCmd;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

/**
 * Procedure DeleteFunctionCmd: delete the function at {@code address}. The
 * instructions stay, and so does a non-default name, as a label in the same
 * namespace ({@code keptLabel}; see {@link LeftoverLabel}).
 */
public final class DeleteFunctionCmdHandler implements RpcProcedure {
    @Override
    public RpcResponse execute(JsonObject req, RpcContext ctx) throws Exception {
        Address entry = ctx.requireAddress(RpcContext.reqStr(req, "address"));
        Function f = ctx.program().getFunctionManager().getFunctionAt(entry);
        String keptLabel = f == null ? null : LeftoverLabel.leftBy(f);
        RpcResponse resp = ctx.applyCommand(new DeleteFunctionCmd(entry));
        if (!resp.success || keptLabel == null) {
            return resp;
        }
        return new DeleteFunctionResponse(keptLabel);
    }

    static final class DeleteFunctionResponse extends RpcResponse {
        /** The function's non-default name, which Ghidra keeps at the entry as a label. */
        final String keptLabel;

        DeleteFunctionResponse(String keptLabel) {
            this.success = true;
            this.keptLabel = keptLabel;
        }
    }
}
