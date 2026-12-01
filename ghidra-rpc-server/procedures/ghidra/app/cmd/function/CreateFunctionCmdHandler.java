package procedures.ghidra.app.cmd.function;

import com.google.gson.JsonObject;

import procedures.RpcProcedure;
import procedures.RpcContext;
import procedures.RpcResponse;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;

import procedures.ghidra.app.cmd.disassemble.DisassembleCommandHandler;

/**
 * Procedure CreateFunctionCmd: create a function at {@code address}. Optional
 * {@code name} (default FUN_/thunk naming); the body is found by following
 * flow over the instructions.
 *
 * <p><b>Undefined entry.</b> {@link CreateFunctionCmd} does not disassemble:
 * on undefined bytes it follows no flow and creates a one-byte function with
 * no instructions and an unknown purge, and still reports success. (The GUI
 * never gets there: its Create Function action is only enabled on an
 * instruction.) So when the entry holds no instruction and no function, this
 * handler disassembles from it first, as {@code DisassembleCommand} does, and
 * fails if no instruction results. Defined data at the entry is an error, not
 * something to clear silently. {@code disassembled} in the response is the
 * number of instructions that step created (absent when it was not needed).
 *
 * <p><b>Repair.</b> The same applies when a function already exists at the
 * entry but has no instruction there (made before this handler disassembled,
 * or by another tool): the entry is disassembled and the body recomputed on
 * the existing function object, so name and signature survive.
 * {@code repairedBodyBytes} reports the new body size.
 *
 * <p><b>No-op guard.</b> {@link CreateFunctionCmd#applyTo} returns {@code true}
 * for an address that is already inside an existing function — even when the
 * caller passed a {@code --name} that does not match the existing function's
 * name. In that case the program is not dirty and no push happens, but the
 * status string is silently dropped and {@code RpcResponse.ok()} goes back to
 * the caller. The user would believe the function was renamed.
 *
 * <p>This handler detects the no-op by comparing the desired name against
 * the existing function's name and returns an error pointing the caller at
 * {@code SetFunctionNameCmd} (the right verb for renaming). When no
 * {@code --name} is supplied, a no-op against an existing function is still
 * a success: the function already exists, which is the desired outcome.
 */
public final class CreateFunctionCmdHandler implements RpcProcedure {
    @Override
    public RpcResponse execute(JsonObject req, RpcContext ctx) throws Exception {
        Address entry = ctx.requireAddress(RpcContext.reqStr(req, "address"));
        String name = RpcContext.optStr(req, "name"); // null -> default name
        Listing listing = ctx.program().getListing();
        Integer disassembled = null;
        Function empty = null;
        if (entry.isMemoryAddress() && listing.getInstructionContaining(entry) == null) {
            empty = ctx.program().getFunctionManager().getFunctionAt(entry);
            disassembled = DisassembleCommandHandler.disassembleAt(ctx, entry);
        }
        if (empty != null) {
            return repair(empty, name, disassembled, ctx);
        }
        RpcResponse resp = ctx.applyCommand(new CreateFunctionCmd(
            name, entry, null, ctx.sourceType(RpcContext.optStr(req, "source"))));
        if (!resp.success) {
            return resp;
        }
        // Command claimed success. Verify the function actually carries the
        // requested name — CreateFunctionCmd.applyTo reports success even
        // when the address already had a function with a different name.
        Function existing = ctx.program().getFunctionManager().getFunctionAt(entry);
        if (name != null && !name.isEmpty() && existing != null && !name.equals(existing.getName())) {
            return RpcResponse.error("Function already exists at " + entry
                + " with name '" + existing.getName()
                + "'; rename via SetFunctionNameCmd instead (or omit --name to keep the existing name).");
        }
        return new CreateFunctionResponse(disassembled, null);
    }

    /**
     * Give an existing function without instructions its body: the entry has
     * just been disassembled, so follow the flow and set the body. The
     * function object stays, with its name, signature and comments.
     */
    private static RpcResponse repair(Function f, String name, int disassembled, RpcContext ctx)
            throws Exception {
        if (name != null && !name.isEmpty() && !name.equals(f.getName())) {
            return RpcResponse.error("Function already exists at " + f.getEntryPoint()
                + " with name '" + f.getName()
                + "'; rename via SetFunctionNameCmd instead (or omit --name to keep the existing name).");
        }
        ctx.runWrite("Repair function body",
            () -> CreateFunctionCmd.fixupFunctionBody(ctx.program(), f, ctx.monitor()));
        return new CreateFunctionResponse(disassembled, f.getBody().getNumAddresses());
    }

    static final class CreateFunctionResponse extends RpcResponse {
        final Integer disassembled;
        /** Set when an existing function without instructions was given a body: its size in bytes. */
        final Long repairedBodyBytes;

        CreateFunctionResponse(Integer disassembled, Long repairedBodyBytes) {
            this.success = true;
            this.disassembled = disassembled;
            this.repairedBodyBytes = repairedBodyBytes;
        }
    }
}
