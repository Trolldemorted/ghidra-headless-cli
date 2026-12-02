package procedures.ghidra.app.cmd.function;

import com.google.gson.JsonObject;

import procedures.RpcProcedure;
import procedures.RpcContext;
import procedures.RpcResponse;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;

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
        if (entry.isMemoryAddress() && listing.getInstructionAt(entry) == null) {
            // Ghidra would answer "Unable to create function at ..." and no more.
            return RpcResponse.error(noInstructionAt(listing, entry));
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
        // Last line of defence: Ghidra's command also "succeeds" with a
        // function that has no instruction at its entry (e.g. an entry in
        // the middle of an instruction). Failing here rolls the creation back.
        if (existing != null && !existing.isExternal() && !FunctionCode.hasCode(existing)) {
            return RpcResponse.error(noInstructionAt(listing, entry));
        }
        RpcResponse done = new CreateFunctionResponse(disassembled, null);
        if (existing != null && name != null && !name.isEmpty()) {
            done.warning = sameNameElsewhere(existing);
        }
        return done;
    }

    /**
     * A function created with a name does not take over a label of that name
     * in another namespace (see {@link LeftoverLabel}); without a name it
     * would have. Say so, because the label is what a deleted class member
     * leaves behind and it blocks nothing until the function is moved.
     */
    private static String sameNameElsewhere(Function f) {
        for (Symbol s : f.getProgram().getSymbolTable().getSymbols(f.getEntryPoint())) {
            if (s.getSymbolType() == SymbolType.LABEL && s.getName().equals(f.getName())
                    && !s.getParentNamespace().equals(f.getParentNamespace())) {
                String ns = NamespaceResolve.slashPath(s.getParentNamespace());
                return "The function was created as " + f.getName(true) + ", but a label " + s.getName(true)
                    + " is at this address too (what deleting a function leaves of its name). If the function"
                    + " belongs there: `function set-namespace --address " + f.getEntryPoint() + " --namespace "
                    + ns + " --name " + f.getName() + "` moves it and replaces the label. `function create`"
                    + " without --name would have taken the label's name and namespace.";
            }
        }
        return null;
    }

    private static String noInstructionAt(Listing listing, Address entry) {
        Instruction around = listing.getInstructionContaining(entry);
        return "No function was created at " + entry + ": there is no instruction at that address"
            + (around == null ? "."
                : "; it is inside the instruction at " + around.getMinAddress() + " (" + around
                    + "). A function has to start at the first byte of an instruction.");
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
