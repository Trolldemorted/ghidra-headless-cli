package procedures.ghidra.app.cmd.function;

import java.util.ArrayList;
import java.util.List;

import com.google.gson.JsonObject;

import procedures.RpcContext;
import procedures.RpcProcedure;
import procedures.RpcResponse;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

/**
 * Procedure MergeFunctions: make the function at {@code address} part of the
 * function at {@code into}.
 *
 * <p>For a procedure that was cut in two: a first part that holds the name
 * and signature, and a second function that starts where the code of the
 * first runs on. Ghidra has no command for this. By hand it is "delete both,
 * create the first again, restore namespace and signature"; this procedure
 * deletes only the second function and recomputes the body of the first by
 * following its flow ({@link CreateFunctionCmd#getFunctionBody}, the same
 * walk {@code function create} uses), so the function object at {@code into}
 * survives with its name, namespace, signature, variables and comments.
 *
 * <p>A jump from the first part to the second is first made an ordinary
 * jump again where analysis had turned it into a tail call (see
 * {@link #restoreJumps}); otherwise the flow would stop at it.
 *
 * <p>The request fails, and dispatch rolls everything back, when the flow of
 * {@code into} does not reach the entry of {@code address}: then the two are
 * not one procedure as far as the listing shows, and a union of their bodies
 * would be a guess.
 *
 * <p>What does not survive is whatever was stored on the deleted function:
 * its signature and variables. A non-default name stays as a label (Ghidra's
 * policy). Calls to the old entry stay too and are reported: they are usually
 * why the function existed, and the next auto-analysis may create it again.
 */
public final class MergeFunctionsHandler implements RpcProcedure {
    @Override
    public RpcResponse execute(JsonObject req, RpcContext ctx) throws Exception {
        Program program = ctx.program();
        Function part = ctx.requireFunctionAt(RpcContext.reqStr(req, "address"));
        Function into = ctx.requireFunctionAt(RpcContext.reqStr(req, "into"));
        Address partEntry = part.getEntryPoint();
        Address intoEntry = into.getEntryPoint();
        if (partEntry.equals(intoEntry)) {
            return RpcResponse.error("--address and --into name the same function (" + into.getName()
                + " at " + intoEntry + ").");
        }
        if (part.isExternal() || into.isExternal()) {
            return RpcResponse.error("External functions have no body to merge.");
        }

        MergeResponse resp = new MergeResponse();
        resp.function = into.getName(true);
        resp.entry = intoEntry.toString();
        resp.merged = part.getName(true);
        resp.mergedEntry = partEntry.toString();
        resp.bodyBytesBefore = into.getBody().getNumAddresses();
        resp.keptLabel = LeftoverLabel.leftBy(part);
        List<String> lost = lostWith(part);
        boolean wasThunkOfPart = into.isThunk() && part.equals(into.getThunkedFunction(false));

        boolean[] removed = { false };
        ctx.runWrite("Merge function " + partEntry + " into " + intoEntry, () -> {
            if (wasThunkOfPart) {
                // A first part that only jumps on is a thunk of the second;
                // it is about to become an ordinary function.
                into.setThunkedFunction(null);
            }
            resp.jumpsRestored = restoreJumps(program, into, partEntry);
            removed[0] = program.getFunctionManager().removeFunction(partEntry);
            if (removed[0]) {
                CreateFunctionCmd.fixupFunctionBody(program, into, ctx.monitor());
            }
        });
        if (!removed[0]) {
            return RpcResponse.error("Ghidra did not delete the function at " + partEntry + "; nothing was merged.");
        }
        AddressSetView body = into.getBody();
        if (!body.contains(partEntry)) {
            // success:false makes dispatch roll the deletion back.
            return RpcResponse.error("Nothing was merged: the code of " + resp.function + " (" + intoEntry
                + ") does not run on into " + partEntry + ". Following its jumps and fall-throughs covers "
                + body.getNumAddresses() + " byte(s), " + body.getMinAddress() + ".." + body.getMaxAddress()
                + ", and " + partEntry + " is not among them. --into is the part that runs FIRST and is kept;"
                + " --address is the part that is absorbed. If they are the right way round, look at how "
                + resp.function + " ends (`function disassemble`): a call to a function marked no-return,"
                + " or a computed jump without references, stops the flow.");
        }
        resp.callsToMergedEntry = callsTo(program, partEntry);
        resp.bodyBytes = body.getNumAddresses();
        resp.bodyStart = body.getMinAddress().toString();
        resp.bodyEnd = body.getMaxAddress().toString();
        resp.lost = lost.isEmpty() ? null : lost;

        List<String> warn = new ArrayList<>();
        if (!lost.isEmpty()) {
            warn.add("discarded with " + resp.merged + ": " + String.join(", ", lost));
        }
        if (resp.callsToMergedEntry > 0) {
            warn.add(resp.callsToMergedEntry + " call(s) still target " + partEntry + ", which is now inside "
                + resp.function + " (`xrefs --to " + partEntry
                + "`); they are probably why a function was there, and auto-analysis may create it again");
        }
        resp.warning = warn.isEmpty() ? null : String.join("; ", warn) + ".";
        return resp;
    }

    /**
     * A jump from {@code from} to the entry of another function is usually
     * given the CALL_RETURN flow override by analysis (a tail call), and
     * {@link CreateFunctionCmd#getFunctionBody} does not follow calls. Once
     * the target is no function any more the jump is an ordinary jump again,
     * so take the override off. Returns the addresses of those jumps, or null.
     */
    private static List<String> restoreJumps(Program program, Function from, Address target) {
        List<String> restored = new ArrayList<>();
        for (Reference r : program.getReferenceManager().getReferencesTo(target)) {
            Address at = r.getFromAddress();
            Instruction ins = program.getListing().getInstructionAt(at);
            if (ins != null && from.getBody().contains(at)
                    && ins.getFlowOverride() == FlowOverride.CALL_RETURN) {
                ins.setFlowOverride(FlowOverride.NONE);
                restored.add(at.toString());
            }
        }
        return restored.isEmpty() ? null : restored;
    }

    /** What is stored on {@code f} only and goes when it is deleted. */
    private static List<String> lostWith(Function f) {
        List<String> lost = new ArrayList<>();
        if (f.getSignatureSource() != SourceType.DEFAULT) {
            lost.add("its signature `" + f.getPrototypeString(false, true) + "`");
        }
        int locals = f.getLocalVariables().length;
        if (locals > 0) {
            lost.add(locals + " stored local variable(s)");
        }
        if (f.getRepeatableComment() != null) {
            lost.add("its repeatable comment");
        }
        return lost;
    }

    private static int callsTo(Program program, Address entry) {
        int n = 0;
        for (Reference r : program.getReferenceManager().getReferencesTo(entry)) {
            if (r.getReferenceType().isCall()) {
                n++;
            }
        }
        return n;
    }

    static final class MergeResponse extends RpcResponse {
        String function;
        String entry;
        String merged;
        String mergedEntry;
        /** Label left at {@code mergedEntry}: the deleted function's non-default name. */
        String keptLabel;
        long bodyBytesBefore;
        long bodyBytes;
        String bodyStart;
        String bodyEnd;
        int callsToMergedEntry;
        /** Jumps in the kept function that were tail calls of the merged one and are plain jumps again. */
        List<String> jumpsRestored;
        List<String> lost;

        MergeResponse() {
            this.success = true;
        }
    }
}
