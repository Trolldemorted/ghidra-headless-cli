package procedures.ghidra.app.cmd.disassemble;

import java.util.ArrayList;
import java.util.List;

import com.google.gson.JsonObject;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;

import procedures.RpcContext;
import procedures.RpcProcedure;
import procedures.RpcResponse;

/**
 * Procedure DisassembleCommand: turn undefined bytes into instructions, the
 * GUI's "Disassemble" (D) action. Inverse of {@code ClearCodeUnits} for code.
 * (The read-only {@code Disassemble} procedure only prints a function that
 * already exists.)
 *
 * <p>{@code address} disassembles from that one seed; {@code addressSet}
 * ({@code [{start, end?}]}, end exclusive) uses every still-undefined address
 * of the ranges as a seed, in address order, like D on a selection. Flow is
 * followed in both forms, so the result can reach outside the given ranges;
 * {@code restricted:true} keeps it inside them ("Disassemble Restricted";
 * for a single {@code address} that means exactly one instruction).
 * Addresses that already hold an instruction or defined data are left alone.
 *
 * <p>Auto-analysis is switched off on the command. With it on, Ghidra queues
 * every analyzer for the new code and, for a range, runs the whole queue
 * between flows: that would create functions, references and data nobody
 * asked for, under the global lock. This procedure only decodes; functions
 * are made with {@code CreateFunctionCmd}.
 *
 * <p>A single {@code address} that does not end up holding an instruction is
 * an error. A range reports what it decoded, which may be nothing.
 */
public final class DisassembleCommandHandler implements RpcProcedure {

    /** Most ranges listed in a response; {@code rangeCount} is always exact. */
    private static final int MAX_RANGES = 256;

    @Override
    public RpcResponse execute(JsonObject req, RpcContext ctx) throws Exception {
        boolean single = !(req.has("addressSet") && req.get("addressSet").isJsonArray());
        AddressSetView start = ctx.addressSet(req);
        if (start.isEmpty()) {
            return RpcResponse.error("Missing 'address' or 'addressSet'.");
        }
        boolean restricted = RpcContext.reqBool(req, "restricted");
        Program program = ctx.program();
        if (single) {
            String problem = whyNotDisassemblable(program, start.getMinAddress());
            if (problem != null) {
                return RpcResponse.error(problem);
            }
        }
        DisassembleCommand cmd = new DisassembleCommand(start, restricted ? start : null, true);
        AddressSet done = run(ctx, cmd);
        if (done == null) {
            return RpcResponse.error(statusOf(cmd));
        }
        if (single && program.getListing().getInstructionAt(start.getMinAddress()) == null) {
            return RpcResponse.error("The bytes at " + start.getMinAddress()
                + " do not decode to an instruction.");
        }
        return new DisassembleCommandResponse(program, done);
    }

    /**
     * Disassemble from {@code entry}, following flow, without auto-analysis.
     * For callers that need an instruction at {@code entry} (function
     * creation). The caller's transaction must be open.
     *
     * @return the number of instructions created
     * @throws IllegalArgumentException if no instruction results at {@code entry}
     */
    public static int disassembleAt(RpcContext ctx, Address entry) throws Exception {
        Program program = ctx.program();
        String problem = whyNotDisassemblable(program, entry);
        if (problem != null) {
            throw new IllegalArgumentException(problem);
        }
        DisassembleCommand cmd = new DisassembleCommand(new AddressSet(entry), null, true);
        AddressSet done = run(ctx, cmd);
        if (done == null) {
            throw new IllegalArgumentException(statusOf(cmd));
        }
        if (program.getListing().getInstructionAt(entry) == null) {
            throw new IllegalArgumentException("The bytes at " + entry
                + " do not decode to an instruction.");
        }
        return countInstructions(program, done);
    }

    /** Returns the disassembled set, or null if the command reported failure. */
    private static AddressSet run(RpcContext ctx, DisassembleCommand cmd) throws Exception {
        cmd.enableCodeAnalysis(false);
        boolean[] ok = {false};
        ctx.runWrite("Disassemble", () -> ok[0] = cmd.applyTo(ctx.program(), ctx.monitor()));
        if (!ok[0]) {
            return null;
        }
        AddressSet done = cmd.getDisassembledAddressSet();
        return done == null ? new AddressSet() : done;
    }

    private static String statusOf(DisassembleCommand cmd) {
        String s = cmd.getStatusMsg();
        return s != null && !s.isEmpty() ? s : "Disassembly failed.";
    }

    /** Null if {@code at} is an undefined byte in memory; otherwise the reason it is not. */
    private static String whyNotDisassemblable(Program program, Address at) {
        Listing listing = program.getListing();
        if (!program.getMemory().contains(at)) {
            return "Address " + at + " is not in memory.";
        }
        if (listing.getInstructionAt(at) != null) {
            return null; // already code: nothing to do, not an error
        }
        if (listing.getInstructionContaining(at) != null) {
            return "Address " + at + " is inside the instruction at "
                + listing.getInstructionContaining(at).getMinAddress() + ".";
        }
        Data data = listing.getDataContaining(at);
        if (data != null && data.isDefined()) {
            return "Address " + at + " is inside defined data (" + data.getDataType().getName()
                + " at " + data.getMinAddress() + "). Clear it first with ClearCodeUnits "
                + "(memory undefine).";
        }
        return null;
    }

    private static int countInstructions(Program program, AddressSetView set) {
        int n = 0;
        InstructionIterator it = program.getListing().getInstructions(set, true);
        while (it.hasNext()) {
            it.next();
            n++;
        }
        return n;
    }

    /** One disassembled range; {@code end} is exclusive, as everywhere on the wire. */
    static final class Range {
        final String start;
        final String end;

        Range(AddressRange r) {
            this.start = r.getMinAddress().toString();
            Address next = r.getMaxAddress().next();
            this.end = next == null ? null : next.toString();
        }
    }

    static final class DisassembleCommandResponse extends RpcResponse {
        final int instructions;
        final long bytes;
        final int rangeCount;
        final List<Range> ranges = new ArrayList<>();

        DisassembleCommandResponse(Program program, AddressSet done) {
            this.success = true;
            this.instructions = countInstructions(program, done);
            this.bytes = done.getNumAddresses();
            this.rangeCount = done.getNumAddressRanges();
            for (AddressRange r : done) {
                if (ranges.size() == MAX_RANGES) {
                    break;
                }
                ranges.add(new Range(r));
            }
        }
    }
}
