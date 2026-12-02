package procedures.ghidra.app.cmd.function;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import com.google.gson.JsonObject;

import procedures.RpcContext;
import procedures.RpcProcedure;
import procedures.RpcResponse;

import ghidra.app.cmd.function.CallDepthChangeInfo;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

/**
 * Procedure CallSites: for every call in one function, report the stack
 * effect the decompiler is given, the stack depth Ghidra tracks around it,
 * and the arguments the decompiler ends up passing.
 *
 * <p>Three independent sources per call site:
 *
 * <ul>
 *   <li><b>extrapop</b> — the number of bytes the decompiler is told the
 *       call removes from the stack. This repeats, step by step, what
 *       {@code DecompileCallback.getExtraPopOverride} and
 *       {@code FunctionPrototype.grabFromFunction} do: a stack-depth-change
 *       override, else the callee's purge plus the convention's stack shift,
 *       else the convention's own extrapop. {@code null} means "unknown":
 *       the decompiler then solves for the value itself and does not report
 *       it back.</li>
 *   <li><b>spBefore / spAfter</b> — the stack pointer depth relative to the
 *       function entry at the call and at its fall-through, from
 *       {@link CallDepthChangeInfo} (follows every flow of the function, so
 *       it does not depend on the cleanup being next to the call).</li>
 *   <li><b>args</b> — the inputs of the CALL / CALLIND operation in the
 *       decompiled function, i.e. the arguments in the C output. For a
 *       callee without a declared parameter list the decompiler derives
 *       them from the call site.</li>
 * </ul>
 *
 * <p>Two quirks of Ghidra's override lookup are reproduced on purpose,
 * because they decide what the decompiler really uses: an override is
 * matched by CALLEE (it applies to every call to that function from the
 * same caller, the last one in address order wins), and an override equal
 * to the default convention's extrapop is ignored.
 */
public final class CallSitesHandler implements RpcProcedure {

    private static final int DECOMPILER_TIMEOUT_SECS = 120;

    /** One call argument as the decompiler sees it: a variable name, a constant or "expr". */
    public static final class Arg {
        public int size;
        public String text;
        public String type;
    }

    /** One call site. Boxed fields are omitted from the JSON when unknown. */
    public static final class Site {
        public String address;
        public String instruction;
        /** "call", "indirect" or "tail" (a jump to another function). */
        public String kind;
        public String target;
        public String targetName;
        public String calleeConvention;
        public Integer calleePurge;
        public Boolean calleeHasSignature;
        public Integer calleeParameters;
        public Integer override;
        public Boolean overrideUsed;
        public Integer extrapop;
        public String extrapopSource;
        public Integer spBefore;
        public Integer spAfter;
        public Boolean decompiled;
        public Integer argCount;
        public List<Arg> args;
    }

    /** Response of CallSites. */
    public static final class Response extends RpcResponse {
        public String function;
        public String entry;
        public Integer defaultExtrapop;
        public int stackShift;
        public int count;
        public List<Site> sites = new ArrayList<>();
    }

    @Override
    public RpcResponse execute(JsonObject req, RpcContext ctx) throws Exception {
        Program program = ctx.program();
        String functionSpec = RpcContext.optStr(req, "function");
        String siteSpec = RpcContext.optStr(req, "site");
        Address only = siteSpec == null ? null : ctx.requireAddress(siteSpec);
        Function f;
        if (functionSpec != null) {
            f = ctx.requireFunction(functionSpec);
        } else if (only != null) {
            f = program.getFunctionManager().getFunctionContaining(only);
            if (f == null) {
                return RpcResponse.error("No function contains " + only + ".");
            }
        } else {
            return RpcResponse.error("Supply 'function' or 'site'.");
        }
        if (only != null && !f.getBody().contains(only)) {
            return RpcResponse.error(only + " is not inside " + f.getName() + " @ "
                + f.getEntryPoint() + ".");
        }
        if (!FunctionCode.hasCode(f)) {
            return RpcResponse.error(FunctionCode.describe(f) + " has no instructions. "
                + FunctionCode.REPAIR);
        }

        PrototypeModel defaultModel = program.getCompilerSpec().getDefaultCallingConvention();
        Response resp = new Response();
        resp.success = true;
        resp.function = f.getName();
        resp.entry = f.getEntryPoint().toString();
        resp.defaultExtrapop = known(defaultModel.getExtrapop());
        resp.stackShift = defaultModel.getStackshift();

        Map<Address, Integer> overrideByCallee = overridesByCallee(program, f);
        CallDepthChangeInfo depths =
            new CallDepthChangeInfo(f, f.getBody(), null, TaskMonitor.DUMMY);

        for (Instruction ins : program.getListing().getInstructions(f.getBody(), true)) {
            if (only != null && !ins.getMinAddress().equals(only)) {
                continue;
            }
            Site site = describe(program, f, ins, defaultModel, overrideByCallee, depths);
            if (site != null) {
                resp.sites.add(site);
            }
        }
        if (only != null && resp.sites.isEmpty()) {
            return RpcResponse.error("No call at " + only + " (in " + f.getName() + " @ "
                + f.getEntryPoint() + "). A call site is the address of a CALL instruction,"
                + " or of a jump to another function.");
        }
        resp.count = resp.sites.size();
        if (!resp.sites.isEmpty()) {
            resp.warning = addDecompilerArgs(ctx, f, resp.sites);
        }
        return resp;
    }

    /** Read-only: no write password, no transaction, no check-in. */
    @Override
    public boolean mutates() {
        return false;
    }

    private static Integer known(int extrapop) {
        return extrapop == PrototypeModel.UNKNOWN_EXTRAPOP ? null : Integer.valueOf(extrapop);
    }

    /**
     * The override the decompiler would pick for each callee, exactly as
     * {@code DecompileCallback.getExtraPopOverride} walks them.
     */
    private static Map<Address, Integer> overridesByCallee(Program program, Function f) {
        Map<Address, Integer> out = new HashMap<>();
        AddressIterator it = CallDepthChangeInfo.getStackDepthChanges(program, f.getBody());
        while (it.hasNext()) {
            Address at = it.next();
            Integer change = CallDepthChangeInfo.getStackDepthChange(program, at);
            if (change == null) {
                continue;
            }
            for (Reference ref : program.getReferenceManager().getFlowReferencesFrom(at)) {
                out.put(ref.getToAddress(), change);
            }
        }
        return out;
    }

    private static Site describe(Program program, Function f, Instruction ins,
            PrototypeModel defaultModel, Map<Address, Integer> overrideByCallee,
            CallDepthChangeInfo depths) {
        FlowType flow = ins.getFlowType();
        Address at = ins.getMinAddress();
        Function callee = null;
        Address target = null;
        for (Reference ref : program.getReferenceManager().getFlowReferencesFrom(at)) {
            Function g = program.getFunctionManager().getFunctionAt(ref.getToAddress());
            if (flow.isCall() || g != null && !g.equals(f)) {
                target = ref.getToAddress();
                callee = g;
                break;
            }
        }
        // A jump to another function: either still a jump, or already turned
        // into a call-and-return by Ghidra's analysis (flow override).
        boolean jumpToFunction = !flow.isCall() && flow.isJump() && callee != null;
        if (!flow.isCall() && !jumpToFunction) {
            return null;
        }
        boolean tail = jumpToFunction || ins.getFlowOverride() == FlowOverride.CALL_RETURN;
        Site s = new Site();
        s.address = at.toString();
        s.instruction = ins.toString();
        s.kind = tail ? "tail" : target == null ? "indirect" : "call";
        s.override = CallDepthChangeInfo.getStackDepthChange(program, at);
        s.spBefore = depth(depths.getDepth(at));
        Address next = ins.getFallThrough();
        s.spAfter = next == null ? null : depth(depths.getDepth(next));

        int defaultExtrapop = defaultModel.getExtrapop();
        if (target == null) {
            // No static callee: the decompiler never asks for its prototype,
            // so neither an override nor a purge can reach it.
            s.overrideUsed = s.override == null ? null : Boolean.FALSE;
            s.extrapop = known(defaultExtrapop);
            s.extrapopSource = "default-convention";
            return s;
        }
        s.target = target.toString();
        if (callee == null) {
            s.overrideUsed = s.override == null ? null : Boolean.FALSE;
            s.extrapop = known(defaultExtrapop);
            s.extrapopSource = "default-convention";
            return s;
        }
        s.targetName = callee.getName();
        s.calleeConvention = callee.getCallingConventionName();
        s.calleeHasSignature = callee.getSignatureSource() != SourceType.DEFAULT;
        s.calleeParameters = callee.getParameterCount();
        int purge = callee.getStackPurgeSize();
        boolean purgeKnown = purge != Function.INVALID_STACK_DEPTH_CHANGE
            && purge != Function.UNKNOWN_STACK_DEPTH_CHANGE;
        s.calleePurge = purgeKnown ? Integer.valueOf(purge) : null;

        PrototypeModel model = callee.getCallingConvention();
        if (model == null) {
            model = defaultModel;
        }
        Integer applied = overrideByCallee.get(target);
        if (applied != null && applied.intValue() != defaultExtrapop) {
            s.extrapop = known(applied.intValue());
            s.extrapopSource = applied.equals(s.override) ? "override"
                : "override at another call to " + callee.getName();
        } else if (purgeKnown) {
            s.extrapop = purge + model.getStackshift();
            s.extrapopSource = "callee-purge";
        } else {
            s.extrapop = known(model.getExtrapop());
            s.extrapopSource = "convention";
        }
        if (s.override != null) {
            s.overrideUsed = "override".equals(s.extrapopSource);
        }
        return s;
    }

    private static Integer depth(int d) {
        return d == Function.UNKNOWN_STACK_DEPTH_CHANGE || d == Function.INVALID_STACK_DEPTH_CHANGE
            ? null : Integer.valueOf(d);
    }

    /**
     * Decompile {@code f} once and attach the CALL inputs to each site.
     *
     * @return a warning when the decompiler produced nothing, else null
     */
    private static String addDecompilerArgs(RpcContext ctx, Function f, List<Site> sites) {
        DecompInterface di = ctx.openedDecompiler();
        try {
            DecompileResults res =
                di.decompileFunction(f, DECOMPILER_TIMEOUT_SECS, TaskMonitor.DUMMY);
            HighFunction hf = res == null ? null : res.getHighFunction();
            if (hf == null) {
                String why = res == null ? "" : res.getErrorMessage();
                return "The decompiler produced no result for " + f.getName() + " @ "
                    + f.getEntryPoint() + (why == null || why.isBlank() ? "" : " (" + why.trim() + ")")
                    + "; argument columns are missing.";
            }
            Map<String, PcodeOpAST> calls = new HashMap<>();
            Iterator<PcodeOpAST> ops = hf.getPcodeOps();
            while (ops.hasNext()) {
                PcodeOpAST op = ops.next();
                if (op.getOpcode() == PcodeOp.CALL || op.getOpcode() == PcodeOp.CALLIND) {
                    calls.putIfAbsent(op.getSeqnum().getTarget().toString(), op);
                }
            }
            for (Site s : sites) {
                PcodeOpAST op = calls.get(s.address);
                // Absent: the decompiler dropped the call (unreachable code,
                // inlined callee, call fixup) or turned the jump into flow.
                s.decompiled = op != null;
                if (op == null) {
                    continue;
                }
                s.args = new ArrayList<>();
                for (int i = 1; i < op.getNumInputs(); i++) {
                    s.args.add(arg(op.getInput(i)));
                }
                s.argCount = s.args.size();
            }
            return null;
        } finally {
            di.dispose();
        }
    }

    private static Arg arg(Varnode v) {
        Arg a = new Arg();
        a.size = v.getSize();
        HighVariable high = v.getHigh();
        if (high != null && high.getDataType() != null) {
            a.type = high.getDataType().getDisplayName();
        }
        if (v.isConstant()) {
            a.text = "0x" + Long.toHexString(v.getOffset());
        } else if (high != null && high.getName() != null && !"UNNAMED".equals(high.getName())) {
            a.text = high.getName();
        } else {
            // A computed value without a variable of its own, e.g. `a + 1`.
            a.text = "expr";
        }
        return a;
    }
}
