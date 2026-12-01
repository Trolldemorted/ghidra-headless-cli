package procedures.ghidra.program.model.listing;

import java.util.ArrayList;
import java.util.List;

import com.google.gson.JsonObject;

import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;

import procedures.RpcContext;
import procedures.ghidra.app.cmd.function.NamespaceResolve;
import procedures.RpcProcedure;
import procedures.RpcResponse;

/**
 * Procedure GetLabel: report the primary label name at a given address, plus
 * the full set of labels (primary + secondary) at that address.
 *
 * <p>{@code dynamic:true} marks a primary name that Ghidra generates from
 * references ({@code DAT_...}, {@code <type>_<address>}): it is not a stored
 * label, is not in {@code all}, and {@code ListLabels} only returns it with
 * {@code dynamic:true}.
 *
 * <p>Read-only.
 */
public final class GetLabelHandler implements RpcProcedure {

    @Override
    public RpcResponse execute(JsonObject req, RpcContext ctx) throws Exception {
        Address addr = ctx.requireAddress(RpcContext.reqStr(req, "address"));
        SymbolTable st = ctx.program().getSymbolTable();
        Symbol primary = st.getPrimarySymbol(addr);
        List<LabelAtAddress> all = new ArrayList<>();
        SymbolIterator it = st.getSymbolsAsIterator(addr);
        while (it.hasNext()) {
            Symbol s = it.next();
            all.add(new LabelAtAddress(s.getName(), s.isPrimary(), namespaceOf(s)));
        }
        return new GetLabelResponse(
            addr.toString(),
            primary == null ? null : primary.getName(),
            primary != null && primary.isDynamic(),
            all
        );
    }

    /** Slash path of a symbol's namespace, or null when it is global. */
    static String namespaceOf(Symbol s) {
        Namespace ns = s.getParentNamespace();
        return ns == null || ns.isGlobal() ? null : NamespaceResolve.slashPath(ns);
    }

    @Override
    public boolean mutates() {
        return false;
    }
}
