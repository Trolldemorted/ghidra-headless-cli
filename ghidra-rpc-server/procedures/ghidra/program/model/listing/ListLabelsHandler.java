package procedures.ghidra.program.model.listing;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.function.Predicate;

import com.google.gson.JsonObject;

import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;

import procedures.RpcContext;
import procedures.RpcProcedure;
import procedures.RpcResponse;
import procedures.StringQuery;

/**
 * Procedure ListLabels: list non-function labels (SymbolType.LABEL) whose name
 * matches {@code query} (substring by default; see {@link StringQuery}).
 *
 * <p>Read-only: like {@code FindFunction} the file is checked out by dispatch
 * per policy but not checked in. Labels are returned sorted by address
 * (ascending), then by name.
 *
 * <p>Function entry-point symbols (SymbolType.FUNCTION), namespace labels,
 * parameters, locals, and external symbols are excluded.
 *
 * <p><b>Dynamic labels.</b> An address that is referenced but has no stored
 * label shows an auto-generated one in the listing: {@code DAT_00401000},
 * {@code LAB_...}, {@code s_Hello_...}, and for defined data
 * {@code <type name>_<address>} (so a struct named {@code Vt_00676248} at
 * 0x676248 reads {@code Vt_00676248_00676248}). These are computed, not
 * stored, and the symbol table's own iterator does not return them, which
 * made this procedure look as if it lost labels. {@code dynamic:true} adds
 * them (source {@code DEFAULT}); there can be very many.
 */
public final class ListLabelsHandler implements RpcProcedure {

    @Override
    public RpcResponse execute(JsonObject req, RpcContext ctx) throws Exception {
        // query is OPTIONAL for list-labels: an empty/absent query means
        // "match all labels". Use StringQuery.contains' pieces directly so
        // we can default the needle to "" instead of requiring it.
        String query = RpcContext.optStr(req, "query");
        if (query == null) query = "";
        boolean ignoreCase = RpcContext.reqBool(req, "ignoreCase");
        boolean regex = RpcContext.reqBool(req, "regex");
        final String needle = regex ? query : (ignoreCase ? query.toLowerCase() : query);
        final boolean isRegex = regex;
        final boolean isCaseInsensitive = ignoreCase;
        final java.util.regex.Pattern pattern = isRegex
            ? java.util.regex.Pattern.compile(query, ignoreCase ? java.util.regex.Pattern.CASE_INSENSITIVE : 0)
            : null;
        final Predicate<String> matches = isRegex
            ? procedures.StringQuery.boundedFind(pattern)
            : (isCaseInsensitive
                ? s -> s.toLowerCase().contains(needle)
                : s -> s.contains(needle));
        int limit = RpcContext.reqInt(req, "limit");
        boolean dynamic = RpcContext.reqBool(req, "dynamic");

        SymbolTable st = ctx.program().getSymbolTable();
        List<LabelMatch> results = new ArrayList<>();
        boolean truncated = false;
        SymbolIterator it = dynamic ? st.getAllSymbols(true) : st.getSymbolIterator();
        while (it.hasNext()) {
            ctx.monitor().checkCancelled();
            Symbol s = it.next();
            if (s.getSymbolType() != SymbolType.LABEL) continue;
            if (s.isExternal()) continue;
            if (s.isDynamic() && !dynamic) continue;
            if (!matches.test(s.getName())) continue;
            results.add(new LabelMatch(
                s.getName(),
                s.getAddress().toString(),
                s.getSource() == null ? null : s.getSource().toString()
            ));
            if (limit > 0 && results.size() >= limit) {
                truncated = true;
                break;
            }
        }
        // The iterator is address-ordered already, but sort defensively so the
        // order doesn't depend on Ghidra internals.
        results.sort(Comparator.comparing((LabelMatch m) -> m.address)
            .thenComparing(m -> m.name));
        return new ListLabelsResponse(results.size(), truncated, results);
    }

    @Override
    public boolean mutates() {
        return false;
    }
}
