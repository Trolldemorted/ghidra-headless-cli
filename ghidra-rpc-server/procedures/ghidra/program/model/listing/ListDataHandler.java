package procedures.ghidra.program.model.listing;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.google.gson.JsonObject;

import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;

import procedures.RpcContext;
import procedures.RpcProcedure;
import procedures.RpcResponse;

/**
 * Procedure ListData: list the defined data items of a program, optionally
 * only those of one data type ("where is this type applied?").
 *
 * <p>The listing is the only authority for where a type lives in memory: one
 * data item has exactly one type. With {@code type}, an item matches when its
 * type is that type ({@code direct}), a typedef of it ({@code typedef}) or an
 * array of it ({@code array}, one row with the element count). With
 * {@code nested}, fields and array elements of that type inside other data
 * items are reported too ({@code nested}), each with the address of the item
 * that contains it and its component path.
 *
 * <p>Types are compared by path within the program's data type manager, so a
 * same-named type in another category is a different type.
 */
public final class ListDataHandler implements RpcProcedure {

    /** Components visited below top-level items before a nested search gives up. */
    private static final int NESTED_VISIT_LIMIT = 2_000_000;

    /** One data item (or, for nested matches, one component of a data item). */
    public static final class Row {
        public String address;
        public String type;
        public int length;
        public String label;
        public String match;
        public Integer count;
        public String container;
        public String component;
    }

    /** Response of ListData. */
    public static final class Response extends RpcResponse {
        public String type;
        public int count;
        public boolean truncated;
        public List<Row> data = new ArrayList<>();
    }

    /** State of one search. */
    private static final class Search {
        Program program;
        String wantPath;
        boolean nested;
        int limit;
        int visited;
        Response resp = new Response();
        Map<DataType, Boolean> contains = new HashMap<>();

        boolean full() {
            return resp.truncated;
        }

        void add(Row row) {
            resp.data.add(row);
            if (limit > 0 && resp.data.size() >= limit) {
                resp.truncated = true;
            }
        }
    }

    @Override
    public RpcResponse execute(JsonObject req, RpcContext ctx) throws Exception {
        Search s = new Search();
        s.program = ctx.program();
        s.nested = RpcContext.reqBool(req, "nested");
        s.limit = RpcContext.reqInt(req, "limit");
        String typeSpec = RpcContext.optStr(req, "type");
        if (typeSpec != null) {
            DataType want = ctx.dataType(typeSpec);
            if (want == null) {
                return RpcResponse.error("Data type not found: " + typeSpec);
            }
            s.wantPath = want.getPathName();
            s.resp.type = s.wantPath;
        } else if (s.nested) {
            return RpcResponse.error("'nested' needs 'type': it searches inside data items for one type.");
        }
        Listing listing = s.program.getListing();
        AddressSetView set = req.has("addressSet") ? ctx.addressSet(req) : null;
        DataIterator it = set == null ? listing.getDefinedData(true) : listing.getDefinedData(set, true);
        while (it.hasNext() && !s.full()) {
            ctx.monitor().checkCancelled();
            Data d = it.next();
            if (s.wantPath == null) {
                s.add(row(s, d, null, null));
            } else {
                match(s, d, d);
            }
        }
        s.resp.success = true;
        s.resp.count = s.resp.data.size();
        if (s.visited >= NESTED_VISIT_LIMIT) {
            s.resp.truncated = true;
            s.resp.warning = "The nested search stopped after " + NESTED_VISIT_LIMIT
                + " components; restrict it with an address set to see the rest.";
        }
        return s.resp;
    }

    @Override
    public boolean mutates() {
        return false;
    }

    private static void match(Search s, Data top, Data d) {
        DataType dt = d.getDataType();
        String how = relation(s, dt);
        if (how != null) {
            Row row = row(s, d, top, top == d ? how : "nested");
            if ("array".equals(how)) {
                row.count = elementCount(dt);
            }
            s.add(row);
            return;
        }
        if (!s.nested || !contains(s, dt)) {
            return;
        }
        int n = d.getNumComponents();
        for (int i = 0; i < n && !s.full() && s.visited < NESTED_VISIT_LIMIT; i++) {
            s.visited++;
            Data c = d.getComponent(i);
            if (c != null) {
                match(s, top, c);
            }
        }
    }

    /** "direct", "typedef" or "array" when {@code dt} is the wanted type in that way, else null. */
    private static String relation(Search s, DataType dt) {
        if (s.wantPath.equals(dt.getPathName())) {
            return "direct";
        }
        if (dt instanceof TypeDef) {
            return s.wantPath.equals(((TypeDef) dt).getBaseDataType().getPathName()) ? "typedef" : null;
        }
        if (dt instanceof Array) {
            DataType e = dt;
            while (e instanceof Array) {
                e = ((Array) e).getDataType();
            }
            return s.wantPath.equals(e.getPathName()) ? "array" : null;
        }
        return null;
    }

    private static int elementCount(DataType dt) {
        int count = 1;
        while (dt instanceof Array) {
            count *= ((Array) dt).getNumElements();
            dt = ((Array) dt).getDataType();
        }
        return count;
    }

    /** Whether a data item of type {@code dt} has the wanted type somewhere inside it. */
    private static boolean contains(Search s, DataType dt) {
        Boolean known = s.contains.get(dt);
        if (known != null) {
            return known;
        }
        // Guards a self-reference while this type is being worked out.
        s.contains.put(dt, Boolean.FALSE);
        boolean result = false;
        if (relation(s, dt) != null) {
            result = true;
        } else if (dt instanceof TypeDef) {
            result = contains(s, ((TypeDef) dt).getBaseDataType());
        } else if (dt instanceof Array) {
            result = contains(s, ((Array) dt).getDataType());
        } else if (dt instanceof Composite) {
            for (DataTypeComponent c : ((Composite) dt).getDefinedComponents()) {
                if (contains(s, c.getDataType())) {
                    result = true;
                    break;
                }
            }
        }
        s.contains.put(dt, result);
        return result;
    }

    private static Row row(Search s, Data d, Data top, String how) {
        Row r = new Row();
        r.address = d.getMinAddress().toString();
        r.type = d.getDataType().getPathName();
        r.length = d.getLength();
        Symbol sym = s.program.getSymbolTable().getPrimarySymbol(d.getMinAddress());
        r.label = sym == null ? null : sym.getName();
        r.match = how;
        if (top != null && top != d) {
            r.container = top.getMinAddress().toString();
            r.component = d.getComponentPathName();
        }
        return r;
    }
}
