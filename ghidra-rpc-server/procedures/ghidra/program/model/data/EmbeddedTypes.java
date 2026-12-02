package procedures.ghidra.program.model.data;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import ghidra.program.model.data.Array;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.TypeDef;

import procedures.RpcResponse;

/**
 * The structures and unions a composite embeds BY VALUE, recorded before an
 * edit so the edit can say which of them it dissolved.
 *
 * <p>Rebuilding a struct from a flat field list (for example from a listing
 * of applied data, which prints the members of a nested struct on their own
 * rows) keeps the size and every offset, and reports success, while the
 * nested struct is gone as a unit. Nothing in the result shows it, so the
 * edit has to.
 */
final class EmbeddedTypes {

    /** Lost embeddings named in full before the warning only counts the rest. */
    private static final int SHOWN = 5;

    private static final class Field {
        String name;
        String typePath;
        int offset;
        int length;
    }

    private final List<Field> fields = new ArrayList<>();
    private final int fieldCount;

    private EmbeddedTypes(Composite c) {
        fieldCount = c.getNumDefinedComponents();
        for (DataTypeComponent comp : c.getDefinedComponents()) {
            String path = compositePath(comp.getDataType());
            if (path != null) {
                Field f = new Field();
                f.name = comp.getFieldName();
                f.typePath = path;
                f.offset = comp.getOffset();
                f.length = comp.getLength();
                fields.add(f);
            }
        }
    }

    /** Snapshot of {@code dt}; null when it is not a structure or union. */
    static EmbeddedTypes of(DataType dt) {
        return dt instanceof Composite ? new EmbeddedTypes((Composite) dt) : null;
    }

    /** Path of the structure/union {@code dt} is, wraps in a typedef, or is an array of; else null. */
    private static String compositePath(DataType dt) {
        while (dt instanceof TypeDef || dt instanceof Array) {
            dt = dt instanceof TypeDef ? ((TypeDef) dt).getBaseDataType() : ((Array) dt).getDataType();
        }
        return dt instanceof Composite ? dt.getPathName() : null;
    }

    /**
     * Add a warning to a successful {@code resp} for every embedded type of
     * the snapshot that {@code after} no longer embeds anywhere.
     */
    static RpcResponse warn(RpcResponse resp, EmbeddedTypes before, DataType after) {
        if (before == null || resp == null || !resp.success || !(after instanceof Composite)
                || after.isDeleted()) {
            return resp;
        }
        Composite now = (Composite) after;
        Set<String> kept = new HashSet<>();
        for (DataTypeComponent comp : now.getDefinedComponents()) {
            String path = compositePath(comp.getDataType());
            if (path != null) {
                kept.add(path);
            }
        }
        List<String> lost = new ArrayList<>();
        for (Field f : before.fields) {
            if (kept.contains(f.typePath)) {
                continue;
            }
            StringBuilder sb = new StringBuilder();
            sb.append("field '").append(f.name).append("' of type ").append(f.typePath)
                .append(" (offset 0x").append(Integer.toHexString(f.offset)).append(", ")
                .append(f.length).append(" bytes)");
            if (now instanceof Structure) {
                sb.append(", now ").append(covering(now, f)).append(" separate field(s)");
            }
            lost.add(sb.toString());
        }
        if (lost.isEmpty()) {
            return resp;
        }
        int more = lost.size() - SHOWN;
        String text = "'" + after.getPathName() + "' no longer embeds " + lost.size()
            + " nested type(s) it had before this edit: "
            + String.join("; ", lost.subList(0, Math.min(SHOWN, lost.size())))
            + (more > 0 ? "; and " + more + " more" : "") + ". It had " + before.fieldCount
            + " field(s) and now has " + now.getNumDefinedComponents() + ". The size and offsets may be"
            + " unchanged, but the nested type is gone as a unit. If that was not intended: a"
            + " `listing` of applied data prints the members of a nested type on their own rows, so a"
            + " field list built from it is flat; take the fields from `datatype show --json`"
            + " (detail.fields) or the C definition instead, and put the field back with its type.";
        resp.warning = resp.warning == null ? text : resp.warning + " Also: " + text;
        return resp;
    }

    private static int covering(Composite now, Field f) {
        int n = 0;
        for (DataTypeComponent comp : now.getDefinedComponents()) {
            if (comp.getOffset() < f.offset + f.length && comp.getOffset() + comp.getLength() > f.offset) {
                n++;
            }
        }
        return n;
    }
}
