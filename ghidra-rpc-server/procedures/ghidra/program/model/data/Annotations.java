package procedures.ghidra.program.model.data;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.Enum;

/**
 * The prose attached to a type (its description, and the comment of each
 * field or enum entry), recorded before an edit that rebuilds the type's
 * body so it can be put back afterwards.
 *
 * <p>A C definition cannot carry comments, and rebuilding a field list
 * deletes every field first, so both routes used to wipe this text while
 * reporting success. It is not derivable from the binary; it is carried
 * over by field name unless the edit supplied its own.
 */
final class Annotations {

    private final String description;
    private final Map<String, String> comments = new LinkedHashMap<>();

    private Annotations(DataType dt) {
        description = dt.getDescription();
        if (dt instanceof Composite c) {
            for (DataTypeComponent comp : c.getDefinedComponents()) {
                if (comp.getFieldName() != null && notEmpty(comp.getComment())) {
                    comments.putIfAbsent(comp.getFieldName(), comp.getComment());
                }
            }
        } else if (dt instanceof Enum e) {
            for (String name : e.getNames()) {
                if (notEmpty(e.getComment(name))) {
                    comments.put(name, e.getComment(name));
                }
            }
        }
    }

    /** Snapshot of {@code dt}; null when there is nothing to lose. */
    static Annotations of(DataType dt) {
        if (!(dt instanceof Composite) && !(dt instanceof Enum)) {
            return null;
        }
        Annotations a = new Annotations(dt);
        return notEmpty(a.description) || !a.comments.isEmpty() ? a : null;
    }

    private static boolean notEmpty(String s) {
        return s != null && !s.isEmpty();
    }

    /** What {@link #restore} did. */
    static final class Outcome {
        /** For the response, e.g. "description, 3 field comment(s)"; null when nothing was carried over. */
        String preserved;
        /** Fields that had a comment and no longer exist; their comments are gone. */
        List<String> lost = new ArrayList<>();

        String warning(DataType now) {
            if (lost.isEmpty()) {
                return null;
            }
            return lost.size() + " comment(s) of '" + now.getPathName() + "' were dropped because"
                + " their field or entry no longer exists under that name: " + String.join(", ", lost)
                + ". Comments are carried over by name; re-add them with `datatype set-field-comment`"
                + " / `set-variant-comment` if they still apply.";
        }
    }

    /**
     * Put the recorded text back on {@code now} wherever the edit left it
     * empty. Must run inside a transaction.
     *
     * @param keepDescription false when the edit set a description itself
     */
    Outcome restore(DataType now, boolean keepDescription) {
        Outcome out = new Outcome();
        List<String> kept = new ArrayList<>();
        if (keepDescription && notEmpty(description) && !notEmpty(now.getDescription())) {
            try {
                now.setDescription(description);
                kept.add("description");
            } catch (UnsupportedOperationException e) {
                // a kind that cannot hold one; nothing to carry over
            }
        }
        Set<String> present = new HashSet<>();
        int restored = 0;
        if (now instanceof Composite c) {
            for (DataTypeComponent comp : c.getDefinedComponents()) {
                String name = comp.getFieldName();
                present.add(name);
                if (name != null && comments.containsKey(name) && !notEmpty(comp.getComment())) {
                    comp.setComment(comments.get(name));
                    restored++;
                }
            }
        } else if (now instanceof Enum e) {
            for (String name : e.getNames()) {
                present.add(name);
                if (comments.containsKey(name) && !notEmpty(e.getComment(name))) {
                    long value = e.getValue(name);
                    e.remove(name);
                    e.add(name, value, comments.get(name));
                    restored++;
                }
            }
        }
        if (restored > 0) {
            kept.add(restored + (now instanceof Enum ? " entry" : " field") + " comment(s)");
        }
        for (String name : comments.keySet()) {
            if (!present.contains(name)) {
                out.lost.add(name);
            }
        }
        out.preserved = kept.isEmpty() ? null : String.join(", ", kept);
        return out;
    }

    /**
     * Restore onto {@code now} and record the outcome on {@code resp}.
     * No-op for a failed response or a null snapshot.
     */
    static procedures.RpcResponse apply(procedures.RpcResponse resp, Annotations before, DataType now,
            boolean keepDescription, procedures.RpcContext ctx) throws Exception {
        if (before == null || resp == null || !resp.success || now == null || now.isDeleted()) {
            return resp;
        }
        Outcome[] out = {null};
        ctx.runWrite("KeepAnnotations", () -> out[0] = before.restore(now, keepDescription));
        if (out[0] == null) {
            return resp;
        }
        if (resp instanceof ShowDataTypeHandler.ConfirmResponse confirm) {
            confirm.preserved = out[0].preserved;
        }
        String warning = out[0].warning(now);
        if (warning != null) {
            resp.warning = resp.warning == null ? warning : resp.warning + " Also: " + warning;
        }
        return resp;
    }
}
