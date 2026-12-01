package procedures.ghidra.program.model.data;

import ghidra.app.util.cparser.C.CParser;
import ghidra.app.util.cparser.C.ParseException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.program.model.data.Array;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.TypeDef;

/**
 * Parse a single named C snippet ("{@code struct Foo { int x; };}") into a
 * {@link DataType} ready to be added to the program's DTM.
 *
 * The parser resolves names against the program DTM but does not store what
 * it builds ({@code new CParser(dtm)} is {@code storeDataType=false}): the
 * result is a free-standing type, and its nested new types hang off it. They
 * all reach the DTM when the caller adds the result, under the caller's
 * conflict handler (create: add; edit / replace: REPLACE_HANDLER).
 *
 * <p><b>Nested definitions.</b> REPLACE applies to every new type in the
 * graph, not just the top one. CParser names anonymous nested types
 * {@code _struct_N} / {@code _union_N} / {@code enum_N} / {@code _func_N}
 * from a counter that starts at 1 on every parse, so the second snippet with
 * an anonymous union silently overwrote the {@code _union_1} of the first.
 * {@link #parse} therefore renames each generated name that is taken by a
 * different type to the next free number, and refuses a NAMED nested
 * definition that would overwrite an existing, different type.
 *
 * <p><b>Named snippets only.</b> Ghidra's {@code CParser} does not register
 * anonymous composites/enums in its parsed-types maps, so {@code parser.parse}
 * returns {@code null} for "struct { int x; };" (no name to bind). We surface
 * that as {@link IllegalArgumentException} — callers must put a name in the
 * snippet itself.
 */
final class CDefinitionParser {

    /**
     * Parse one C snippet and return the single named {@link DataType} it
     * produces. Throws {@link IllegalArgumentException} on parse failure,
     * no types, anonymous types, or multiple types — callers expect exactly
     * one named type.
     */
    static DataType parse(String snippet, DataTypeManager dtm)
            throws IllegalArgumentException {
        if (snippet == null || snippet.trim().isEmpty()) {
            throw new IllegalArgumentException("C definition is empty.");
        }
        if (isAnonymous(snippet)) {
            throw new IllegalArgumentException(
                "C snippet must define a NAMED type. Got an anonymous "
                + "struct/union/enum body — write e.g. "
                + "`struct Foo { int x; };` with an identifier.");
        }

        checkBounds(snippet);

        CParser parser = new CParser(dtm);
        parser.setParseFileName("cdtm-snippet.c");
        DataType parsed;
        try {
            parsed = parser.parse(snippet);
        } catch (ParseException pe) {
            throw new IllegalArgumentException("C parse error: " + pe.getMessage());
        } catch (StackOverflowError so) {
            throw new IllegalArgumentException("C parse error: definition is nested too deeply.");
        } catch (Error e) {
            // JavaCC reports lexical errors as TokenMgrError (an Error, not an
            // Exception); CParser rethrows it as-is.
            if (e instanceof OutOfMemoryError) {
                throw e;
            }
            throw new IllegalArgumentException("C parse error: " + e.getMessage());
        }
        if (parsed == null) {
            String msgs = parser.getParseMessages();
            throw new IllegalArgumentException("C parse failed: "
                + (msgs != null && !msgs.isEmpty() ? msgs.trim() : "unknown error"));
        }
        if (parsed.getName() == null || parsed.getName().isEmpty()) {
            throw new IllegalArgumentException(
                "C snippet must define a NAMED type (parsed result has no name).");
        }
        protectExistingTypes(parsed, dtm);
        return parsed;
    }

    /** The names CParser generates for anonymous nested types. */
    private static final Pattern GENERATED = Pattern.compile("(_struct_|_union_|enum_|_func_)\\d+");

    /**
     * Paths of the types with a parser-generated name that {@code dt} uses,
     * directly or through other such types. For telling the caller what an
     * anonymous nested definition ended up being called.
     */
    static List<String> generatedTypePaths(DataType dt) {
        List<String> out = new ArrayList<>();
        for (DataType t : reachable(dt, null)) {
            if (t != dt && GENERATED.matcher(t.getName()).matches()) {
                out.add(t.getPathName());
            }
        }
        out.sort(null);
        return out;
    }

    /**
     * Make sure adding {@code root} cannot overwrite a type other than the
     * one the caller addresses. Every NEW type under {@code root} (one that is
     * not a live database type) is checked against the type already at its
     * path: same definition is fine, a generated name moves to the next free
     * number, a user-written name is an error.
     */
    private static void protectExistingTypes(DataType root, DataTypeManager dtm) {
        Set<String> taken = new HashSet<>();
        // Innermost first: an outer type compares equal only once its inner ones are settled.
        for (DataType t : reachable(root, dtm)) {
            if (t == root) {
                continue;
            }
            DataType existing = dtm.getDataType(t.getCategoryPath(), t.getName());
            boolean clash = existing != null && !existing.isEquivalent(t) || !taken.add(t.getPathName());
            if (!clash) {
                continue;
            }
            Matcher m = GENERATED.matcher(t.getName());
            if (!m.matches()) {
                throw new IllegalArgumentException("The C snippet also defines '" + t.getName()
                    + "', and a different type already exists at " + t.getPathName()
                    + ". It would be overwritten. Refer to it by name without a body, or "
                    + "change it with its own edit.");
            }
            rename(t, freeOrSameName(t, m.group(1), dtm, taken));
        }
    }

    /**
     * A generated name for {@code t}: that of an existing type with the same
     * definition if there is one below the first free number (so repeating a
     * snippet does not pile up copies), else the first free number.
     */
    private static String freeOrSameName(DataType t, String prefix, DataTypeManager dtm,
            Set<String> taken) {
        for (int n = 1; ; n++) {
            String candidate = prefix + n;
            String path = t.getCategoryPath().extend(candidate).getPath();
            DataType existing = dtm.getDataType(t.getCategoryPath(), candidate);
            if (taken.contains(path) || existing != null && !existing.isEquivalent(t)) {
                continue;
            }
            taken.add(path);
            return candidate;
        }
    }

    private static void rename(DataType t, String name) {
        try {
            t.setName(name);
        } catch (Exception e) {
            throw new IllegalArgumentException("Cannot name a nested anonymous type '" + name
                + "': " + e.getMessage());
        }
    }

    /**
     * The named types reachable from {@code root}, children before parents.
     * With {@code dtm} given, only the ones that are not live in it (the
     * snippet's own new types), and live types are not descended into.
     */
    private static List<DataType> reachable(DataType root, DataTypeManager dtm) {
        List<DataType> out = new ArrayList<>();
        collect(root, dtm, new IdentityHashMap<>(), out);
        return out;
    }

    private static void collect(DataType t, DataTypeManager dtm, Map<DataType, Boolean> seen,
            List<DataType> out) {
        if (t == null || seen.put(t, Boolean.TRUE) != null) {
            return;
        }
        if (t instanceof Pointer p) {
            collect(p.getDataType(), dtm, seen, out);
            return;
        }
        if (t instanceof Array a) {
            collect(a.getDataType(), dtm, seen, out);
            return;
        }
        if (dtm != null && dtm.contains(t)) {
            return;
        }
        if (t instanceof Composite c) {
            for (DataTypeComponent comp : c.getDefinedComponents()) {
                collect(comp.getDataType(), dtm, seen, out);
            }
        } else if (t instanceof TypeDef td) {
            collect(td.getDataType(), dtm, seen, out);
        } else if (t instanceof FunctionDefinition f) {
            collect(f.getReturnType(), dtm, seen, out);
            for (ParameterDefinition param : f.getArguments()) {
                collect(param.getDataType(), dtm, seen, out);
            }
        } else if (!(t instanceof Enum)) {
            return; // built-in or other leaf
        }
        out.add(t);
    }

    /** Longest accepted snippet. Real type definitions are far smaller. */
    static final int MAX_SNIPPET_CHARS = 256 * 1024;
    /** Deepest accepted parenthesis nesting (function-pointer types need 2-3). */
    static final int MAX_PAREN_DEPTH = 8;
    /** Deepest accepted brace/bracket nesting. */
    static final int MAX_BLOCK_DEPTH = 64;

    /**
     * Reject input that makes Ghidra's CParser run away. The generated parser
     * backtracks exponentially on nested parentheses — measured on 12.1.2:
     * 20 levels = 4 s, 24 levels = 57 s, x4 per two more — it cannot be
     * cancelled or interrupted, and it runs under the server-wide dispatch
     * lock. Deep brace nesting overflows the stack instead.
     */
    private static void checkBounds(String snippet) {
        if (snippet.length() > MAX_SNIPPET_CHARS) {
            throw new IllegalArgumentException("C definition is too long (" + snippet.length()
                + " chars; limit " + MAX_SNIPPET_CHARS + ").");
        }
        int paren = 0;
        int block = 0;
        for (int i = 0; i < snippet.length(); i++) {
            char c = snippet.charAt(i);
            if (c == '(') {
                if (++paren > MAX_PAREN_DEPTH) {
                    throw new IllegalArgumentException("C definition nests parentheses deeper "
                        + "than " + MAX_PAREN_DEPTH + " levels.");
                }
            } else if (c == ')') {
                paren = Math.max(0, paren - 1);
            } else if (c == '{' || c == '[') {
                if (++block > MAX_BLOCK_DEPTH) {
                    throw new IllegalArgumentException("C definition nests braces/brackets "
                        + "deeper than " + MAX_BLOCK_DEPTH + " levels.");
                }
            } else if (c == '}' || c == ']') {
                block = Math.max(0, block - 1);
            }
        }
    }

    /**
     * Detect "anonymous definition" form: leading {@code struct}, {@code union},
     * or {@code enum} keyword followed (after optional whitespace) by <code>&#123;</code>
     * or {@code ;}. We reject this form outright because Ghidra's {@code CParser}
     * handles anonymous types inconsistently — sometimes returning the last
     * field's type, sometimes auto-naming to {@code enum_1} — neither of which
     * is what the caller wants.
     */
    private static boolean isAnonymous(String snippet) {
        String trimmed = snippet.stripLeading();
        for (String kw : new String[] { "struct", "union", "enum" }) {
            if (!trimmed.startsWith(kw)) continue;
            int i = kw.length();
            while (i < trimmed.length() && Character.isWhitespace(trimmed.charAt(i))) i++;
            if (i >= trimmed.length()) continue;
            char c = trimmed.charAt(i);
            // Anonymous if next non-WS char is `{` (body) or `;` (declaration
            // with no name). Already-named if it's a letter/digit/underscore.
            return c == '{' || c == ';';
        }
        return false;
    }
}
