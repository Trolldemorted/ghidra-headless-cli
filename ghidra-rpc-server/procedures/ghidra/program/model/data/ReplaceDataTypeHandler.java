package procedures.ghidra.program.model.data;

import java.util.ArrayList;
import java.util.List;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import ghidra.program.model.data.Category;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.EnumDataType;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.TypedefDataType;
import ghidra.program.model.data.UnionDataType;

import procedures.RpcContext;
import procedures.RpcProcedure;
import procedures.RpcResponse;

/**
 * Procedure ReplaceDataType: create or REPLACE a struct / union / enum / typedef.
 *
 * Same input shapes as {@link CreateDataType} (explicit kind+name+pieces, or a
 * {@code definition} C snippet). The difference is the conflict policy: this
 * procedure uses {@link DataTypeConflictHandler#REPLACE_HANDLER}, so a name
 * clash silently overwrites the existing type in place. References in
 * function signatures, applied data, and other types are preserved.
 *
 * <p>This is the CLI equivalent of the Ghidra GUI "Replace..." action on a
 * type in the Data Type Manager. The key use case is overwriting an
 * archive-resolved stub (a type pulled in from an upstream archive like
 * {@code <prog>}) with a user-defined version: the new
 * type lives in the program DTM under the same name and category, and
 * all references automatically resolve to the local copy.
 *
 * <p>The target can be specified two ways:
 * <ul>
 *   <li>{@code path="/Demangler/L_String"} — full path, used verbatim.
 *       This is the disambiguating form when the same name appears in
 *       multiple categories (as happens for auto-typed stubs).</li>
 *   <li>{@code name} + optional {@code category} (default {@code /}).
 *       Shorter, but ambiguous when name collisions exist.</li>
 * </ul>
 *
 * Use {@link CreateDataType} if you want a name clash to be an error.
 *
 * <p>Implementation note: type construction AND category.addDataType must
 * run inside the same transaction; the DTM refuses to add a type outside
 * an active transaction ("Transaction has not been started").
 */
public final class ReplaceDataTypeHandler implements RpcProcedure {

    @Override
    public RpcResponse execute(JsonObject req, RpcContext ctx) throws Exception {
        DataTypeManager dtm = ctx.program().getDataTypeManager();

        // Resolve the target path up-front so we can use it on both the
        // C-snippet path and the explicit-JSON path. When `path` is given,
        // it wins over `name`+`category`; conflicts_with on the CLI side
        // blocks both being set at once.
        final CategoryPath cp;
        final String name;
        String path = RpcContext.optStr(req, "path");
        if (path != null && !path.isEmpty()) {
            // Path form: split at the last `/`. "/Demangler/L_String" ->
            // CategoryPath("/Demangler"), name="L_String". Bare "/X" means
            // root category with name X; "/" alone is rejected.
            String trimmed = path;
            while (trimmed.endsWith("/") && trimmed.length() > 1) {
                trimmed = trimmed.substring(0, trimmed.length() - 1);
            }
            int slash = trimmed.lastIndexOf('/');
            if (slash < 0) {
                return RpcResponse.error("'path' must be absolute (start with '/'): '"
                    + path + "'.");
            }
            // An existing type whose NAME contains '/' (see
            // DataTypeOps.findByExactPath) is replaced where it is.
            DataType existing = DataTypeOps.findByExactPath(dtm, trimmed);
            if (existing != null) {
                cp = existing.getCategoryPath();
                name = existing.getName();
            } else {
                String cat = trimmed.substring(0, slash);
                name = trimmed.substring(slash + 1);
                if (name.isEmpty()) {
                    return RpcResponse.error("'path' must end with a type name: '" + path + "'.");
                }
                try {
                    cp = cat.isEmpty() ? CategoryPath.ROOT : new CategoryPath(cat);
                } catch (IllegalArgumentException e) {
                    return RpcResponse.error("Invalid 'path' '" + path + "': " + e.getMessage());
                }
            }
        } else {
            name = RpcContext.reqStr(req, "name");
            if (name.isEmpty()) return RpcResponse.error("Missing 'name' (or 'path').");
            cp = DataTypeOps.normalizePath(RpcContext.optStr(req, "category"));
            if (dtm.getDataType(cp, name) == null) {
                DataTypeOps.requireSlashFreeName(name); // only an existing one may keep it
            }
        }

        // Built-ins are off limits, exactly as for edit/delete/set-field.
        // REPLACE_HANDLER on a built-in renames it aside and substitutes the
        // new type everywhere it is used: `replace --name int --kind struct`
        // turned every `int` in the program into that struct.
        // A built-in only has a record in the program's own manager once
        // something uses it, so also ask the built-in manager directly:
        // otherwise a not-yet-used `int` could be shadowed by a user type of
        // the same name and path.
        DataType existingTarget = dtm.getDataType(cp, name);
        EmbeddedTypes before = EmbeddedTypes.of(existingTarget);
        Annotations prose = Annotations.of(existingTarget);
        java.util.List<String> reused = new java.util.ArrayList<>();
        boolean builtIn = existingTarget != null && DataTypeOps.isBuiltIn(ctx, existingTarget);
        if (!builtIn && cp.isRoot()) {
            builtIn = ghidra.program.model.data.BuiltInDataTypeManager.getDataTypeManager()
                .getDataType(cp, name) != null;
        }
        if (builtIn) {
            return RpcResponse.error("'" + cp.getPath() + (cp.isRoot() ? "" : "/") + name
                + "' is a built-in data type and cannot be replaced.");
        }

        // Fast path: a C snippet. The snippet's embedded name must match
        // the resolved `name` (and the snippet's natural category must
        // match `cp`, or both be root) so the parsed type lands at the
        // target path. CParser rejects anonymous types (see CDefinitionParser).
        String defn = RpcContext.optStr(req, "definition");
        if (defn != null && !defn.isEmpty()) {
            DataType parsed;
            try {
                parsed = CDefinitionParser.parse(defn, dtm, existingTarget, reused);
            } catch (IllegalArgumentException e) {
                return RpcResponse.error(e.getMessage());
            }
            // CParser puts the parsed type in the program DTM under its
            // own declared category. If that doesn't match the requested
            // `cp`, re-parent it before addDataType so the type lives at
            // the target path. (Without this, a snippet like
            // `struct L_String { ... };` with --path /MyTest/L_String
            // would silently land at /L_String, which is surprising.)
            CategoryPath parsedCp = parsed.getCategoryPath();
            boolean atTarget = parsedCp.equals(cp) && parsed.getName().equals(name);
            if (!atTarget && dtm.contains(parsed)) {
                // CParser hands back the LIVE database instance when the
                // snippet merely names an existing type (`Victim x;`) or
                // fills in an existing empty placeholder. Re-parenting that
                // would move an unrelated type to the target path.
                return RpcResponse.error("The C snippet resolves to the existing type '"
                    + parsed.getPathName() + "' rather than defining a new one; it must "
                    + "contain a full definition of '" + name + "'.");
            }
            if (!atTarget) {
                try {
                    parsed.setNameAndCategory(cp, name);
                } catch (Exception e) {
                    return RpcResponse.error(
                        "Cannot reparent parsed type to '" + cp + "/" + name + "': "
                        + e.getMessage() + ". The snippet must declare a name matching "
                        + "the path's last segment.");
                }
            }
            DataType[] result = {null};
            Throwable[] err = {null};
            ctx.runWrite("ReplaceDataType", () -> {
                try {
                    result[0] = dtm.addDataType(parsed, DataTypeConflictHandler.REPLACE_HANDLER);
                } catch (Throwable t) {
                    err[0] = t;
                }
            });
            if (err[0] != null) return RpcResponse.error(err[0].getMessage());
            if (result[0] == null) {
                return RpcResponse.error("addDataType returned null for '"
                    + parsed.getName() + "'.");
            }
            ShowDataTypeHandler.ConfirmResponse confirm =
                new ShowDataTypeHandler.ConfirmResponse(dtm, result[0], "replaced").withAutoNamed(result[0]);
            confirm.reusedTypes = reused.isEmpty() ? null : reused;
            return Annotations.apply(EmbeddedTypes.warn(confirm, before, result[0]), prose, result[0],
                true, ctx);
        }

        // Explicit-JSON path. Build the type piece-by-piece and add it.
        String kind = RpcContext.reqStr(req, "kind").toLowerCase();
        // Auto-create the parent category if it doesn't exist. Both
        // createCategory AND addDataType require an active transaction,
        // so the category lookup and creation both happen inside runWrite.
        // createCategory is idempotent — if the category already exists,
        // it just returns the existing one.
        DataType[] result = {null};
        Throwable[] err = {null};
        ctx.runWrite("ReplaceDataType", () -> {
            try {
                Category category = dtm.getCategory(cp);
                if (category == null) {
                    category = dtm.createCategory(cp);
                }
                DataType dt;
                switch (kind) {
                    case "struct":
                        dt = createStruct(req, name, cp, dtm, ctx);
                        break;
                    case "union":
                        dt = createUnion(req, name, cp, dtm, ctx);
                        break;
                    case "enum":
                        dt = createEnum(req, name, cp);
                        break;
                    case "typedef":
                        dt = createTypedef(req, name, cp, dtm, ctx);
                        break;
                    case "funcdef":
                        dt = createFuncdef(req, name, cp, dtm, ctx);
                        break;
                    default:
                        throw new IllegalArgumentException("Unknown kind '" + kind
                            + "' (use struct|union|enum|typedef|funcdef).");
                }
                result[0] = category.addDataType(dt, DataTypeConflictHandler.REPLACE_HANDLER);
            } catch (Throwable t) {
                err[0] = t;
            }
        });
        if (err[0] != null) return RpcResponse.error(err[0].getMessage());
        if (result[0] == null) {
            return RpcResponse.error("addDataType returned null for '" + name + "'.");
        }
        return Annotations.apply(EmbeddedTypes.warn(
            new ShowDataTypeHandler.ConfirmResponse(dtm, result[0], "replaced"), before, result[0]),
            prose, result[0], true, ctx);
    }

    private DataType createStruct(JsonObject req, String name, CategoryPath cp,
            DataTypeManager dtm, RpcContext ctx) throws Exception {
        int size = RpcContext.optInt(req, "size", 0);
        if (size < 0 || size > DataTypeOps.MAX_STRUCT_SIZE) {
            // A non-packed struct of N bytes holds N undefined components;
            // size=2000000000 allocated two billion of them.
            throw new IllegalArgumentException("'size' must be 0.." + DataTypeOps.MAX_STRUCT_SIZE
                + " bytes (got " + size + ").");
        }
        StructureDataType s = new StructureDataType(cp, name, size, dtm);
        if (req.has("fields") && req.get("fields").isJsonArray()) {
            for (DataTypeOps.FieldPair fp : DataTypeOps.fieldList(req.getAsJsonArray("fields"))) {
                s.add(ctx.requireDataType(fp.type), fp.name, fp.comment);
            }
        }
        return s;
    }

    private DataType createUnion(JsonObject req, String name, CategoryPath cp,
            DataTypeManager dtm, RpcContext ctx) throws Exception {
        UnionDataType u = new UnionDataType(cp, name, dtm);
        if (req.has("fields") && req.get("fields").isJsonArray()) {
            for (DataTypeOps.FieldPair fp : DataTypeOps.fieldList(req.getAsJsonArray("fields"))) {
                u.add(ctx.requireDataType(fp.type), fp.name, fp.comment);
            }
        }
        return u;
    }

    private DataType createEnum(JsonObject req, String name, CategoryPath cp) throws Exception {
        int size = RpcContext.reqInt(req, "enumSize");
        if (size <= 0) size = 4; // defensive: caller passed 0 or negative
        EnumDataType e = new EnumDataType(cp, name, size);
        if (req.has("entries") && req.get("entries").isJsonArray()) {
            for (DataTypeOps.EnumEntry ee : DataTypeOps.enumEntries(req.getAsJsonArray("entries"))) {
                e.add(ee.name, ee.value, ee.comment);
            }
        }
        return e;
    }

    private DataType createTypedef(JsonObject req, String name, CategoryPath cp,
            DataTypeManager dtm, RpcContext ctx) throws Exception {
        return new TypedefDataType(cp, name,
            ctx.requireDataType(RpcContext.reqStr(req, "base")), dtm);
    }

    /**
     * Build a {@link FunctionDefinitionDataType} for replace. Identical to
     * {@code CreateDataTypeHandler.createFuncdef}; documented there. Replace
     * uses {@code REPLACE_HANDLER} so a name clash overwrites in place and
     * references (typed function pointers in vtable slots, applied data,
     * other types that resolve through this name) stay bound to the new
     * def rather than orphaning to a fresh identity.
     */
    private DataType createFuncdef(JsonObject req, String name, CategoryPath cp,
            DataTypeManager dtm, RpcContext ctx) throws Exception {
        FunctionDefinitionDataType fd = new FunctionDefinitionDataType(cp, name, dtm);
        fd.setReturnType(ctx.requireDataType(RpcContext.reqStr(req, "returnType")));
        if (req.has("parameters") && !req.get("parameters").isJsonNull()) {
            JsonElement pel = req.get("parameters");
            if (!pel.isJsonArray()) {
                throw new IllegalArgumentException(
                    "'parameters' must be a JSON array of {name, type} objects.");
            }
            List<ParameterDefinition> params = new ArrayList<>();
            for (JsonElement element : pel.getAsJsonArray()) {
                if (!element.isJsonObject()) {
                    throw new IllegalArgumentException(
                        "Each parameter must be a {name, type} object.");
                }
                JsonObject p = element.getAsJsonObject();
                DataTypeOps.requireParameterKeys(p);
                String pname = (p.has("name") && !p.get("name").isJsonNull())
                    ? p.get("name").getAsString()
                    : "";
                String ptype = RpcContext.reqStr(p, "type");
                params.add(new ParameterDefinitionImpl(
                    pname, ctx.requireDataType(ptype), null));
            }
            fd.setArguments(params.toArray(new ParameterDefinition[0]));
        }
        if (req.has("callingConvention")
                && !req.get("callingConvention").isJsonNull()) {
            fd.setCallingConvention(RpcContext.reqStr(req, "callingConvention"));
        }
        if (req.has("varArgs") && !req.get("varArgs").isJsonNull()) {
            fd.setVarArgs(req.get("varArgs").getAsBoolean());
        }
        if (req.has("noReturn") && !req.get("noReturn").isJsonNull()) {
            fd.setNoReturn(req.get("noReturn").getAsBoolean());
        }
        return fd;
    }
}
