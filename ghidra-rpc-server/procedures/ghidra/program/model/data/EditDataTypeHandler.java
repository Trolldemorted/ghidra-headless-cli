package procedures.ghidra.program.model.data;

import java.util.ArrayList;
import java.util.List;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.listing.Data;

import procedures.RpcContext;
import procedures.RpcProcedure;
import procedures.RpcResponse;

/**
 * Procedure EditDataType: apply a batch of edits to a single data type.
 *
 * All ops run in one transaction; if any op fails the entire batch rolls back.
 *
 * <p>{@code definition} (a C snippet) is the most powerful op: it parses a
 * new type and {@link DataTypeConflictHandler#REPLACE_HANDLER replaces} the
 * existing type in place. References in function signatures, applied data,
 * and other types are preserved (REPLACE is in-place, not delete+create).
 * The snippet's name is auto-set to the target's path so anonymous snippets
 * round-trip. {@code rename} and {@code move} can still be applied alongside
 * {@code definition} — they happen before the body is replaced.
 */
public final class EditDataTypeHandler implements RpcProcedure {

    @Override
    public RpcResponse execute(JsonObject req, RpcContext ctx) throws Exception {
        DataType target = DataTypeOps.requireDataTypeByPath(ctx, RpcContext.reqStr(req, "path"));
        EmbeddedTypes before = EmbeddedTypes.of(target);
        Annotations prose = Annotations.of(target);
        List<String> reused = new ArrayList<>();
        RpcResponse resp = EmbeddedTypes.warn(edit(req, ctx, target, reused), before, target);
        if (resp instanceof ShowDataTypeHandler.ConfirmResponse confirm && !reused.isEmpty()) {
            confirm.reusedTypes = reused;
        }
        boolean ownDescription = req.has("description") && !req.get("description").isJsonNull();
        if (ownDescription && resp != null && resp.success && !target.isDeleted()
                && target instanceof Composite) {
            // The description is set before the body is replaced, and a
            // parsed C definition replaces it with nothing: set it again.
            String wanted = req.get("description").getAsString();
            if (!wanted.equals(target.getDescription())) {
                ctx.runWrite("EditDataType", () -> target.setDescription(wanted));
            }
        }
        return Annotations.apply(resp, prose, target, !ownDescription, ctx);
    }

    private RpcResponse edit(JsonObject req, RpcContext ctx, DataType target, List<String> reused)
            throws Exception {
        if (DataTypeOps.isBuiltIn(ctx, target)) {
            return RpcResponse.error("Cannot edit built-in type '" + target.getName() + "'.");
        }

        String defn = RpcContext.optStr(req, "definition");
        if (defn != null && !defn.isEmpty()) {
            // Refuse redundant/conflicting flag combinations outright rather
            // than silently dropping one. The CLI rejects the same combos
            // client-side, but the server must enforce too — the policy is
            // "garbage in, refused out", never "garbage in, half-applied".
            if (req.has("replaceFields") && req.get("replaceFields").getAsBoolean()) {
                return RpcResponse.error(
                    "'replaceFields' cannot be combined with 'definition': "
                    + "the --definition path replaces the whole body, so the "
                    + "explicit clear-and-rebuild is redundant. Drop "
                    + "'replaceFields' when using 'definition'."
                );
            }
            if (req.has("addFields")) {
                return RpcResponse.error(
                    "'addFields' cannot be combined with 'definition': "
                    + "the parsed snippet's fields are the new field list. "
                    + "Drop 'addFields' when using 'definition'."
                );
            }
            // Parse the snippet directly into the program DTM. CParser
            // requires a named snippet; the parsed type's name must equal
            // the target's so REPLACE_HANDLER can swap it in place.
            //
            // `replaceFields` is silently ignored on this path. The
            // `--definition` path replaces the whole body — the parsed
            // snippet's fields ARE the new field list — so the explicit
            // delete-all would be redundant AND, worse, was the source of a
            // silent-data-loss bug: `doEdits` ran `replaceFields` first,
            // clearing the existing struct of all components, and the
            // subsequent `addDataType(parsed, REPLACE_HANDLER)` is a no-op
            // because CParser already registered `parsed` in the DTM with
            // REPLACE semantics. The result was a 0-field struct reported
            // as success. The CLI rejects the combination up front; this
            // is defense-in-depth for any other client.
            DataType parsed;
            try {
                parsed = CDefinitionParser.parse(defn,
                    ctx.program().getDataTypeManager(), target, reused);
            } catch (IllegalArgumentException e) {
                return RpcResponse.error(e.getMessage());
            }
            if (!sameKind(target, parsed)) {
                return RpcResponse.error("C snippet kind '" + kindName(parsed)
                    + "' does not match target '" + target.getName() + "'.");
            }
            if (!parsed.getName().equals(target.getName())) {
                return RpcResponse.error("C snippet name '" + parsed.getName()
                    + "' does not match target '" + target.getName()
                    + "'. The snippet must declare the target's name "
                    + "(e.g. `struct " + target.getName() + " { ... };`).");
            }
            // Run rename/move/description first; the parsed snippet's
            // body replaces the target's body wholesale below.
            DataType[] edited = {null};
            ctx.runWrite("EditDataType", () -> {
                doEdits(req, target, ctx);              // rename, move first
                DataTypeManager dtm = ctx.program().getDataTypeManager();
                if (parsed != target) {
                    if (dtm.contains(parsed)) {
                        // CParser returned some OTHER live type (the snippet
                        // only names it); re-keying it would move that type.
                        throw new IllegalArgumentException("The C snippet resolves to the "
                            + "existing type '" + parsed.getPathName() + "' rather than "
                            + "defining '" + target.getName() + "'.");
                    }
                    // CParser builds the type in the ROOT category under the
                    // snippet's name. REPLACE_HANDLER matches by category+name,
                    // so without re-keying, a target in /Cat (or one just
                    // renamed by doEdits) was left untouched while a stray
                    // /Name was created or overwritten in root.
                    parsed.setNameAndCategory(target.getCategoryPath(), target.getName());
                }
                edited[0] = dtm.addDataType(parsed, DataTypeConflictHandler.REPLACE_HANDLER);
            });
            if (edited[0] == null) {
                return RpcResponse.error("Edit failed for '" + target.getName() + "'.");
            }
            // Report the instance that now lives at the path: a kind change
            // (struct <-> union) replaces the object and deletes the old one.
            return appliedWarning(
                new ShowDataTypeHandler.ConfirmResponse(
                    ctx.program().getDataTypeManager(), edited[0], "edited").withAutoNamed(edited[0]),
                edited[0], ctx);
        }

        // Explicit-JSON path: rename / move / replaceFields / addFields / addEntries.
        boolean[] touched = {false};
        String oldName = target.getName();
        ctx.runWrite("EditDataType", () -> {
            doEdits(req, target, ctx);
            touched[0] = true;
        });
        if (!touched[0]) return RpcResponse.error("Edit failed for '" + target.getName() + "'.");
        RpcResponse resp = appliedWarning(
            new ShowDataTypeHandler.ConfirmResponse(
                ctx.program().getDataTypeManager(), target, "edited"),
            target, ctx);
        return namesakeWarning(resp, oldName, target, ctx);
    }

    /**
     * After a rename, say so if other types still carry the old name. A
     * rename is in place and takes every reference to THIS type along, but a
     * same-named type in another category is a different type: it keeps its
     * name and its own references, which reads as "the rename did nothing".
     */
    private static RpcResponse namesakeWarning(RpcResponse resp, String oldName, DataType dt,
            RpcContext ctx) {
        if (oldName.equals(dt.getName())) {
            return resp;
        }
        List<DataType> left = DataTypeOps.programTypesNamed(ctx.program().getDataTypeManager(), oldName);
        if (left.isEmpty()) {
            return resp;
        }
        String note = "Renamed " + DataTypeOps.pathOf(dt) + " only. " + left.size()
            + " other type(s) are still named '" + oldName + "': " + DataTypeOps.joinPaths(left)
            + ". They are separate types with their own references; anything that still shows '"
            + oldName + "' points at one of them.";
        resp.warning = resp.warning == null ? note : note + " " + resp.warning;
        return resp;
    }

    /**
     * Name the addresses where {@code dt} is applied to memory, so a caller
     * that verifies with the LISTING (not `datatype show`) knows to re-check
     * them.
     *
     * <p>A `Data` instance normally follows the DTM automatically, but only
     * while the new layout fits the space the instance occupies. Verified
     * 2026-10-03 on an applied struct: reshaping it to a different layout of
     * the SAME size updated the listing in place; growing it 12 -> 16 bytes,
     * where 16 still fit, also updated in place; growing it past the space
     * the instance occupies put the instance in an ERROR state, the listing
     * reporting "Data type ... is too big for available space". The old
     * field names are not silently retained in any of these.
     *
     * <p>The warning exists because `datatype show` reads the DTM and is
     * therefore NOT a sufficient read-back: it reports the new definition
     * in every case above, including the one where the listing is in error.
     */
    private static RpcResponse appliedWarning(RpcResponse resp, DataType dt, RpcContext ctx) {
        if (!(dt instanceof Composite) && !(dt instanceof Enum)
            && !(dt instanceof FunctionDefinition)) {
            return resp;
        }
        DataTypeManager dtm = ctx.program().getDataTypeManager();
        List<String> applied = new ArrayList<>();
        for (Data d : ctx.program().getListing().getDefinedData(true)) {
            // Resolve through the DTM so a cloned instance still matches.
            if (dtm.getDataType(d.getDataType().getDataTypePath()) == dt) {
                applied.add(d.getMinAddress().toString());
            }
            if (applied.size() >= 20) break;
        }
        if (applied.isEmpty()) return resp;
        Address first = null;
        resp.warning = "Edited type '" + dt.getName() + "' is applied at "
            + applied.size() + " address(es) in memory: " + String.join(", ", applied)
            + (applied.size() >= 20 ? ", ..." : "")
            + ". Instances normally follow the DTM automatically, but a layout "
            + "change that no longer fits the space the instance occupies leaves "
            + "it in an error state (the listing reports \"Data type ... is too "
            + "big for available space\") while `datatype show` still reports the "
            + "new definition. Verify with "
            + "`listing --address <addr>` and re-apply with `memory apply-type "
            + "--type " + dt.getPathName() + " --force` if it disagrees.";
        return resp;
    }

    private static boolean sameKind(DataType a, DataType b) {
        if (a instanceof Composite) return b instanceof Composite;
        if (a instanceof Enum) return b instanceof Enum;
        if (a instanceof TypeDef) return b instanceof TypeDef;
        if (a instanceof FunctionDefinition) return b instanceof FunctionDefinition;
        return a.getClass().equals(b.getClass());
    }

    private static String kindName(DataType dt) {
        if (dt instanceof Composite) {
            return dt instanceof ghidra.program.model.data.Union ? "union" : "struct";
        }
        if (dt instanceof Enum) return "enum";
        if (dt instanceof TypeDef) return "typedef";
        if (dt instanceof FunctionDefinition) return "functiondef";
        return dt.getClass().getSimpleName();
    }

    private void doEdits(JsonObject req, DataType dt, RpcContext ctx) throws Exception {
        if (req.has("rename") && !req.get("rename").isJsonNull()) {
            String newName = req.get("rename").getAsString();
            if (newName.isEmpty()) throw new IllegalArgumentException("'rename' must be non-empty.");
            DataTypeOps.requireSlashFreeName(newName);
            dt.setName(newName);
        }
        if (req.has("move") && !req.get("move").isJsonNull()) {
            String newCat = req.get("move").getAsString();
            DataTypeOps.requireCategory(ctx, newCat);
            dt.setCategoryPath(DataTypeOps.normalizePath(newCat));
        }
        if (req.has("description") && !req.get("description").isJsonNull()) {
            String desc = req.get("description").getAsString();
            // TypedefDataType in Ghidra 12.x does NOT override
            // setDescription; the inherited default is a silent no-op
            // (verified via javap + end-to-end test on Ghidra 12.1.2).
            // That would make the call "succeed" without persisting the
            // description, which is worse than a thrown exception — the
            // user would not know their annotation was lost. Detect
            // typedefs up front and surface a clear error pointing at the
            // underlying type.
            if (dt instanceof TypeDef) {
                throw new IllegalArgumentException(
                    "Cannot set description on typedef '/" + dt.getName()
                    + "' — Ghidra's TypedefDataType does not persist per-typedef descriptions. "
                    + "Set the description on the underlying type instead "
                    + "(use `datatype show --path /X` to discover the path).");
            }
            try {
                dt.setDescription(desc);
            } catch (UnsupportedOperationException e) {
                // Defensive: any future Ghidra version that DOES throw
                // here will still get a clear error rather than a 500.
                throw new IllegalArgumentException(
                    "Cannot set description on '/" + dt.getName()
                    + "': " + e.getMessage()
                    + ". Set the description on the underlying type instead.");
            }
        }
        if (dt instanceof Composite) {
            Composite c = (Composite) dt;
            if (req.has("replaceFields") && req.get("replaceFields").getAsBoolean()) {
                for (int i = c.getNumComponents() - 1; i >= 0; i--) c.delete(i);
            }
            if (req.has("addFields") && req.get("addFields").isJsonArray()) {
                JsonArray arr = req.getAsJsonArray("addFields");
                for (DataTypeOps.FieldPair fp : DataTypeOps.fieldList(arr)) {
                    c.add(ctx.requireDataType(fp.type), fp.name, fp.comment);
                }
            }
        } else if (dt instanceof Enum) {
            if (req.has("addEntries") && req.get("addEntries").isJsonArray()) {
                for (DataTypeOps.EnumEntry ee : DataTypeOps.enumEntries(req.getAsJsonArray("addEntries"))) {
                    ((Enum) dt).add(ee.name, ee.value, ee.comment);
                }
            }
        } else if (dt instanceof TypeDef) {
            if (req.has("base") && !req.get("base").isJsonNull()) {
                throw new IllegalArgumentException(
                    "Typedef 'base' change requires delete + recreate; not yet supported.");
            }
        } else if (dt instanceof FunctionDefinition) {
            applyFunctionDefinitionEdits(req, (FunctionDefinition) dt, ctx);
        }
    }

    /**
     * Mutate a {@link FunctionDefinition} in place. Every field is
     * presence-sensitive: omitting a key leaves the corresponding state
     * untouched. Use {@code parameters: []} (empty array, key present) to
     * CLEAR the argument list — distinct from omitting the key.
     *
     * <p>All setters run inside the dispatcher-owned transaction (the
     * {@code runWrite} wrapper at the top of {@link #execute}), so any
     * throw — including {@link ghidra.util.exception.InvalidInputException}
     * from {@code setCallingConvention} for a name the program's
     * {@code CompilerSpec} doesn't recognize — rolls back every prior
     * setter in the same request. Callers see {@code success:false} with
     * the underlying Ghidra message.
     *
     * <p>The C {@code definition} snippet path at the top of
     * {@link #execute} does NOT route through this branch: funcdef snippets
     * would need a separate parser path that bypasses
     * {@link RpcContext#parseSignature}'s convention-keyword rejection
     * (see memory
     * {@code apply_signature_convention_keyword_fix.md}). Deferred.
     */
    private void applyFunctionDefinitionEdits(JsonObject req,
            FunctionDefinition fd, RpcContext ctx) throws Exception {
        if (req.has("returnType") && !req.get("returnType").isJsonNull()) {
            fd.setReturnType(ctx.requireDataType(
                RpcContext.reqStr(req, "returnType")));
        }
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
                String name = (p.has("name") && !p.get("name").isJsonNull())
                    ? p.get("name").getAsString()
                    : "";
                String type = RpcContext.reqStr(p, "type");
                params.add(new ParameterDefinitionImpl(
                    name, ctx.requireDataType(type), null));
            }
            // Empty array clears the argument list. Distinct from "field
            // omitted" because the key is present and an empty list.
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
    }
}
