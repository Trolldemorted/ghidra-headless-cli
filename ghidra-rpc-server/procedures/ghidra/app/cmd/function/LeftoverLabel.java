package procedures.ghidra.app.cmd.function;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;

/**
 * The label a deleted function leaves behind.
 *
 * <p>Ghidra's policy ({@code FunctionSymbol.delete}) is that deleting a
 * function does not lose its name: a function with a non-default name is
 * replaced by a label of the same name in the same namespace. Creating a
 * function there again WITHOUT a name turns that label back into the function
 * symbol (name and namespace). Creating it WITH a name does not, unless the
 * label is in the global namespace: the function becomes a second, global
 * symbol and the label stays. Moving the function into the label's namespace
 * then fails in {@code SymbolManager.checkDuplicateSymbolName} with "A symbol
 * named X already exists at this address!".
 */
final class LeftoverLabel {
    private LeftoverLabel() { }

    /** The plain label called {@code name} in {@code ns} at {@code at}, or null. */
    static Symbol find(Program program, Address at, Namespace ns, String name) {
        Symbol s = program.getSymbolTable().getSymbol(name, at, ns);
        return s != null && s.getSymbolType() == SymbolType.LABEL ? s : null;
    }

    /**
     * Before {@code f} is moved to {@code ns} as {@code name}: delete a plain
     * label that already holds exactly that name, namespace and address. The
     * function symbol takes its place, so nothing is lost. Call inside a write.
     *
     * @return the label's qualified name when one was removed, else null
     */
    static String absorb(Function f, Namespace ns, String name) {
        Symbol label = find(f.getProgram(), f.getEntryPoint(), ns, name);
        if (label == null) {
            return null;
        }
        String was = label.getName(true);
        return label.delete() ? was : null;
    }

    /** What {@code function delete} will leave at the entry of {@code f}, or null. */
    static String leftBy(Function f) {
        return f.getSymbol().getSource() == SourceType.DEFAULT ? null : f.getName(true);
    }
}
