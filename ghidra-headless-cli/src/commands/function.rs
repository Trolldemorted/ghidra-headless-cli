//! Function lifecycle and signature commands (`ghidra.app.cmd.function`).

use clap::Subcommand;

use crate::client::Client;
use crate::commands::{decompile, disassemble, find, tag, variable};
use crate::common::{self, Source};
use crate::json::{Json, Req};

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum UpdateType {
    DynamicStorageFormalParams,
    DynamicStorageAllParams,
    CustomStorage,
}

impl UpdateType {
    fn wire(self) -> &'static str {
        match self {
            UpdateType::DynamicStorageFormalParams => "DYNAMIC_STORAGE_FORMAL_PARAMS",
            UpdateType::DynamicStorageAllParams => "DYNAMIC_STORAGE_ALL_PARAMS",
            UpdateType::CustomStorage => "CUSTOM_STORAGE",
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum Cmd {
    /// Create a function at an address
    ///
    /// The body is found by following the flow from the entry. If the entry
    /// is still undefined bytes it is disassembled first; defined data there
    /// is an error (clear it with `memory undefine`).
    ///
    /// Also repairs: on an existing function that has no instructions (the
    /// decompiler shows code but `function disassemble` shows none) it
    /// disassembles the entry and rebuilds the body, keeping name and
    /// signature.
    Create {
        /// Target file project path
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        /// Entry point address (hex)
        #[arg(long)]
        address: String,
        /// Function name [default: auto-named, e.g. FUN_<address>]
        #[arg(long)]
        name: Option<String>,
        /// Symbol source type [default: user-defined]
        #[arg(long, value_enum)]
        source: Option<Source>,
    },
    /// Create functions across an address set
    CreateMultiple {
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        /// Single entry point address (hex)
        #[arg(long)]
        address: Option<String>,
        /// Address range START[:END] (repeatable)
        #[arg(long)]
        address_set: Vec<String>,
        /// Symbol source type [default: user-defined]
        #[arg(long, value_enum)]
        source: Option<Source>,
    },
    /// Create a thunk function
    ///
    /// Recognised forms, both of which require --referenced-function-address
    /// (otherwise Ghidra auto-detects, and only for the bare-jump form):
    ///
    ///   jmp <target>                  — plain jump thunk
    ///   sub ecx, N; jmp <target>     — MSVC multiple-inheritance adjustor
    ///
    /// Those two are detected by walking forward from --address to the first
    /// jump terminator. For any other shape, pass --body to state the extent
    /// yourself — it is what the GUI takes from your Listing selection.
    /// The adjustor prefix is allowed through to the thunk's own signature
    /// (`stack purge: N` for a __thiscall thunk), so the decompiler sees the
    /// `this` adjustment. For the adjustment to render as `this = this - N`
    /// the function also needs a class association — see
    /// `function set-class-association`.
    CreateThunk {
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        #[arg(long)]
        address: String,
        /// Thunked function address [default: auto-detected]
        #[arg(long)]
        referenced_function_address: Option<String>,
        /// Thunk body as START[:END] [default: derived by walking to the jump]
        ///
        /// Half-open, like --address-set: `0x401000:0x401007` covers the
        /// seven bytes 0x401000..0x401006. Only needed for a thunk shape the
        /// automatic walk does not model; it overrides that walk.
        #[arg(long, value_name = "START[:END]")]
        body: Option<String>,
        /// When auto-detecting the thunked function, refuse code with side
        /// effects (e.g. a store to memory) that show it is not a pure thunk.
        /// Ghidra's own analysis checks this; here it is off unless given
        ///
        /// `--check-existing` is the old, misleading name of this flag and
        /// still works.
        #[arg(long = "check-side-effects", alias = "check-existing")]
        check_existing: bool,
    },
    /// Create an external function in a library
    CreateExternal {
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        /// External library name
        #[arg(long)]
        library: String,
        #[arg(long)]
        name: String,
        /// Memory address to bind [default: unbound]
        #[arg(long)]
        address: Option<String>,
        /// Symbol source type [default: user-defined]
        #[arg(long, value_enum)]
        source: Option<Source>,
    },
    /// Create a FunctionDefinition data type from a function
    CreateDefinition {
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        #[arg(long)]
        address: String,
    },
    /// Delete the function at an address (its instructions stay, and so
    /// does its name)
    ///
    /// Ghidra keeps a non-default name as a LABEL at the entry, in the
    /// namespace the function was in. `function create` WITHOUT `--name`
    /// turns that label back into the function, name and namespace; with
    /// `--name` the function is created in the global namespace beside it.
    /// The signature and variables are gone either way. To join a function
    /// that was cut in two, use `function merge`: it keeps them.
    Delete {
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        #[arg(long)]
        address: String,
    },
    /// Merge a function into the one whose code runs on into it
    ///
    /// For a procedure that Ghidra cut in two: a first part (often a few
    /// instructions) and a second function that starts where the first
    /// ends. The function at `--address` is deleted and the body of the
    /// function at `--into` is recomputed by following its jumps and
    /// fall-throughs, as `function create` does. The function at `--into`
    /// stays the same object: name, namespace, signature, variables and
    /// comments are kept.
    ///
    /// A jump from the first part to the second that analysis had marked as
    /// a tail call (flow override CALL_RETURN) is made a plain jump again.
    ///
    /// Fails, changing nothing, when the code of `--into` does not reach
    /// `--address`. What was stored on the deleted function (signature,
    /// variables) is discarded and listed; a non-default name stays as a
    /// label. Calls that target the old entry are counted: they are
    /// usually why the function was there, and a later auto-analysis may
    /// create it again.
    Merge {
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        /// Entry of the function to absorb (the later part); it is deleted
        #[arg(long)]
        address: String,
        /// Entry of the function to keep (the part that runs first)
        #[arg(long)]
        into: String,
    },
    /// Read back a function's stored signature (calling convention, return
    /// type, parameter list with names and types, stack purge, stack frame
    /// size). Sourced from the `Function` object directly — does NOT go
    /// through the decompiler, so it cannot return a stale decompile.
    /// Useful for confirming a decompile reflects your edits rather than
    /// a cached one.
    ///
    /// The text output is for reading: lines for unset properties are left
    /// out. Anything that parses the result should use `--json`.
    Show {
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        #[arg(long)]
        address: String,
        /// Print the structured response instead of text: `name`,
        /// `entryPoint`, `namespace`, `signature`, `callingConvention`,
        /// `returnType`, `stackPurge` (a byte count only when
        /// `stackPurgeKnown` is true), `stackFrameSize`, `hasVarArgs`,
        /// `noReturn`, `thunk`, and `parameters` (always a list; each with
        /// `ordinal`, `name`, `dataType`, `dataTypePath`, `storage`, `auto`)
        #[arg(long)]
        json: bool,
    },
    /// Rename the function at an address
    ///
    /// `--name` is a BARE LEAF only — it must not contain `::` or `/`.
    /// Passing a value like `Foo::Bar` is rejected with an error, because
    /// Ghidra's underlying rename silently mangles such inputs (doubles
    /// the leaf onto itself when the namespace prefix can't be resolved
    /// relative to the function's current namespace). To move a function
    /// into a different namespace, use `function set-namespace` instead.
    SetName {
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        #[arg(long)]
        address: String,
        /// Bare leaf name (no `::` or `/`)
        #[arg(long)]
        name: String,
        /// Symbol source type [default: user-defined]
        #[arg(long, value_enum)]
        source: Option<Source>,
    },
    /// Set a function's return data type
    SetReturnType {
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        #[arg(long)]
        address: String,
        /// Data type name, e.g. "int", "void *"
        #[arg(long)]
        data_type: String,
        /// Symbol source type [default: user-defined]
        #[arg(long, value_enum)]
        source: Option<Source>,
    },
    /// Apply a C-style signature to a function
    ApplySignature {
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        #[arg(long)]
        address: String,
        /// C signature, e.g. "int foo(char *s, int n)"
        ///
        /// Calling-convention keywords (`__thiscall`, `__stdcall`, `__cdecl`,
        /// `__fastcall`, `__vectorcall`) are NOT accepted here — the parser
        /// folds them into the return-type token and fails opaquely. Set the
        /// convention via `function update --calling-convention <cc>` instead.
        ///
        /// For `__thiscall` member functions: the signature MUST omit the
        /// implicit `this` parameter (it is carried in ECX/RCX, not on the
        /// stack). `this` is retyped at decompile time from the function's
        /// associated class's DTM struct — to set that, the function must be
        /// associated via `function set-class-association --class /<Class>`,
        /// which requires a class namespace (create one first with
        /// `namespace create-class --parent / --name <Class>` if it doesn't
        /// exist; a DTM struct of the same name is NOT sufficient). Neither
        /// `function update --parameter "this=..."` nor
        /// `function variable set-type --name this` will retype the
        /// auto-generated `this`.
        #[arg(long)]
        signature: String,
        /// Symbol source type [default: user-defined]
        #[arg(long, value_enum)]
        source: Option<Source>,
    },
    /// Apply function-definition data types to matching symbols in the set
    ApplyDataTypes {
        /// Target file project path
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        /// Single entry point address (hex)
        #[arg(long)]
        address: Option<String>,
        /// Address range START[:END] (repeatable)
        #[arg(long)]
        address_set: Vec<String>,
        /// Symbol source type [default: user-defined]
        #[arg(long, value_enum)]
        source: Option<Source>,
        /// Create bookmarks for applied types [default: true]
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        create_bookmarks: bool,
        /// Always replace existing signatures [default: false]
        #[arg(long)]
        always_replace: bool,
    },
    /// Capture function signatures in the set into the program's DTM
    CaptureDataTypes {
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        #[arg(long)]
        address: Option<String>,
        #[arg(long)]
        address_set: Vec<String>,
    },
    /// Update convention, return type and/or parameters
    ///
    /// A flag you leave out changes nothing, so you can edit one part of a
    /// signature without restating the rest. `--parameter` REPLACES the
    /// whole list, not appends to it — pass every parameter you want to
    /// keep, or use `--clear-parameters` to zero the list.
    ///
    /// Prints the resulting signature after the write, so the output is
    /// the read-back, not just an exit code. If the write reported success
    /// but did not land, a WARNING line precedes it and the printed
    /// signature shows what is actually stored; re-run the same command to
    /// apply it, or inspect with `function show`.
    Update {
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        #[arg(long)]
        address: String,
        /// Parameter storage handling [default: dynamic-storage-formal-params]
        #[arg(long, value_enum, default_value_t = UpdateType::DynamicStorageFormalParams)]
        update_type: UpdateType,
        /// Calling convention, e.g. "__stdcall" [default: unchanged]
        ///
        /// For `__thiscall` member functions: the function must be associated
        /// with a class via `function set-class-association --class /<Class>`
        /// for the decompiler to type the implicit `this` (it carries in
        /// ECX/RCX). The class must exist as a namespace — create one first
        /// with `namespace create-class --parent / --name <Class>` if it
        /// doesn't (a DTM struct of the same name is NOT sufficient).
        /// `--parameter "this=..."` will NOT retype the auto-generated `this`
        /// (its storage is locked); the type is derived from the class's
        /// DTM struct at decompile time. A `this=` entry whose type is not
        /// what ends up stored is reported in a WARNING that names the
        /// `set-class-association` command to run.
        #[arg(long)]
        calling_convention: Option<String>,
        /// Return data type name [default: unchanged]
        #[arg(long)]
        return_type: Option<String>,
        /// Stack purge: the number of argument bytes the function itself
        /// removes on return (x86 `RET n`), in bytes [default: unchanged]
        ///
        /// Nothing else in this command sets it, and it is not derived from
        /// the parameter list: `__cdecl` functions purge 0 whatever their
        /// parameters, `__stdcall` and `__thiscall` purge their stack
        /// arguments. If it is still unknown after the update, a WARNING
        /// says so and, on x86, quotes the function's `RET` instruction.
        #[arg(long, value_name = "BYTES")]
        stack_purge: Option<i64>,
        /// Parameter as [NAME=]DATATYPE (repeatable) — REPLACES the whole list
        #[arg(long)]
        parameter: Vec<String>,
        /// Clear all parameters [default: preserved]
        ///
        /// Omit --parameter to leave the parameter list exactly as stored;
        /// pass one or more --parameter to replace it wholesale; pass
        /// --clear-parameters to zero it. Conflicting with --parameter.
        #[arg(long, conflicts_with = "parameter")]
        clear_parameters: bool,
        /// Symbol source type [default: user-defined]
        #[arg(long, value_enum)]
        source: Option<Source>,
        /// Override conflicting storage [default: false]
        #[arg(long)]
        force: bool,
    },
    /// Toggle varargs on a function
    SetVarargs {
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        #[arg(long)]
        address: String,
        /// Whether the function has varargs. Pass `false` to clear varargs
        /// from an already-varargs function. [default: true, value: true|false]
        #[arg(long, value_name = "BOOL", default_value_t = true, action = clap::ArgAction::Set)]
        has_var_args: bool,
    },
    /// Set a function's stack purge size (also `function update
    /// --stack-purge`; `analysis purge` computes it from the code)
    SetPurge {
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        #[arg(long)]
        address: String,
        /// Purge size in bytes [default: 0]
        #[arg(long, default_value_t = 0i64)]
        purge: i64,
    },
    /// Set a function's repeatable comment
    ///
    /// Visible in `function disassemble` on every line that references this
    /// function, as `repeatable@<addr>: <text>` — so each call site carries
    /// the annotation. `function decompile` does not render it.
    ///
    /// This is the same storage and the same rendering as
    /// `comment repeatable set`; use whichever reads better.
    SetRepeatableComment {
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        #[arg(long)]
        address: String,
        #[arg(long)]
        comment: String,
    },
    /// Decompile a function to C
    Decompile(decompile::DecompileArgs),
    /// Disassemble a function to an instruction listing
    ///
    /// Each line is `<address>  <bytes>  <representation>`, followed by the
    /// listing's comment columns after a `;` — the same comments, in the same
    /// order, that the Ghidra GUI listing shows. Segments are ` | `-joined and
    /// self-labelled:
    ///
    ///   0010117d  e8c7ffffff  CALL add_one  ; repeatable@00101149: sets class ptr
    ///   0010117b  89c7        MOV EDI,EAX   ; pre: from caller | EOL note
    ///
    /// Labels: `pre:` / `post:` are that code unit's own PRE/POST comments;
    /// `plate:` its plate comment; `repeatable@<addr>:` the repeatable comment
    /// of a target this line references — so a repeatable comment on a function
    /// annotates each of its call sites; `auto:` Ghidra's generated reference
    /// preview. An unlabelled segment is the code unit's EOL comment.
    Disassemble(disassemble::DisassembleArgs),
    /// Search for functions by name, tag, or address
    Find(find::FindArgs),
    /// Function tag operations
    Tag {
        #[command(subcommand)]
        cmd: tag::Cmd,
    },
    /// Function variable operations
    Variable {
        #[command(subcommand)]
        cmd: variable::Cmd,
    },
    /// Associate a function with a class (the CLI equivalent of the GUI's
    /// "Edit → Set Class Association…")
    ///
    /// Associates the function with a class namespace. The decompiler then
    /// types the function's implicit `this` parameter (for `__thiscall` /
    /// MSVC member functions on x86) as a pointer to the DTM type whose
    /// name matches the class. The lookup is name-based: class and struct
    /// are coupled by NAME ONLY.
    ///
    /// IMPORTANT — auto-stub: This edit may auto-create a stub struct in
    /// the program's DTM named after the class (size 0/1, no fields).
    /// This is Ghidra's default behavior when no struct with the class's
    /// name exists — see FunctionDB.createClassStructIfNeeded(). The
    /// auto-stub is triggered by ANY edit to a function with a class
    /// association, not just this command (e.g. changing the calling
    /// convention to `__thiscall` on an already-associated function will
    /// also fire it).
    ///
    /// To prevent the auto-stub, create a struct with the class's name
    /// in the DTM before associating the function:
    ///   datatype create --kind struct --name <ClassName> ...
    ///
    /// To remove an auto-stub later:
    ///   datatype delete --name <ClassName>
    /// The class association itself is unaffected.
    SetClassAssociation {
        /// Target file project path (e.g. /<prog>.exe)
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        /// Function entry-point address (hex)
        #[arg(long)]
        address: String,
        /// Full path of the class namespace (e.g. "/Game/OpMarketTrade")
        #[arg(long)]
        class: String,
    },
    /// Move a function into a (possibly different) namespace and rename it
    ///
    /// Unlike `function set-name` (which only renames the leaf), this verb
    /// both changes the parent namespace and renames the leaf in one
    /// transaction. Use it when the desired fully-qualified name lives in a
    /// different namespace than the function's current one (e.g. promoting
    /// `GameScreen::Foo` to `Multiplayer::Foo`).
    ///
    /// Accepts plain namespaces AND classes. For the class-only variant
    /// with auto-stub semantics (where the decompiler types `this` as the
    /// class's struct), use `function set-class-association` instead.
    SetNamespace {
        /// Target file project path (e.g. /<prog>.exe)
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        /// Function entry-point address (hex)
        #[arg(long)]
        address: String,
        /// Slash-delimited namespace path (e.g. "/Game/MultiplayerScreen")
        /// [default: / (global namespace)]
        #[arg(long)]
        namespace: Option<String>,
        /// Bare leaf name (no `::` or `/`)
        #[arg(long)]
        name: String,
        /// Symbol source type [default: user-defined]
        #[arg(long, value_enum)]
        source: Option<Source>,
    },
}

pub fn run(cmd: Cmd, client: &Client) -> Result<(), ()> {
    match cmd {
        Cmd::Create {
            program,
            address,
            name,
            source,
        } => {
            let response = client.invoke(
                Req::new("CreateFunctionCmd")
                    .str("file", program)
                    .str("address", address)
                    .opt_str("name", name)
                    .opt_str("source", Source::opt(source))
                    .build(),
            )?;
            if let Some(n) = response.get("disassembled").and_then(Json::as_i64) {
                log::info!("entry was undefined: disassembled {} instruction(s)", n);
            }
            if let Some(n) = response.get("repairedBodyBytes").and_then(Json::as_i64) {
                log::info!(
                    "existing function had no instructions: body rebuilt, now {} byte(s)",
                    n
                );
            }
            log::info!("CreateFunctionCmd: success");
            Ok(())
        }
        Cmd::CreateMultiple {
            program,
            address,
            address_set,
            source,
        } => {
            common::require_address_or_set(&address, &address_set).map_err(common::log_arg_err)?;
            let set = common::address_set(&address_set).map_err(common::log_arg_err)?;
            client.run_simple(
                Req::new("CreateMultipleFunctionsCmd")
                    .str("file", program)
                    .opt_str("address", address)
                    .opt_json("addressSet", set)
                    .opt_str("source", Source::opt(source))
                    .build(),
            )
        }
        Cmd::CreateThunk {
            program,
            address,
            referenced_function_address,
            body,
            check_existing,
        } => {
            // Same START[:END] shape as --address-set, so the body goes over
            // the wire as `body: [{start, end?}]` and the server's existing
            // addressSet() parses it unchanged.
            // None -> empty slice -> address_set returns None -> key omitted,
            // so the server derives the body as before.
            let body_ranges: Vec<String> = body.into_iter().collect();
            let set = common::address_set(&body_ranges).map_err(common::log_arg_err)?;
            client.run_simple(
                Req::new("CreateThunkFunctionCmd")
                    .str("file", program)
                    .str("address", address)
                    .opt_str("referencedFunctionAddress", referenced_function_address)
                    .opt_json("body", set)
                    // Wire name is historical: Ghidra's parameter is
                    // `checkForSideEffects`.
                    .bool("checkExisting", check_existing)
                    .build(),
            )
        }
        Cmd::CreateExternal {
            program,
            library,
            name,
            address,
            source,
        } => client.run_simple(
            Req::new("CreateExternalFunctionCmd")
                .str("file", program)
                .str("library", library)
                .str("name", name)
                .opt_str("address", address)
                .opt_str("source", Source::opt(source))
                .build(),
        ),
        Cmd::CreateDefinition { program, address } => {
            // Server returns a ShowDataTypeHandler.ConfirmResponse
            // (path/kind/name/size/source/...) so operators can see the
            // resolved funcdef's project path — including the .conflict
            // suffix on repeated names, and the convention-preserving
            // output of CreateFunctionDefinitionFromSourceCmd. Print the
            // path (so the .conflict suffix is visible) plus the kind
            // confirmation. print_show lives in datatype.rs and is private;
            // this is the single funcdef-side printer — keep it small.
            let response = client.invoke(
                Req::new("CreateFunctionDefinitionCmd")
                    .str("file", program)
                    .str("address", address)
                    .build(),
            )?;
            let verb = response
                .get("verb")
                .and_then(Json::as_str)
                .unwrap_or("created");
            let path = response.get("path").and_then(Json::as_str).unwrap_or("?");
            let name = response.get("name").and_then(Json::as_str).unwrap_or("?");
            println!("{} {} ({})", verb, path, name);
            Ok(())
        }
        Cmd::Delete { program, address } => {
            let response = client.invoke(
                Req::new("DeleteFunctionCmd")
                    .str("file", program)
                    .str("address", &address)
                    .build(),
            )?;
            if let Some(label) = response.get("keptLabel").and_then(Json::as_str) {
                log::info!(
                    "the name stays at {} as the label {} (`function create` without --name takes it back; \
                     `memory delete-label` removes it)",
                    address,
                    label
                );
            }
            log::info!("DeleteFunctionCmd: success");
            Ok(())
        }
        Cmd::Merge {
            program,
            address,
            into,
        } => {
            let response = client.invoke(
                Req::new("MergeFunctions")
                    .str("file", program)
                    .str("address", address)
                    .str("into", into)
                    .build(),
            )?;
            let s = |k: &str| response.get(k).and_then(Json::as_str).unwrap_or("?");
            let n = |k: &str| response.get(k).and_then(Json::as_i64).unwrap_or(0);
            println!(
                "{} @ {}: absorbed {} @ {}",
                s("function"),
                s("entry"),
                s("merged"),
                s("mergedEntry")
            );
            println!(
                " body: {} -> {} byte(s), {}..{}",
                n("bodyBytesBefore"),
                n("bodyBytes"),
                s("bodyStart"),
                s("bodyEnd")
            );
            if let Some(jumps) = response.get("jumpsRestored").and_then(Json::as_array) {
                let at: Vec<&str> = jumps.iter().filter_map(Json::as_str).collect();
                println!(" tail call(s) made plain jumps again at: {}", at.join(", "));
            }
            if let Some(label) = response.get("keptLabel").and_then(Json::as_str) {
                println!(" label kept at {}: {}", s("mergedEntry"), label);
            }
            Ok(())
        }
        Cmd::Show {
            program,
            address,
            json,
        } => {
            let response = client.invoke(
                Req::new("ShowFunction")
                    .str("file", program)
                    .str("address", address)
                    .build(),
            )?;
            if json {
                println!("{}", response);
            } else {
                print_show_function(&response);
            }
            Ok(())
        }
        Cmd::SetName {
            program,
            address,
            name,
            source,
        } => client.run_simple(
            Req::new("SetFunctionNameCmd")
                .str("file", program)
                .str("address", address)
                .str("name", name)
                .opt_str("source", Source::opt(source))
                .build(),
        ),
        Cmd::ApplyDataTypes {
            program,
            address,
            address_set,
            source,
            create_bookmarks,
            always_replace,
        } => {
            common::require_address_or_set(&address, &address_set).map_err(common::log_arg_err)?;
            let set = common::address_set(&address_set).map_err(common::log_arg_err)?;
            client.run_simple(
                Req::new("ApplyFunctionDataTypesCmd")
                    .str("file", program)
                    .opt_str("address", address)
                    .opt_json("addressSet", set)
                    .opt_str("source", Source::opt(source))
                    .bool("createBookmarks", create_bookmarks)
                    .bool("alwaysReplace", always_replace)
                    .build(),
            )
        }
        Cmd::CaptureDataTypes {
            program,
            address,
            address_set,
        } => {
            common::require_address_or_set(&address, &address_set).map_err(common::log_arg_err)?;
            let set = common::address_set(&address_set).map_err(common::log_arg_err)?;
            client.run_simple(
                Req::new("CaptureFunctionDataTypesCmd")
                    .str("file", program)
                    .opt_str("address", address)
                    .opt_json("addressSet", set)
                    .build(),
            )
        }
        Cmd::SetReturnType {
            program,
            address,
            data_type,
            source,
        } => client.run_simple(
            Req::new("SetReturnDataTypeCmd")
                .str("file", program)
                .str("address", address)
                .str("dataType", data_type)
                .opt_str("source", Source::opt(source))
                .build(),
        ),
        Cmd::ApplySignature {
            program,
            address,
            signature,
            source,
        } => client.run_simple(
            Req::new("ApplyFunctionSignatureCmd")
                .str("file", program)
                .str("address", address)
                .str("signature", signature)
                .opt_str("source", Source::opt(source))
                .build(),
        ),
        Cmd::Update {
            program,
            address,
            update_type,
            calling_convention,
            return_type,
            stack_purge,
            parameter,
            clear_parameters,
            source,
            force,
        } => {
            // `parameters` is presence-sensitive on the wire: the key being
            // ABSENT means "leave the parameter list alone", while an empty
            // ARRAY means "replace with nothing". `opt_json` omits the key
            // when handed None, so the two cases need distinct paths —
            // collapsing them is what silently dropped parameters.
            let params = if clear_parameters {
                Some(Json::Arr(Vec::new()))
            } else {
                common::parameters(&parameter).map_err(common::log_arg_err)?
            };
            let response = client.invoke(
                Req::new("UpdateFunctionCommand")
                    .str("file", program)
                    .str("address", address)
                    .str("updateType", update_type.wire())
                    .opt_str("callingConvention", calling_convention)
                    .opt_str("returnType", return_type)
                    .opt_int("stackPurge", stack_purge)
                    .opt_json("parameters", params)
                    .opt_str("source", Source::opt(source))
                    .bool("force", force)
                    .build(),
            )?;
            // Surface the server's post-write verifier (#391). run_simple
            // discards the response, so before this the warning was
            // computed server-side and then thrown away unread.
            // (client.invoke has already logged the response's `warning`.)
            print_show_function(&response);
            Ok(())
        }
        Cmd::SetVarargs {
            program,
            address,
            has_var_args,
        } => client.run_simple(
            Req::new("SetFunctionVarArgsCommand")
                .str("file", program)
                .str("address", address)
                .bool("hasVarArgs", has_var_args)
                .build(),
        ),
        Cmd::SetPurge {
            program,
            address,
            purge,
        } => client.run_simple(
            Req::new("SetFunctionPurgeCommand")
                .str("file", program)
                .str("address", address)
                .int("purge", purge)
                .build(),
        ),
        Cmd::SetRepeatableComment {
            program,
            address,
            comment,
        } => client.run_simple(
            Req::new("SetFunctionRepeatableCommentCmd")
                .str("file", program)
                .str("address", address)
                .str("comment", comment)
                .build(),
        ),
        Cmd::Decompile(args) => decompile::run(args, client),
        Cmd::Disassemble(args) => disassemble::run(args, client),
        Cmd::Find(args) => find::run_find(args, client),
        Cmd::Tag { cmd } => tag::run(cmd, client),
        Cmd::Variable { cmd } => variable::run(cmd, client),
        Cmd::SetClassAssociation {
            program,
            address,
            class,
        } => absorbing(
            client,
            Req::new("FunctionSetClassAssociation")
                .str("file", program)
                .str("address", address)
                .str("class", class)
                .build(),
        ),
        Cmd::SetNamespace {
            program,
            address,
            namespace,
            name,
            source,
        } => absorbing(
            client,
            Req::new("FunctionSetNamespace")
                .str("file", program)
                .str("address", address)
                .opt_str("namespace", namespace)
                .str("name", name)
                .opt_str("source", Source::opt(source))
                .build(),
        ),
    }
}

/// Pretty-print a `ShowFunction` response. The server returns one
/// JSON object per function with these keys:
///
///   name (string)
///   entryPoint (string, e.g. "0x00402490")
///   callingConvention (string, e.g. "__cdecl" or "default")
///   returnType (string, type path)
///   stackPurge (int, bytes the callee pops)
///   stackFrameSize (int, current frame size)
///   parameters (array of {name, dataType, ordinal, storage})
///   hasVarArgs (bool)
///   noReturn (bool)
///   hasRepeatableComment (bool)
///
/// Format: header line (name @ entryPoint), then one line per signature
/// attribute. Parameters printed as a numbered table — ordinal-based, so
/// callers can match against the request they sent.
fn print_show_function(response: &Json) {
    let name = response.get("name").and_then(Json::as_str).unwrap_or("?");
    let entry = response
        .get("entryPoint")
        .and_then(Json::as_str)
        .unwrap_or("?");
    println!("function {} @ {}", name, entry);

    if let Some(cc) = response.get("callingConvention").and_then(Json::as_str) {
        println!("  calling convention: {}", cc);
    }
    if let Some(rt) = response.get("returnType").and_then(Json::as_str) {
        println!("  return type:        {}", rt);
    }
    // Ghidra stores "unknown" as a huge marker value; never print that as
    // if it were a byte count.
    if response.get("stackPurgeKnown").and_then(Json::as_bool) == Some(false) {
        println!("  stack purge:        unknown");
    } else if let Some(p) = response.get("stackPurge").and_then(Json::as_i64) {
        println!("  stack purge:        {}", p);
    }
    if let Some(s) = response.get("stackFrameSize").and_then(Json::as_f64) {
        println!("  stack frame size:   {}", s as i64);
    }
    if let Some(b) = response.get("hasVarArgs").and_then(Json::as_bool)
        && b
    {
        println!("  var-args:           yes");
    }
    if let Some(b) = response.get("noReturn").and_then(Json::as_bool)
        && b
    {
        println!("  no-return:          yes");
    }
    // Presence, not the text: the decompiler render does not include plate
    // or repeatable comments, so this line is the only way to tell a
    // `function set-repeatable-comment` that reported success actually
    // stored something. Read the text with `comment repeatable get`.
    if let Some(b) = response.get("hasRepeatableComment").and_then(Json::as_bool)
        && b
    {
        println!("  repeatable comment: set (read with `comment repeatable get`)");
    }
    if let Some(params) = response.get("parameters").and_then(Json::as_array) {
        if params.is_empty() {
            println!("  parameters:         (none)");
        } else {
            println!("  parameters:");
            for p in params {
                let ord = p.get("ordinal").and_then(Json::as_i64).unwrap_or(-1);
                let pname = p.get("name").and_then(Json::as_str).unwrap_or("?");
                let ptype = p.get("dataType").and_then(Json::as_str).unwrap_or("?");
                let storage = p.get("storage").and_then(Json::as_str).unwrap_or("?");
                println!("    [{}] {} : {}  ({})", ord, pname, ptype, storage);
            }
        }
    }
}

/// Run a namespace move and say when it replaced a label that held the
/// function's new name already (what a deleted function leaves behind).
fn absorbing(client: &Client, request: Json) -> Result<(), ()> {
    let name = request
        .get("procedure")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    let response = client.invoke(request)?;
    if let Some(label) = response.get("absorbedLabel").and_then(Json::as_str) {
        log::info!(
            "the label {} at this address was replaced by the function",
            label
        );
    }
    log::info!("{}: success", name);
    Ok(())
}
