//! `memory` subcommand: static-memory labels (create / rename / delete /
//! set-primary / list / lookup / get), raw byte reads, applying a data
//! type at an address, and undefine (clearing the listing at an
//! address) and disassemble (turning undefined bytes into instructions).
//! Wires to 11 separate RPC procedures — one per verb.

use clap::{Args, Subcommand};

use crate::client::Client;
use crate::common::{self, Source};
use crate::json::{Json, Req};

#[derive(Subcommand, Debug)]
pub enum Cmd {
    /// Create a data label at an address
    CreateLabel(CreateLabelArgs),
    /// Rename a label (exact name; --address disambiguates)
    RenameLabel(RenameLabelArgs),
    /// Delete a label (exact name; --address disambiguates)
    DeleteLabel(DeleteLabelArgs),
    /// Promote a label to the primary slot at its address
    SetPrimary(SetPrimaryArgs),
    /// List all data labels (substring match)
    ListLabel(ListLabelArgs),
    /// List defined data items, optionally only those of one data type
    ///
    /// Answers "where is this type applied?" from the listing, which is the
    /// only authority: one data item has exactly one type. One row per item:
    /// address, type path, length in bytes, label (if any).
    ///
    /// With `--type`, an item matches when its type is that type (`direct`),
    /// a typedef of it (`typedef`) or an array of it (`array`, one row with
    /// the element count). Pointers to the type do not match; ask for them
    /// with `--type "X *"`. `--nested` also reports fields and array elements
    /// of that type inside other data items (`nested`), with the containing
    /// item's address and the component path.
    ///
    /// Unlike `list-label`, this does not depend on labels or references: an
    /// item nobody labelled or referenced is listed too.
    ListData(ListDataArgs),
    /// Look up symbols by name (substring/regex/case; --address narrows).
    /// Auto-generated DAT_<addr> labels match on the exact name only —
    /// substring queries like `DAT_006c` may miss `DAT_006cbb30`. Use
    /// `get-label --address` to resolve the exact name first.
    LookupLabel(LookupLabelArgs),
    /// Get the primary label (and all secondary labels) at an address
    GetLabel(GetLabelArgs),
    /// Read bytes starting at an address
    ReadBytes(ReadBytesArgs),
    /// Apply a data type at an address (or address range)
    ///
    /// Lays a data type at a single address or across one or more ranges; the
    /// only `memory` verb that consumes a type definition. Was previously
    /// `datatype apply` — moved because it operates on program memory (clears
    /// the existing code unit, then `Listing.createData`) rather than on the
    /// DTM.
    ///
    /// Range semantics (single-application): each `--address-set START[:END]`
    /// lays the type ONCE at `START`, consuming `dt.getLength()` bytes (or
    /// `--length` for Dynamic types). The `END` is an upper bound. If the
    /// type is shorter than the range, the response carries a `warnings`
    /// array (logged on stderr) listing the uncovered bytes. If the type is
    /// longer than the range, the whole call is rejected before mutation
    /// runs. This matches the GUI's press-D-and-type behavior. To fill a
    /// region with copies of the type, pass multiple `--address-set` entries
    /// stepped by the type's length.
    ///
    /// `--force` opts in to clearing bytes inside the type's consumed range
    /// (raw bytes preserved, listing entries erased) and retrying when the new
    /// type would collide with already-defined code units. Without it, a
    /// collision returns a clear error pointing at `memory undefine`.
    ApplyType(ApplyTypeArgs),
    /// Remove the Data/Instruction listing entries at an address (or range);
    /// bytes are preserved. Inverse of `apply-type`. Useful for undoing an
    /// apply, fixing accidental overlaps, or stripping disassembled
    /// instructions.
    Undefine(UndefineArgs),
    /// Disassemble undefined bytes into instructions (the GUI's "D").
    /// Inverse of `undefine` for code.
    ///
    /// `--address` starts at one address and follows the flow from there.
    /// `--address-set` starts at every still-undefined address of the ranges,
    /// in order, so a range is decoded even where nothing jumps into it.
    /// Bytes that already are instructions or defined data are left alone.
    ///
    /// This only decodes. It does not run analysis and creates no functions:
    /// follow up with `function create`. (`function create` disassembles by
    /// itself when its entry is undefined, so this verb is for ranges and for
    /// code that should not become a function.)
    Disassemble(DisassembleArgs),
}

#[derive(Args, Debug)]
pub struct CreateLabelArgs {
    /// Target file project path
    #[arg(long = "file", value_name = "FILE")]
    pub program: String,
    /// Address to label (e.g. 0x401000)
    #[arg(long)]
    pub address: String,
    /// Label name (bare; `A::b` is not split into a namespace)
    #[arg(long)]
    pub name: String,
    /// Class or namespace to create the label in, as a slash path
    /// (e.g. /Game/Player). It must already exist [default: global]
    #[arg(long, value_name = "PATH")]
    pub namespace: Option<String>,
    /// Symbol source type [default: user-defined]
    #[arg(long, value_enum)]
    pub source: Option<Source>,
}

#[derive(Args, Debug)]
pub struct RenameLabelArgs {
    /// Target file project path
    #[arg(long = "file", value_name = "FILE")]
    pub program: String,
    /// Current label name (exact match)
    #[arg(long)]
    pub query: String,
    /// Disambiguate when multiple symbols share the name
    #[arg(long)]
    pub address: Option<String>,
    /// New label name (named `--name` to match `create-label --name`)
    #[arg(long, value_name = "NEW_NAME")]
    pub name: String,
    /// Symbol source type for the rename [default: user-defined]
    #[arg(long, value_enum)]
    pub source: Option<Source>,
}

#[derive(Args, Debug)]
pub struct DeleteLabelArgs {
    #[arg(long = "file", value_name = "FILE")]
    pub program: String,
    /// Label name to delete (exact match)
    #[arg(long)]
    pub query: String,
    /// Disambiguate when multiple symbols share the name
    #[arg(long)]
    pub address: Option<String>,
}

#[derive(Args, Debug)]
pub struct SetPrimaryArgs {
    #[arg(long = "file", value_name = "FILE")]
    pub program: String,
    /// Label name to promote (exact match)
    #[arg(long)]
    pub query: String,
    /// Address the label lives at
    #[arg(long)]
    pub address: String,
}

#[derive(Args, Debug)]
pub struct ListLabelArgs {
    #[arg(long = "file", value_name = "FILE")]
    pub program: String,
    /// Substring to match (case-sensitive unless --ignore-case) [default: empty = all]
    #[arg(long)]
    pub query: Option<String>,
    /// Treat --query as a regex [default: false]
    #[arg(long)]
    pub regex: bool,
    /// Case-insensitive name match [default: false]
    #[arg(long)]
    pub ignore_case: bool,
    /// Cap the number of results [default: 0 = unlimited]
    #[arg(long, default_value_t = 0i64)]
    pub limit: i64,
    /// Also list auto-generated labels [default: false]. An address that is
    /// referenced but has no label of its own shows a computed name in the
    /// listing and in `get-label`: DAT_<addr>, LAB_<addr>, s_<text>_<addr>,
    /// or <type name>_<addr> for defined data. Those are not stored labels
    /// and are left out unless this is given. There can be very many.
    #[arg(long)]
    pub dynamic: bool,
}

#[derive(Args, Debug)]
pub struct ListDataArgs {
    #[arg(long = "file", value_name = "FILE")]
    pub program: String,
    /// Only items of this data type: a name, or a path when it starts with
    /// `/` (`/Cat/X`); a name that exists in several categories is an error
    /// [default: every defined data item]
    #[arg(long = "type", value_name = "TYPE")]
    pub type_name: Option<String>,
    /// Also search inside structures, unions and arrays of other types
    /// [default: false]
    #[arg(long, requires = "type_name")]
    pub nested: bool,
    /// Restrict to address range(s), each START[:END] (END exclusive);
    /// repeatable [default: the whole program]
    #[arg(long = "address-set", value_name = "START[:END]")]
    pub address_set: Vec<String>,
    /// Cap the number of results [default: 0 = unlimited]
    #[arg(long, default_value_t = 0i64)]
    pub limit: i64,
    /// Print the structured response instead of rows
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct LookupLabelArgs {
    #[arg(long = "file", value_name = "FILE")]
    pub program: String,
    /// Name to search for (substring by default; for DAT_<addr> use the
    /// exact name returned by `get-label --address`)
    #[arg(long)]
    pub query: String,
    /// Treat --query as a regex [default: false]
    #[arg(long)]
    pub regex: bool,
    /// Case-insensitive name match [default: false]
    #[arg(long)]
    pub ignore_case: bool,
    /// Restrict the search to one address
    #[arg(long)]
    pub address: Option<String>,
}

#[derive(Args, Debug)]
pub struct GetLabelArgs {
    #[arg(long = "file", value_name = "FILE")]
    pub program: String,
    /// Address to inspect
    #[arg(long)]
    pub address: String,
}

#[derive(Args, Debug)]
pub struct ReadBytesArgs {
    #[arg(long = "file", value_name = "FILE")]
    pub program: String,
    /// Start address
    #[arg(long)]
    pub address: String,
    /// Number of bytes to read. Accepts decimal (`16`) or hex with `0x`
    /// prefix (`0xe8`).
    #[arg(long, default_value = "16")]
    pub length: String,
    /// Output format: hex | dump [default: hex]
    #[arg(long, value_name = "FMT", default_value = "hex")]
    pub format: String,
}

/// Args for `memory apply-type`. See the `ApplyType` variant in the `memory`
/// subcommand list for the full description — clap renders the VARIANT's doc
/// for a newtype variant, so prose kept only here never reaches `--help`.
#[derive(Args, Debug)]
pub struct ApplyTypeArgs {
    /// Target file project path
    #[arg(long = "file", value_name = "FILE")]
    pub program: String,
    /// Data type to apply (C-syntax expression like "int" or "byte[16]", or
    /// a full path like "/Cat/Type" or "/<archive>/Cat/Type" — same identifiers
    /// accepted by `datatype show --path`). When the leaf name exists in 2+
    /// categories, the server returns an `ambiguous "X": /A/X, /B/X, ...`
    /// error; re-run with one of the listed full paths to disambiguate.
    #[arg(long = "type")]
    pub type_name: String,
    /// Single address to apply at (hex)
    #[arg(long, conflicts_with = "address_set")]
    pub address: Option<String>,
    /// Address range as START[:END] (repeatable). Each range lays the type
    /// ONCE at START, consuming dt.getLength() bytes; END is an upper bound.
    /// --address is ignored when any --address-set is given.
    #[arg(long = "address-set", value_name = "START[:END]")]
    pub address_set: Vec<String>,
    /// Byte length to consume at a single address. Only honored for Dynamic
    /// types (typedefs, strings, FactoryDataType); a mismatch against a
    /// fixed-length type (int, char, struct, ...) is rejected. [default: type's length]
    #[arg(long)]
    pub length: Option<i64>,
    /// Clear conflicting code units inside the type's consumed range and
    /// retry the create. Raw bytes are preserved; listing entries inside
    /// the range are erased. [default: false]
    #[arg(long)]
    pub force: bool,
}

/// Args for `memory undefine`. Clears listing entries (Data / Instruction
/// definitions) at one address or one-or-more ranges; the underlying
/// bytes are preserved. This is the inverse of `apply-type` and mirrors
/// the GUI's "Clear Code Bytes" action.
#[derive(Args, Debug)]
pub struct UndefineArgs {
    /// Target file project path
    #[arg(long = "file", value_name = "FILE")]
    pub program: String,
    /// Single address to clear (hex). Clears the code unit at this address
    /// (and, per Ghidra semantics, the containing unit's min address if
    /// the address is in the middle of a multi-byte definition).
    #[arg(long, conflicts_with = "address_set")]
    pub address: Option<String>,
    /// Address range as START[:END] (repeatable). Clears everything in
    /// `[START, END)` — END is EXCLUSIVE, like every other --address-set.
    /// Cannot be combined with --address.
    #[arg(long = "address-set", value_name = "START[:END]")]
    pub address_set: Vec<String>,
    /// Also clear processor-context register values (e.g. ARM Thumb mode)
    /// over the range [default: false]. Note: Ghidra removes references FROM
    /// the cleared range in either case, and keeps comments in either case.
    #[arg(long)]
    pub clear_context: bool,
}

/// Args for `memory disassemble`.
#[derive(Args, Debug)]
pub struct DisassembleArgs {
    /// Target file project path
    #[arg(long = "file", value_name = "FILE")]
    pub program: String,
    /// Address to start at (hex). Fails unless an instruction results there.
    #[arg(long, conflicts_with = "address_set")]
    pub address: Option<String>,
    /// Address range as START[:END] (repeatable); END is EXCLUSIVE.
    /// Cannot be combined with --address.
    #[arg(long = "address-set", value_name = "START[:END]")]
    pub address_set: Vec<String>,
    /// Do not follow flow out of the given ranges [default: false]. With
    /// --address this decodes exactly one instruction.
    #[arg(long)]
    pub restricted: bool,
}

pub fn run(cmd: Cmd, client: &Client) -> Result<(), ()> {
    let req = match &cmd {
        Cmd::CreateLabel(a) => Req::new("CreateLabel")
            .str("file", a.program.clone())
            .str("address", a.address.clone())
            .str("name", a.name.clone())
            .opt_str("namespace", a.namespace.clone())
            .opt_str("source", Source::opt(a.source))
            .build(),
        Cmd::RenameLabel(a) => Req::new("RenameLabel")
            .str("file", a.program.clone())
            .str("query", a.query.clone())
            .opt_str("address", a.address.clone())
            .str("newName", a.name.clone())
            .opt_str("source", Source::opt(a.source))
            .build(),
        Cmd::DeleteLabel(a) => Req::new("DeleteLabel")
            .str("file", a.program.clone())
            .str("query", a.query.clone())
            .opt_str("address", a.address.clone())
            .build(),
        Cmd::SetPrimary(a) => Req::new("SetPrimary")
            .str("file", a.program.clone())
            .str("query", a.query.clone())
            .str("address", a.address.clone())
            .build(),
        Cmd::ListLabel(a) => Req::new("ListLabels")
            .str("file", a.program.clone())
            .opt_str("query", a.query.clone())
            .bool("regex", a.regex)
            .bool("ignoreCase", a.ignore_case)
            .int("limit", a.limit)
            .bool("dynamic", a.dynamic)
            .build(),
        Cmd::ListData(a) => Req::new("ListData")
            .str("file", a.program.clone())
            .opt_str("type", a.type_name.clone())
            .bool("nested", a.nested)
            .int("limit", a.limit)
            .opt_json(
                "addressSet",
                common::address_set(&a.address_set).map_err(common::log_arg_err)?,
            )
            .build(),
        Cmd::LookupLabel(a) => Req::new("LookupLabel")
            .str("file", a.program.clone())
            .str("query", a.query.clone())
            .bool("regex", a.regex)
            .bool("ignoreCase", a.ignore_case)
            .opt_str("address", a.address.clone())
            .build(),
        Cmd::GetLabel(a) => Req::new("GetLabel")
            .str("file", a.program.clone())
            .str("address", a.address.clone())
            .build(),
        Cmd::ReadBytes(a) => Req::new("ReadBytes")
            .str("file", a.program.clone())
            .str("address", a.address.clone())
            .int(
                "length",
                common::parse_int_dec_or_hex("length", &a.length).map_err(common::log_arg_err)?,
            )
            .str("format", a.format.clone())
            .build(),
        Cmd::ApplyType(a) => {
            let req = Req::new("ApplyDataType")
                .str("file", a.program.clone())
                .str("type", a.type_name.clone())
                .opt_int("length", a.length)
                .bool("force", a.force);
            // Same parser (and the same END > START check) as every other
            // --address-set.
            match common::address_set(&a.address_set).map_err(common::log_arg_err)? {
                Some(set) => req.opt_json("addressSet", Some(set)).build(),
                None => req.opt_str("address", a.address.clone()).build(),
            }
        }
        Cmd::Undefine(a) => {
            let req = Req::new("ClearCodeUnits")
                .str("file", a.program.clone())
                .bool("clearContext", a.clear_context);
            match common::address_set(&a.address_set).map_err(common::log_arg_err)? {
                Some(set) => req.opt_json("addressSet", Some(set)).build(),
                None => req.opt_str("address", a.address.clone()).build(),
            }
        }
        Cmd::Disassemble(a) => {
            common::require_address_or_set(&a.address, &a.address_set)
                .map_err(common::log_arg_err)?;
            let req = Req::new("DisassembleCommand")
                .str("file", a.program.clone())
                .bool("restricted", a.restricted);
            match common::address_set(&a.address_set).map_err(common::log_arg_err)? {
                Some(set) => req.opt_json("addressSet", Some(set)).build(),
                None => req.opt_str("address", a.address.clone()).build(),
            }
        }
    };
    let response = client.invoke(req)?;
    print_response(&cmd, &response);
    Ok(())
}

fn print_response(cmd: &Cmd, response: &Json) {
    match cmd {
        Cmd::CreateLabel(_) | Cmd::RenameLabel(_) | Cmd::SetPrimary(_) => {
            if let Some(o) = response.get("name").and_then(Json::as_str) {
                let addr = response
                    .get("address")
                    .and_then(Json::as_str)
                    .unwrap_or("?");
                let src = response.get("source").and_then(Json::as_str).unwrap_or("?");
                match response.get("namespace").and_then(Json::as_str) {
                    Some(ns) => log::info!("label: {} @ {}  in {}  ({})", o, addr, ns, src),
                    None => log::info!("label: {} @ {}  ({})", o, addr, src),
                }
            }
        }
        Cmd::DeleteLabel(_) => {
            let d = response
                .get("deleted")
                .and_then(Json::as_bool)
                .unwrap_or(false);
            let n = response.get("name").and_then(Json::as_str).unwrap_or("?");
            let a = response
                .get("address")
                .and_then(Json::as_str)
                .unwrap_or("?");
            log::info!("deleted={} {} @ {}", d, n, a);
        }
        Cmd::ListLabel(a) => {
            let count = response.get("count").and_then(Json::as_i64).unwrap_or(0);
            let truncated = response
                .get("truncated")
                .and_then(Json::as_bool)
                .unwrap_or(false);
            log::info!(
                "found {} label(s){}",
                count,
                if truncated {
                    " (truncated by limit)"
                } else {
                    ""
                }
            );
            if !a.dynamic {
                log::info!(
                    "stored labels only; auto-generated names (DAT_<addr>, <type>_<addr>, ...) \
                     are listed with --dynamic"
                );
            }
            print_refs(response.get("refs"));
        }
        Cmd::ListData(a) => print_data(a, response),
        Cmd::LookupLabel(_) => {
            let count = response.get("count").and_then(Json::as_i64).unwrap_or(0);
            log::info!("found {} symbol(s)", count);
            print_refs(response.get("refs"));
        }
        Cmd::GetLabel(_) => {
            // Primary label is the deliverable; on stdout so it can be piped
            // (e.g. `ghidra-headless-cli memory get-label ... | xargs ...`).
            // Status (count + secondary labels) goes to stderr.
            let primary = response.get("primary").and_then(Json::as_str);
            let total = response
                .get("all")
                .and_then(Json::as_array)
                .map(|a| a.len())
                .unwrap_or(0);
            match primary {
                Some(p) => {
                    println!("{}", p); // data
                    if response.get("dynamic").and_then(Json::as_bool) == Some(true) {
                        log::info!(
                            "auto-generated name, not a stored label: \
                             `list-label` shows it only with --dynamic"
                        );
                    }
                    if total > 1 {
                        log::info!(
                            "primary label at {} ({} label(s) total; secondary on stderr below)",
                            response
                                .get("address")
                                .and_then(Json::as_str)
                                .unwrap_or("?"),
                            total
                        );
                        if let Some(arr) = response.get("all").and_then(Json::as_array) {
                            for entry in arr {
                                let n = entry.get("name").and_then(Json::as_str).unwrap_or("?");
                                let p = entry
                                    .get("isPrimary")
                                    .and_then(Json::as_bool)
                                    .unwrap_or(false);
                                let tag = if p { " (primary)" } else { "" };
                                match entry.get("namespace").and_then(Json::as_str) {
                                    Some(ns) => log::info!("  {}{}  in {}", n, tag, ns),
                                    None => log::info!("  {}{}", n, tag),
                                }
                            }
                        }
                    }
                }
                None => {
                    log::info!(
                        "no primary label at {}",
                        response
                            .get("address")
                            .and_then(Json::as_str)
                            .unwrap_or("?")
                    );
                }
            }
        }
        Cmd::ReadBytes(_) => {
            let addr = response
                .get("address")
                .and_then(Json::as_str)
                .unwrap_or("?");
            let n = response
                .get("bytesRead")
                .and_then(Json::as_i64)
                .unwrap_or(0);
            let req = response.get("length").and_then(Json::as_i64).unwrap_or(0);
            log::info!("read {} of {} byte(s) from {}", n, req, addr);
            if let Some(d) = response.get("data").and_then(Json::as_str) {
                for line in d.split('\n') {
                    println!("{}", line);
                }
            }
        }
        Cmd::ApplyType(_) => {
            let created = response.get("created").and_then(Json::as_i64).unwrap_or(0);
            let bytes = response.get("bytes").and_then(Json::as_i64).unwrap_or(0);
            log::info!(
                "applied {} ({} entries, {} bytes)",
                response.get("type").and_then(Json::as_str).unwrap_or("?"),
                created,
                bytes
            );
            // Surface partial-coverage warnings from the server. The server
            // emits one entry per --address-set range where the type's
            // consumption is shorter than the range (e.g. an 8-byte struct
            // over a 32-byte range leaves 24 bytes uncovered). The user
            // can decide whether to widen the type, narrow the range, or
            // pass more --address-set entries to fill the gap.
            if let Some(arr) = response.get("warnings").and_then(Json::as_array)
                && !arr.is_empty()
            {
                log::info!(
                    "note: {} range(s) had uncovered bytes; the type's \
                     length was shorter than the range end-to-start:",
                    arr.len()
                );
                for w in arr {
                    let s = match w {
                        Json::Str(s) => s.as_str(),
                        _ => "?",
                    };
                    log::info!("  {}", s);
                }
            }
        }
        Cmd::Disassemble(_) => {
            let int = |k| response.get(k).and_then(Json::as_i64).unwrap_or(0);
            let listed = response.get("ranges").and_then(Json::as_array);
            for r in listed.into_iter().flatten() {
                let at = |k| r.get(k).and_then(Json::as_str).unwrap_or("?");
                println!("{}:{}", at("start"), at("end"));
            }
            let shown = listed.map_or(0, |l| l.len()) as i64;
            if int("rangeCount") > shown {
                log::warn!("{} more range(s) not listed", int("rangeCount") - shown);
            }
            log::info!(
                "disassembled {} instruction(s), {} byte(s) in {} range(s)",
                int("instructions"),
                int("bytes"),
                int("rangeCount")
            );
            if int("instructions") > 0 {
                log::info!(
                    "decoded only: no function was created and no analysis ran. \
                     Next: `function create --address <entry>`, then the `analysis` passes"
                );
            }
        }
        Cmd::Undefine(_) => {
            let ranges = response.get("ranges").and_then(Json::as_i64).unwrap_or(0);
            let cleared = response.get("cleared").and_then(Json::as_i64).unwrap_or(0);
            log::info!(
                "cleared {} code unit(s) across {} range(s)",
                cleared,
                ranges
            );
        }
    }
}

fn print_refs(refs: Option<&Json>) {
    // One entry per line on stdout (the data); the count banner above stays
    // on stderr. Format mirrors the previous human-readable listing so a
    // terminal user still sees aligned output, and a scripter can pipe the
    // lines through awk/cut for the address or name column.
    if let Some(arr) = refs.and_then(Json::as_array) {
        for r in arr {
            let name = r.get("name").and_then(Json::as_str).unwrap_or("?");
            let addr = r.get("address").and_then(Json::as_str).unwrap_or("?");
            let src = r.get("source").and_then(Json::as_str);
            let line = match src {
                Some(s) => format!("{}  {}  ({})", addr, name, s),
                None => format!("{}  {}", addr, name),
            };
            println!("{}", line);
        }
    }
}

fn print_data(args: &ListDataArgs, response: &Json) {
    if args.json {
        println!("{}", response);
        return;
    }
    let truncated = response.get("truncated").and_then(Json::as_bool) == Some(true);
    log::info!(
        "found {} data item(s){}{}",
        response.get("count").and_then(Json::as_i64).unwrap_or(0),
        match response.get("type").and_then(Json::as_str) {
            Some(t) => format!(" of type {}", t),
            None => String::new(),
        },
        if truncated { " (truncated)" } else { "" }
    );
    for row in response.get("data").and_then(Json::as_array).unwrap_or(&[]) {
        let s = |k: &str| row.get(k).and_then(Json::as_str);
        let mut line = format!(
            "{}  {}  {}  {}",
            s("address").unwrap_or("?"),
            s("type").unwrap_or("?"),
            row.get("length").and_then(Json::as_i64).unwrap_or(0),
            s("label").unwrap_or("-"),
        );
        match (s("match"), row.get("count").and_then(Json::as_i64)) {
            (Some("nested"), _) => line.push_str(&format!(
                "  [nested: {} in {}]",
                s("component").unwrap_or("?"),
                s("container").unwrap_or("?")
            )),
            (Some(m), Some(n)) => line.push_str(&format!("  [{} of {}]", m, n)),
            (Some(m), None) if m != "direct" => line.push_str(&format!("  [{}]", m)),
            _ => {}
        }
        println!("{}", line);
    }
}
