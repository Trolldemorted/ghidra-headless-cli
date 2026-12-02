//! Disassemble a function to an instruction listing (`Disassemble` procedure).

use clap::Args;

use crate::client::Client;
use crate::json::{Json, Req};

#[derive(Args, Debug)]
pub struct DisassembleArgs {
    /// Target file project path
    #[arg(long = "file", value_name = "FILE")]
    program: String,
    /// Function identifier: entry address (e.g. "0x401000") OR exact function
    /// name (e.g. "main"). Address takes precedence when both would match.
    #[arg(long = "function", alias = "address", value_name = "FN_OR_ADDR")]
    address: String,
    /// Include raw instruction bytes [default: true]
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    bytes: bool,
    /// Print the structured response instead of text. Use this for anything
    /// that parses the output: each instruction is an object with `address`,
    /// `bytes`, `mnemonic`, `operands` (a list, as the processor prints them,
    /// e.g. `byte ptr [ESP + 0x4]`), `representation` (the listing text,
    /// where stack references read `[ESP + Stack[0x4]]`), `comments` and,
    /// when the address has one, `label`. The text rows are for reading.
    #[arg(long)]
    json: bool,
}

pub fn run(args: DisassembleArgs, client: &Client) -> Result<(), ()> {
    let response = client.invoke(
        Req::new("Disassemble")
            .str("file", args.program)
            .str("address", args.address)
            .bool("bytes", args.bytes)
            .build(),
    )?;

    if args.json {
        println!("{}", response);
        return Ok(());
    }
    let name = response
        .get("function")
        .and_then(Json::as_str)
        .unwrap_or("?");
    let count = response.get("count").and_then(Json::as_i64).unwrap_or(0);
    log::info!("disassembled {} ({} instructions)", name, count);

    // One instruction per line on stdout: "<address>  <bytes>  <representation>",
    // with the listing's comment columns appended after a ";". These are the
    // same comments, in the same order, that the Ghidra GUI listing shows:
    // pre, then the EOL column (EOL comment, this address's repeatable
    // comments, referenced targets' repeatables, auto comments), then post.
    // Segments are " | "-joined and self-labelled, e.g.
    //   ; pre: hi | EOL note | repeatable@00401000: arg | auto: CALL targets
    if let Some(instructions) = response.get("instructions").and_then(Json::as_array) {
        for insn in instructions {
            let address = insn.get("address").and_then(Json::as_str).unwrap_or("");
            let bytes = insn.get("bytes").and_then(Json::as_str).unwrap_or("");
            let repr = insn
                .get("representation")
                .and_then(Json::as_str)
                .unwrap_or("");
            let comments: Vec<&str> = insn
                .get("comments")
                .and_then(Json::as_array)
                .map(|c| c.iter().filter_map(Json::as_str).collect())
                .unwrap_or_default();
            if comments.is_empty() {
                println!("{}  {:<16}  {}", address, bytes, repr);
            } else {
                println!(
                    "{}  {:<16}  {}    ; {}",
                    address,
                    bytes,
                    repr,
                    comments.join(" | ")
                );
            }
        }
    }
    Ok(())
}
