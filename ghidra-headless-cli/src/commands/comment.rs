//! Comment operations: manage EOL / PRE / POST / PLATE / REPEATABLE comments
//! at an address, plus DECOMPILER (the Decompiler window's "Comments > Set...":
//! Plate Comment at a function entry, Pre Comment elsewhere).
//!
//! The user-facing explanation of which comment surfaces where lives on the
//! `Comment` variant in `main.rs` — keep that as the single source of truth
//! rather than duplicating it here.

use clap::Subcommand;

use crate::client::Client;
use crate::json::{Json, Req};

#[derive(Subcommand, Debug)]
pub enum Cmd {
    /// End-of-line (trailing) comment at an address
    ///
    /// Visible in `function disassemble` in the EOL column, appended after a
    /// `;` on the instruction's line.
    Eol {
        #[command(subcommand)]
        op: Op,
    },
    /// Pre comment (above the line) at an address
    ///
    /// Visible in `function disassemble` as `pre: <text>` on the instruction's
    /// line (the GUI gives it its own column to the left).
    Pre {
        #[command(subcommand)]
        op: Op,
    },
    /// Post comment (below the line) at an address
    ///
    /// Visible in `function disassemble` as `post: <text>` on the instruction's
    /// line (the GUI gives it its own column to the right).
    Post {
        #[command(subcommand)]
        op: Op,
    },
    /// Plate comment (function header in the listing) at an address
    ///
    /// Visible in `function disassemble` as `plate: <text>`, and — when the
    /// address is a function entry — as the header comment in
    /// `function decompile`.
    Plate {
        #[command(subcommand)]
        op: Op,
    },
    /// Repeatable comment at an address
    ///
    /// Visible in `function disassemble` on EVERY line that references the
    /// address, as `repeatable@<target>: <text>` — so a repeatable comment on
    /// a function annotates each of its call sites, which is the point of the
    /// feature. `function decompile` does NOT render it.
    Repeatable {
        #[command(subcommand)]
        op: Op,
    },
    /// Decompiler-window comment at an address inside a function
    ///
    /// Same as "Comments > Set..." (`;`) in the GUI's Decompiler window: at
    /// the function's entry point this is the Plate Comment (the header
    /// comment in `function decompile`); at any other address it is the Pre
    /// Comment of the instruction there (shown above the matching statement).
    /// The reply names which one was touched. No separate storage: it is the
    /// same text `comment plate` / `comment pre` see at that address.
    Decompiler {
        #[command(subcommand)]
        op: Op,
    },
}

#[derive(Subcommand, Debug)]
pub enum Op {
    /// Read the comment at the address
    Get {
        /// Target file project path
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        /// Address (hex, e.g. 0x401000)
        #[arg(long)]
        address: String,
    },
    /// Set the comment at the address; refuses to overwrite an existing one
    ///
    /// If the address already has a comment of this kind with different
    /// text, nothing is changed and the command fails, naming the size of
    /// what is there. Add to it with `append`, or pass `--replace` to
    /// overwrite. There is no undo, and comments are shared with everyone
    /// working on the file: read with `get` before replacing.
    Set {
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        #[arg(long)]
        address: String,
        /// Comment text (omit to clear, which needs --replace if a comment
        /// exists; or use `clear`)
        #[arg(long)]
        text: Option<String>,
        /// Overwrite an existing comment [default: false]. The old text is
        /// logged on stderr as `previous:`.
        #[arg(long)]
        replace: bool,
    },
    /// Append text to the existing comment
    Append {
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        #[arg(long)]
        address: String,
        /// Text to append
        #[arg(long)]
        text: String,
        /// Glue between existing and new text [default: newline]
        #[arg(long)]
        separator: Option<String>,
    },
    /// Clear the comment at the address
    Clear {
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        #[arg(long)]
        address: String,
    },
}

pub fn run(cmd: Cmd, client: &Client) -> Result<(), ()> {
    let (procedure, op) = match &cmd {
        Cmd::Eol { op } => ("Eol", op),
        Cmd::Pre { op } => ("Pre", op),
        Cmd::Post { op } => ("Post", op),
        Cmd::Plate { op } => ("Plate", op),
        Cmd::Repeatable { op } => ("Repeatable", op),
        Cmd::Decompiler { op } => ("Decompiler", op),
    };
    let proc_name = |suffix: &str| format!("{}{}", procedure, suffix);
    match op {
        Op::Get { program, address } => invoke_get(client, &proc_name("Get"), program, address),
        Op::Set {
            program,
            address,
            text,
            replace,
        } => invoke_set(
            client,
            &proc_name("Set"),
            program,
            address,
            text.as_deref(),
            *replace,
        ),
        Op::Append {
            program,
            address,
            text,
            separator,
        } => invoke_append(
            client,
            &proc_name("Append"),
            program,
            address,
            text,
            separator.as_deref(),
        ),
        Op::Clear { program, address } => {
            invoke_clear(client, &proc_name("Clear"), program, address)
        }
    }
}

fn invoke_get(client: &Client, procedure: &str, program: &str, address: &str) -> Result<(), ()> {
    let response = client.invoke(
        Req::new(procedure)
            .str("file", program)
            .str("address", address)
            .build(),
    )?;
    print_response(procedure, &response, false);
    Ok(())
}

fn invoke_set(
    client: &Client,
    procedure: &str,
    program: &str,
    address: &str,
    text: Option<&str>,
    replace: bool,
) -> Result<(), ()> {
    let response = client.invoke(
        Req::new(procedure)
            .str("file", program)
            .str("address", address)
            .opt_str("text", text.map(str::to_string))
            .bool("replace", replace)
            .build(),
    )?;
    print_response(procedure, &response, true);
    Ok(())
}

fn invoke_append(
    client: &Client,
    procedure: &str,
    program: &str,
    address: &str,
    text: &str,
    separator: Option<&str>,
) -> Result<(), ()> {
    let response = client.invoke(
        Req::new(procedure)
            .str("file", program)
            .str("address", address)
            .str("text", text)
            .opt_str("separator", separator.map(str::to_string))
            .build(),
    )?;
    print_response(procedure, &response, true);
    Ok(())
}

fn invoke_clear(client: &Client, procedure: &str, program: &str, address: &str) -> Result<(), ()> {
    let response = client.invoke(
        Req::new(procedure)
            .str("file", program)
            .str("address", address)
            .build(),
    )?;
    print_response(procedure, &response, true);
    Ok(())
}

/// Print a one-line summary of the response: type / address / function (if
/// any) on stderr (status), comment text on stdout (data — the deliverable).
///
/// For Set / Append / Clear (`show_previous = true`), also log the OLD
/// comment text to stderr so the user sees the full state transition
/// ("was: X / now: Y"). The OLD text is logged BEFORE the NEW text is
/// written to stdout, so the visual order in a terminal — which can
/// interleave the two streams — is always header → previous → new,
/// matching the user's mental model of the diff.
fn print_response(procedure: &str, response: &Json, show_previous: bool) {
    let type_name = response.get("type").and_then(Json::as_str).unwrap_or("?");
    let address = response
        .get("address")
        .and_then(Json::as_str)
        .unwrap_or("?");
    let comment = response.get("comment").and_then(Json::as_str).unwrap_or("");
    if let Some(function) = response.get("function").and_then(Json::as_str) {
        log::info!("{} {} {}@{}", procedure, type_name, function, address);
    } else {
        log::info!("{} {} {}", procedure, type_name, address);
    }
    // Log the previous text FIRST (when present and non-empty) so that
    // even if stdout and stderr interleave out of order in the user's
    // terminal, the header and the previous-state line are always
    // adjacent in the log stream. The new comment then lands on
    // stdout, which is what scripts and pipelines consume.
    if show_previous
        && let Some(prev) = response.get("previous").and_then(Json::as_str)
        && !prev.is_empty()
    {
        log::info!(
            "previous ({} line(s)) -> now {} line(s)",
            prev.split('\n').count(),
            if comment.is_empty() {
                0
            } else {
                comment.split('\n').count()
            }
        );
        log::info!("previous: {}", prev);
    }
    println!("{}", comment);
}
