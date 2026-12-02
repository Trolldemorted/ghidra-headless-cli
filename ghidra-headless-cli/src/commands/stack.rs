//! Stack-depth-change commands (`ghidra.app.cmd.function`), and the
//! call-site report that tells what value belongs in an override.

use clap::Subcommand;

use crate::client::Client;
use crate::json::{Json, Req};

#[derive(Subcommand, Debug)]
#[allow(clippy::enum_variant_names)]
pub enum Cmd {
    /// Set the stack-depth-change override at a call site (bytes)
    ///
    /// Sign convention: `N` is the delta in bytes the decompiler should
    /// add to its tracked stack depth after the call (replaces the
    /// function's default extrapop). Negative values are common — use
    /// them when the decompiler overestimates depth.
    ///
    /// Limitation: the decompiler only applies the override at call
    /// sites with a flow reference to a known target. Indirect calls
    /// (`CALL [reg+off]`, vtable dispatches) are stored but never
    /// honored. The server returns a clear error in that case.
    SetDepthChange {
        /// Target file project path
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        #[arg(long)]
        address: String,
        /// Stack depth change in bytes (signed). Use the `=` form for
        /// negative values: `--stack-depth-change=-4` [default: 0]
        #[arg(
            long = "stack-depth-change",
            value_name = "BYTES",
            allow_hyphen_values = true,
            default_value_t = 0i64
        )]
        stack_depth_change: i64,
    },
    /// Remove the stack-depth-change override at an address
    RemoveDepthChange {
        /// Target file project path
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        #[arg(long)]
        address: String,
    },
    /// Read the stack-depth-change override stored at an address
    /// (`unset` when there is none)
    ///
    /// This is the manual override only. It is `unset` at every call
    /// nobody has overridden, whatever the decompiler works out for that
    /// call; `stack call-sites` reports the value the decompiler is given,
    /// its source, and whether a stored override is used or ignored.
    GetDepthChange {
        /// Target file project path
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        #[arg(long)]
        address: String,
    },
    /// List the calls of a function: stack effect and decompiler arguments
    ///
    /// One row per call site (CALL instructions and jumps to another
    /// function), with three independent readings:
    ///
    /// `extrapop` is the number of bytes the decompiler is told the call
    /// removes from the stack, and where that number comes from: `override`
    /// (set-depth-change), `callee-purge` (the callee's purge plus the
    /// return address), `convention` (the callee's calling convention) or
    /// `default-convention` (no static callee). `unknown` means the
    /// decompiler works the value out itself. On 32-bit x86 a cdecl call is
    /// 4 (the return address) and a stdcall with N argument bytes is N+4.
    ///
    /// `sp` is the stack pointer depth relative to the function entry,
    /// before the call and at the instruction after it, tracked along every
    /// flow of the function. It is Ghidra's listing-side tracking, not the
    /// decompiler's: it ignores a callee's purge when the callee's calling
    /// convention has a fixed extrapop, and adds a stored override to it.
    ///
    /// `args` are the arguments the decompiler passes at this site. For a
    /// callee without a declared parameter list they are derived from the
    /// call site, which is the callee's arity as the caller sees it.
    ///
    /// An override is shown as `ignored` when the decompiler does not use
    /// it: at an indirect call, or when it equals the default convention's
    /// extrapop. Ghidra matches overrides by callee, so one override also
    /// applies to every other call to the same function from this caller.
    CallSites {
        /// Target file project path
        #[arg(long = "file", value_name = "FILE")]
        program: String,
        /// Function entry address or exact name [default: the function
        /// containing --site]
        #[arg(long, required_unless_present = "site")]
        function: Option<String>,
        /// Report only the call at this address
        #[arg(long, value_name = "ADDRESS")]
        site: Option<String>,
        /// Print the structured response instead of rows
        #[arg(long)]
        json: bool,
    },
}

pub fn run(cmd: Cmd, client: &Client) -> Result<(), ()> {
    match cmd {
        Cmd::SetDepthChange {
            program,
            address,
            stack_depth_change,
        } => client.run_simple(
            Req::new("SetStackDepthChangeCommand")
                .str("file", program)
                .str("address", address)
                .int("stackDepthChange", stack_depth_change)
                .build(),
        ),
        Cmd::RemoveDepthChange { program, address } => client.run_simple(
            Req::new("RemoveStackDepthChangeCommand")
                .str("file", program)
                .str("address", address)
                .build(),
        ),
        Cmd::GetDepthChange { program, address } => {
            let response = client.invoke(
                Req::new("GetStackDepthChangeCommand")
                    .str("file", program)
                    .str("address", address)
                    .build(),
            )?;
            let depth = response.get("depthChange");
            match depth {
                Some(crate::json::Json::Null) | None => println!("unset"),
                Some(n) if n.as_i64().is_some() => println!("{}", n.as_i64().unwrap_or(0)),
                _ => println!("?"),
            }
            Ok(())
        }
        Cmd::CallSites {
            program,
            function,
            site,
            json,
        } => {
            let response = client.invoke(
                Req::new("CallSites")
                    .str("file", program)
                    .opt_str("function", function)
                    .opt_str("site", site)
                    .build(),
            )?;
            if json {
                println!("{}", response);
            } else {
                print_sites(&response);
            }
            Ok(())
        }
    }
}

fn int_or(v: Option<&Json>, missing: &str) -> String {
    v.and_then(Json::as_i64)
        .map_or_else(|| missing.to_string(), |n| n.to_string())
}

fn print_sites(response: &Json) {
    let s = |k: &str| response.get(k).and_then(Json::as_str).unwrap_or("?");
    log::info!(
        "{} call site(s) in {} @ {} (default extrapop {}, return address {} bytes)",
        int_or(response.get("count"), "0"),
        s("function"),
        s("entry"),
        int_or(response.get("defaultExtrapop"), "unknown"),
        int_or(response.get("stackShift"), "?"),
    );
    for site in response
        .get("sites")
        .and_then(Json::as_array)
        .unwrap_or(&[])
    {
        println!("{}", site_row(site));
    }
}

/// One site as a single line; fields are separated by two spaces and every
/// one after the target is `key=value`, so a row can be split and searched.
fn site_row(site: &Json) -> String {
    let s = |k: &str| site.get(k).and_then(Json::as_str);
    let target = match (s("targetName"), s("target")) {
        (Some(n), Some(a)) => format!("{} @ {}", n, a),
        (None, Some(a)) => a.to_string(),
        _ => s("instruction").unwrap_or("?").to_string(),
    };
    let mut row = format!(
        "{}  {}  {}  extrapop={} ({})",
        s("address").unwrap_or("?"),
        s("kind").unwrap_or("?"),
        target,
        int_or(site.get("extrapop"), "unknown"),
        s("extrapopSource").unwrap_or("?"),
    );
    if let Some(n) = site.get("override").and_then(Json::as_i64) {
        let used = site.get("overrideUsed").and_then(Json::as_bool) == Some(true);
        row.push_str(&format!(
            "  override={}{}",
            n,
            if used { "" } else { " (ignored)" }
        ));
    }
    row.push_str(&format!(
        "  sp={}..{}",
        int_or(site.get("spBefore"), "?"),
        int_or(site.get("spAfter"), "?")
    ));
    match site.get("args").and_then(Json::as_array) {
        Some(args) => {
            let texts: Vec<String> = args
                .iter()
                .map(|a| {
                    format!(
                        "{}:{}",
                        a.get("text").and_then(Json::as_str).unwrap_or("?"),
                        int_or(a.get("size"), "?")
                    )
                })
                .collect();
            row.push_str(&format!("  args={} [{}]", args.len(), texts.join(", ")));
        }
        None if site.get("decompiled").and_then(Json::as_bool) == Some(false) => {
            row.push_str("  args=? (call not in the decompiler output)");
        }
        None => row.push_str("  args=?"),
    }
    row
}
