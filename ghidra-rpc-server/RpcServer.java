// RpcServer.java
//
// A TCP ndjson RPC server exposing Ghidra's ghidra.app.cmd.function procedures.
// Run as a headless GhidraScript via analyzeHeadless (see ghidra-headless.sh).
// The script binds a TCP socket and runs an accept loop, so analyzeHeadless stays
// alive serving requests until the process is stopped (or the monitor is cancelled).
//
// Wire protocol (newline-delimited JSON / ndjson):
//   - One JSON object per line; every request has a string "procedure" field.
//   - Program-related procedures also require a "file" field: the target program's
//     project path (e.g. "/Mapeditor.exe"). The server opens/caches it from the project,
//     so one server can serve every program in the repository, not just one.
//   - Exactly one JSON response object per request, on its own line.
//   - Long-lived connection; many clients may connect at once (thread per client).
//
// Dispatch: "procedure" is a Ghidra command's simple name (e.g. "SetFunctionNameCmd").
// Its handler is procedures.ghidra.app.cmd.function.<procedure>Handler. Handlers are
// pre-registered for compile-time linkage; unknown procedures are resolved by
// reflection (drop-in <Name>Handler.java is enough).
//
// SYNCHRONIZATION: per-client I/O is concurrent (one thread each), but RpcContext
// serializes ALL program access behind a single lock (checkout+mutate+checkin run
// atomically). See RpcContext.
//
// Configuration (environment variables):
//   RPC_BIND            interface to bind   (default 0.0.0.0)
//   RPC_PORT            TCP port to listen  (default 18000)
//   RPC_MAX_REQUEST_BYTES  max length of one request line (default 268435456).
//                       A longer line gets one error response and the
//                       connection is closed.
//   GHIDRA_RPC_WRITE_PASSWORD  shared secret for mutating requests (default unset).
//                       When set, every procedure that returns true from
//                       RpcProcedure.mutates() must carry a matching "password"
//                       field in its request body; a wrong/missing password
//                       returns an error before any program resolution or
//                       transaction is opened. Read-only procedures (mutates()
//                       == false) bypass the gate in both modes. When unset,
//                       the gate is off entirely — every request is accepted,
//                       including those that carry an arbitrary "password"
//                       field. Logged on startup as either
//                       "GHIDRA_RPC_WRITE_PASSWORD is set (mutating requests
//                       are gated)" or "...unset (no password gate)"; the
//                       value itself is never logged.
//   GHIDRA_RPC_ADMIN_PASSWORD  shared secret for admin-only procedures (default unset).
//                       Independent from GHIDRA_RPC_WRITE_PASSWORD: a leaked write
//                       secret does NOT grant admin rights. When set, every
//                       procedure whose RpcProcedure.requiresAdmin() returns
//                       true must carry a matching "adminPassword" field;
//                       a wrong/missing value returns an error before any
//                       project tree or repository access. When unset,
//                       admin-flagged procedures are DISABLED (fail closed):
//                       they are destructive, so they are never left open.
//                       Logged on startup as either
//                       "GHIDRA_RPC_ADMIN_PASSWORD is set (admin-only procedures are
//                       gated)" or "...unset (no admin gate)"; the value itself
//                       is never logged.
//
//@category RPC
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.script.GhidraScript;
import ghidra.framework.client.RepositoryServerAdapter;
import ghidra.framework.model.TransactionInfo;
import ghidra.util.Msg;
import generic.hash.HashUtilities;

import procedures.RpcProcedure;
import procedures.RpcContext;
import procedures.RpcResponse;

public class RpcServer extends GhidraScript {

    private static final int ACCEPT_TIMEOUT_MS = 1000;
    private static final String HANDLER_PKG = "procedures.ghidra.app.cmd.function";

    /** How long the shutdown hook waits for the main thread's normal teardown to finish. */
    private static final long SHUTDOWN_WAIT_MS = 20_000;

    /**
     * Grace period after the connection-lost handler closes the ServerSocket,
     * before we call {@link System#exit(int) System.exit(70)}. Long enough
     * for the accept loop to unwind and the run() finally block
     * ({@code clientPool.shutdownNow + context.closeAll + "Stopped."} log)
     * to finish; short enough that the orchestrator sees the JVM exit
     * promptly and starts a replacement with a fresh RMI connection. The
     * timer thread is NOT a daemon: analyzeHeadless usually unwinds within
     * the grace period, and the JVM would then exit naturally with code 0
     * (verified with a stopped Ghidra Server) unless a live non-daemon
     * thread holds it up until the System.exit(70). Exit code 70 (not 0)
     * signals "forced recovery, please restart" to restart policies.
     */
    private static final long CONNECTION_LOST_EXIT_GRACE_MS = 2_000;

    private final Gson gson = new GsonBuilder().disableHtmlEscaping().create();
    private final Map<String, RpcProcedure> handlers = new ConcurrentHashMap<>();
    private final AtomicLong clientIds = new AtomicLong();
    // Monotonic per-request id used in the `Rpc #N call/done` log pair. The
    // thread id is NOT suitable (JVM thread ids are recycled when a pool
    // worker dies, so the same id can reappear from a totally different
    // request, making the log unwound and confusing for long-running
    // bursty workloads).
    private final AtomicLong requestIds = new AtomicLong();

    /** Set by the first {@link #exitOnConnectionLost} call; later calls are no-ops. */
    private final AtomicBoolean exitRequested = new AtomicBoolean();

    /**
     * Upper bound on one request line, in chars. Imports carry a whole binary
     * as base64 on one line, so the default is generous (256 MiB of base64 is
     * a 192 MiB binary); lower it with RPC_MAX_REQUEST_BYTES on small heaps.
     */
    private static final int DEFAULT_MAX_REQUEST_CHARS = 256 * 1024 * 1024;

    private final int maxRequestChars = configuredMaxRequestChars();

    private RpcContext context;
    private ExecutorService clientPool;

    /** The accept-loop socket, published so the shutdown hook can interrupt accept(). */
    private volatile ServerSocket serverSocket;
    /** The script's main thread, joined by the shutdown hook so cleanup can complete. */
    private volatile Thread mainThread;
    /** Set by the shutdown hook to stop the accept loop. The headless {@code monitor}'s
     *  cancel() is a no-op, so this flag — not monitor.isCancelled() — drives shutdown. */
    private volatile boolean stopping;

    @Override
    public void run() throws Exception {
        // Install the OOM halter BEFORE anything else so even initialization-time
        // OOM (during RpcContext construction, project tree refresh, password
        // refresh, etc.) is caught. The JDK_JAVA_OPTIONS flag
        // -XX:+ExitOnOutOfMemoryError is the primary safety net; this handler is
        // belt-and-suspenders for the case where an OOM reaches our default
        // uncaught-exception handler before the JVM's own ExitOnOutOfMemoryError
        // machinery notices. Both routes produce a non-zero exit code so the
        // docker --restart=unless-stopped orchestrator restarts us. See
        // /root/.claude/plans/polished-beaming-abelson.md.
        installOomExitHandler();

        String bind = env("RPC_BIND", "0.0.0.0");
        int port = Integer.parseInt(env("RPC_PORT", "18000"));

        // The server is not bound to a program: it starts with ZERO programs open and
        // resolves each request's target on demand by path. analyzeHeadless still needs a
        // program to process in order to invoke this post-script at all, but that program
        // is only a trigger — we use it solely to close the enclosing transaction (below)
        // and otherwise ignore it, so the initial state is genuinely empty.
        context = new RpcContext(state.getProject(), monitor);
        // Install the write-gate shared secret. When GHIDRA_RPC_WRITE_PASSWORD is set,
        // every mutating request must carry a matching "password" field;
        // when unset, the gate is off entirely (read-only requests bypass
        // either way). Logged here once at startup so operators can confirm
        // the configured mode without grepping logs for gate rejections.
        String writePw = env("GHIDRA_RPC_WRITE_PASSWORD", null);
        context.setWritePassword(writePw);
        if (writePw != null) {
            Msg.info(this, "GHIDRA_RPC_WRITE_PASSWORD is set (mutating requests are gated).");
        } else {
            Msg.info(this, "GHIDRA_RPC_WRITE_PASSWORD is unset (no password gate).");
        }
        // Admin gate (GHIDRA_RPC_ADMIN_PASSWORD). Independent from GHIDRA_RPC_WRITE_PASSWORD:
        // a leaked write secret does not grant admin rights. When set, every
        // procedure whose requiresAdmin() is true must carry a matching
        // "adminPassword" field; the dispatcher rejects a wrong/missing value
        // BEFORE touching the project tree or the repository. Logged here once
        // at startup so operators can confirm the configured mode without
        // grepping logs for gate rejections.
        String adminPw = env("GHIDRA_RPC_ADMIN_PASSWORD", null);
        context.setAdminPassword(adminPw);
        if (adminPw != null) {
            Msg.info(this, "GHIDRA_RPC_ADMIN_PASSWORD is set (admin-only procedures are gated).");
        } else {
            Msg.info(this, "GHIDRA_RPC_ADMIN_PASSWORD is unset (admin-only procedures are disabled).");
        }
        // Self-heal for the OOM-kill stale-checkout recovery gap. When enabled,
        // acquireCheckoutWithRetry will terminate our own user's stale checkout
        // on the Ghidra Server via a fresh RepositoryServerAdapter after the
        // retry loop exhausts, then retry df.checkout. The user-identity filter
        // inside selfHealStaleCheckout (only terminates OUR own user's
        // checkouts) is the safety mechanism — there is no uptime gate, so
        // self-heal fires any time the retry exhausts, including the common
        // idle-after-restart case where the first request comes in minutes or
        // hours after the JVM started. See /workdir/notes/checkin-rollback.md
        // "Known gaps — Checkout-acquired-but-unmodified files".
        boolean selfHeal = !"0".equals(env("GHIDRA_RPC_CHECKOUT_SELF_HEAL", "1"));
        context.setCheckoutRetryConfig(selfHeal);
        Msg.info(this, "Checkout recovery: selfHeal="
            + (selfHeal ? "enabled" : "disabled")
            + " (override via GHIDRA_RPC_CHECKOUT_SELF_HEAL)");
        // Detect mid-session Ghidra Server connection loss in RpcContext and
        // exit through the same graceful path the SIGTERM shutdown hook uses,
        // so compose / k8s / systemd can restart us with a fresh RMI connection.
        // (Reconnecting a parked JVM to a live Ghidra Server is non-trivial; a
        // clean restart is the simplest correct recovery until we build proper
        // reconnection. RpcContext surfaces the detection as "Not connected to
        // repository server"; without this callback every subsequent request
        // would loop on the same error forever.)
        //
        // The handler closes the ServerSocket to unblock accept() and let the
        // run() finally (clientPool.shutdownNow + context.closeAll + "Stopped."
        // log) run. analyzeHeadless may keep the JVM alive after run() returns,
        // though — so we also schedule a forced System.exit on a daemon thread
        // after a brief grace period. The grace window (2s) is long enough for
        // in-flight requests to finish and the teardown log to land, short
        // enough that an orchestrator (compose / k8s / systemd) sees the
        // process exit promptly and starts a replacement with a fresh RMI
        // connection. monitor.cancel() is intentionally NOT called: the
        // in-script TaskMonitor is a no-op for this purpose and cancelling it
        // would not propagate to HeadlessAnalyzer's outer loop.
        context.onConnectionLost(this::exitOnConnectionLost);
        // Stuck-dispatch watchdog: fires onConnectionLost if a single dispatch
        // holds the dispatch lock for more than STUCK_DISPATCH_SECONDS. The
        // known trigger is df.save(monitor) / df.checkin(monitor) blocked on
        // a Ghidra Server RMI response that died after the Server committed
        // (verified 2026-08-05: server logged "version 31339 created" then
        // "ERROR file block stream failed from /<host>: invalid block stream
        // header"; headless JVM hung in df.save, every subsequent request
        // piled up on the dispatch lock). RMI reads cannot be interrupted
        // (DBHandle.save is not interrupt-aware — javap on 12.1.2), so the
        // only recovery is process exit + orchestrator restart + local
        // checkout release.
        context.startStuckDispatchWatchdog();
        registerHandlers();

        // Force a full project-tree refresh from the Ghidra Server before
        // any other startup work. The local tree is whatever Ghidra populated
        // at connect time, and ensureTreeFresh() (gated on disconnect events)
        // hasn't fired yet. Without this, file list returns whatever the local
        // cache has — which can be a tiny fraction of the server's full
        // inventory. Observed 2026-08-27 on prod: only the 2 files uploaded
        // in this JVM were visible. Best-effort: a transient refresh failure
        // logs and continues; the next disconnect will retrigger via
        // ensureTreeFresh.
        context.refreshProjectTreeOnStartup();

        // Phase 3 startup revert: if a previous JVM exited with dirty local
        // files (e.g. because the Ghidra Server connection was down at SIGTERM
        // time and closeAll's revertDirtyLocalFiles had no server to talk to),
        // the next JVM starts up with stale local caches whose on-disk content
        // doesn't match the server. Walk the project tree once and undo-checkout
        // any file whose local cache says modifiedSinceCheckout() — that flag
        // is the canonical signal that a checkout has local changes not yet
        // pushed. Best-effort: failures log and continue so a single bad file
        // can't block the server from starting.
        context.revertDirtyLocalFilesOnStartup();

        // Proactive startup checkout cleanup: an abrupt JVM exit (SIGKILL,
        // host OOM, container eviction, etc.) mid-request leaves the file's
        // server-side checkout attached to the dead RMI session until the
        // Ghidra Server reaps the broken socket. The on-demand self-heal in
        // trySelfHealAfterExhaust only fires when the next request opens
        // the file; if the JVM sits idle and the first request targets a
        // different file, the orphan stays stuck. Walk the tree proactively
        // and terminate our user's checkouts. Gated by the same
        // GHIDRA_RPC_CHECKOUT_SELF_HEAL flag as the on-demand path.
        context.scanAndTerminateStaleCheckoutsOnStartup();

        // Push out the server-side password expiry by re-setting the password to
        // its current value. Fresh user accounts on a -a0 Ghidra Server default to
        // a 24h expiry (see svrREADME "Allows the reset password expiration to be
        // set to a specified number of days"); the account goes stale if not used
        // for that long. Re-setting the same value resets the clock without
        // changing the credential. The launcher exports GHIDRA_PASSWORD into the
        // JVM's environment; we read it here and call
        // RepositoryServerAdapter.setPassword(...) on the live server connection.
        // Opt out with GHIDRA_REFRESH_PW=0 (the launcher then doesn't export the
        // env var and this block is a no-op). Best-effort: a failure
        // here logs a warning but never blocks the RPC server from starting —
        // the existing password may still be valid, and surfacing the error at
        // startup would mask the real reason auth will fail later.
        refreshPasswordIfRequested();

        // Handle SIGTERM (e.g. `kill` / `docker stop`) gracefully: the JVM halts shutdown
        // hooks without unwinding this blocked thread, so the accept loop's finally and
        // HeadlessAnalyzer's end-of-session teardown (which releases transient checkouts)
        // would otherwise never run. The hook unblocks the loop and waits for that normal
        // path to finish, turning SIGTERM into the same clean exit as cancellation.
        installShutdownHook();

        // analyzeHeadless wraps a post-script's run() in one open transaction on the
        // processed (trigger) program. Our run() blocks in the accept loop the whole
        // session, so that transaction would never close and per-request commits could
        // not land. End it up front so the server owns persistence (checkin/save land live).
        endEnclosingTransaction();

        clientPool = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "rpc-client");
            t.setDaemon(true);
            return t;
        });

        try (ServerSocket server = new ServerSocket()) {
            serverSocket = server; // publish so the shutdown hook can close it
            server.setReuseAddress(true);
            server.bind(new InetSocketAddress(bind, port));
            server.setSoTimeout(ACCEPT_TIMEOUT_MS);
            Msg.info(this, "Listening on " + bind + ":" + port + "; 0 programs open"
                    + " (programs are opened on demand per request)");
            Msg.info(this, "Procedures (" + handlers.size() + "): "
                    + String.join(", ", handlers.keySet()));
            acceptLoop(server);
        } finally {
            clientPool.shutdownNow();
            context.closeAll(); // release programs we opened on demand (not the headless one)
            Msg.info(this, "Stopped.");
        }
    }

    /**
     * Connection-lost callback (see the comment where it is installed in
     * {@link #run()}): stop accepting, then force the JVM down after a grace
     * period so the orchestrator restarts us.
     */
    private void exitOnConnectionLost() {
        if (!exitRequested.compareAndSet(false, true)) {
            return; // the listener, the threshold and the watchdog can all get here
        }
        Msg.error(this, "Ghidra Server connection lost (RpcContext detected "
            + "'Not connected to repository server'); exiting so the "
            + "orchestrator can restart the RPC server.");
        context.beginShutdown(); // the coming disconnects are ours: no second recovery
        stopping = true;
        ServerSocket s = serverSocket;
        if (s != null) {
            try {
                s.close();
            } catch (IOException ignored) {
                // already closed
            }
        }
        Thread exitTimer = new Thread(() -> {
            try {
                Thread.sleep(CONNECTION_LOST_EXIT_GRACE_MS);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt(); // exit anyway: returning would mean exit 0
            }
            Msg.error(this, "Exiting with code 70 (restart requested) after a "
                + CONNECTION_LOST_EXIT_GRACE_MS + "ms grace period.");
            // Exit code 70 (matches the stuck-dispatch watchdog in
            // RpcContext.watchdogLoop): signals "forced recovery, please
            // restart" to any orchestrator. With docker --restart=
            // unless-stopped the orchestrator restarts on any code; with
            // --restart=on-failure the non-zero code is what triggers
            // restart. System.exit runs the SIGTERM shutdown hook which
            // releases the local checkout cleanly.
            System.exit(70);
        }, "rpc-connection-lost-exit");
        exitTimer.setDaemon(false); // keeps the JVM alive until it exits with 70; see above
        exitTimer.start();
    }

    /**
     * End the transaction analyzeHeadless opened around this script so the server runs
     * transaction-free and per-request check-ins land mid-session. endTransaction()
     * needs the int id startTransaction() returned to headless; at startup the wrapper
     * is the most-recently-started tx, so a probe tx gets enclosingId+1.
     */
    private void endEnclosingTransaction() {
        if (currentProgram == null) {
            return; // no trigger program processed -> no enclosing transaction to close
        }
        TransactionInfo tx = currentProgram.getCurrentTransactionInfo();
        if (tx == null) {
            return;
        }
        int probe = currentProgram.startTransaction("rpcserver-probe");
        currentProgram.endTransaction(probe, true);
        int enclosingId = probe - 1;
        try {
            currentProgram.endTransaction(enclosingId, true);
            Msg.info(this, "Ended enclosing headless transaction \"" + tx.getDescription()
                    + "\" (id " + enclosingId + "); check-ins land live.");
        } catch (Exception e) {
            Msg.warn(this, "Could not end enclosing transaction (" + e.getMessage() + ").");
        }
    }

    /**
     * Push out the server-side password expiry by re-setting the password to its
     * current value, if the launcher passed one. Reads {@code GHIDRA_PASSWORD}
     * from the inherited environment (the wrapper exports it before exec'ing
     * {@code analyzeHeadless}), grabs the live {@link RepositoryServerAdapter} for
     * the open project, and calls {@link RepositoryServerAdapter#setPassword}.
     *
     * <p>Best-effort: any failure (auth mode doesn't support self-password change
     * like PKI, transient network error, project not yet connected) logs a warning
     * but does NOT throw. The RPC server has to start either way — if the
     * existing password is still valid the user can keep working, and if it's
     * expired the auth failure will surface clearly on the first RPC call.
     *
     * <p>Cleared-from-memory hygiene: the password is read from the env var
     * into a local char[] and zeroed after the setPassword call returns, so it
     * doesn't linger on the heap. Ghidra's adapter API only takes char[], so we
     * can't use the env var's String form directly.
     *
     * <p>Env var over JVM system property: previously this read
     * {@code -Dghidra.rpc.password} via {@code GHIDRA_JAVA_OPTIONS}. That path
     * was unsafe for passwords containing whitespace (the wrapper's bash
     * word-split leaked the post-whitespace token into java's cmdline as a
     * separate unrecognized arg, which corrupted Ghidra's classloader init —
     * see {@code feedback_password_whitespace_jvm_arg.md}). The
     * 2026-08-05 wrapper-only bypass (see {@code launch_sh_env_var_migration.md})
     * retired {@code GHIDRA_JAVA_OPTIONS} entirely; env vars are opaque to the
     * JVM-arg parser and survive arbitrary content.
     *
     * <p>Hash format: the server-side {@code UserManager.setPassword} validates
     * the incoming char[] as a SALTED-SHA-256 hash (4-char alphanumeric salt
     * followed by 64 lowercase hex digits, total length
     * {@link HashUtilities#SHA256_SALTED_HASH_LENGTH} = 68). Anything else —
     * including the raw password — throws "Invalid password hash". We must
     * pre-hash with {@link HashUtilities#getSaltedHash} (this is what
     * {@code ClientUtil.changePassword} does internally too). The
     * {@link RepositoryServerAdapter#setPassword} convenience is a thin
     * pass-through to the RMI call and does not hash for us.
     */
    private void refreshPasswordIfRequested() {
        String pw = env("GHIDRA_PASSWORD", null);
        if (pw == null) {
            return; // wrapper didn't export it
        }
        char[] pwChars = pw.toCharArray();
        char[] pwHash = null;
        try {
            RepositoryServerAdapter server = null;
            try {
                server = state.getProject().getRepository().getServer();
            } catch (Exception e) {
                Msg.warn(this, "Password refresh skipped: cannot reach RepositoryServerAdapter ("
                    + e.getClass().getSimpleName() + ": " + e.getMessage() + ").");
                return;
            }
            if (server == null) {
                Msg.info(this, "Password refresh skipped: no repository server "
                    + "(not connected to a remote Ghidra Server?).");
                return;
            }
            if (!server.canSetPassword()) {
                Msg.info(this, "Password refresh skipped: server does not allow self-password "
                    + "change for this auth mode (e.g. PKI/-a2; -a0 local and -a1 Kerberos do).");
                return;
            }
            // Hash to the format the server expects (4-char salt + 64 hex SHA-256).
            // HashUtilities picks a fresh random salt on each call, so the stored
            // hash rotates even though the password value is unchanged — which
            // is exactly what resets the expiry clock on the server.
            pwHash = HashUtilities.getSaltedHash(HashUtilities.SHA256_ALGORITHM, pwChars);
            boolean ok = server.setPassword(pwHash);
            if (ok) {
                Msg.info(this, "Password refreshed on server (expiry clock reset).");
            } else {
                Msg.warn(this, "Password refresh returned false; server may have rejected the "
                    + "current value as too weak or otherwise invalid.");
            }
        } catch (Exception e) {
            Msg.warn(this, "Password refresh failed: " + e.getClass().getSimpleName()
                + ": " + e.getMessage() + " (RPC server continues; first auth call will "
                + "surface the real reason if the password is actually invalid).");
        } finally {
            java.util.Arrays.fill(pwChars, '\0'); // don't leave the raw pw on the heap
            if (pwHash != null) {
                java.util.Arrays.fill(pwHash, '\0'); // and the hash either
            }
        }
    }

    /**
     * Install a JVM shutdown hook for graceful SIGTERM handling (also `docker stop`, plain
     * `kill`). The hook runs on its own thread when the JVM starts shutting down; it sets
     * {@link #stopping} (the headless {@code monitor.cancel()} is a no-op, so the flag — not
     * the monitor — drives the loop), closes the server socket to interrupt a blocked
     * accept() at once, then joins the main thread. The join is essential: the JVM waits for
     * shutdown hooks to return but NOT for ordinary threads, so without it the process could
     * halt before the main thread runs its cleanup (clientPool shutdown +
     * {@link RpcContext#closeAll()}), which we want to complete in an orderly way.
     *
     * Transient checkouts are released by Ghidra's repository disconnect on shutdown, so a
     * SIGTERM leaves NO stale checkout (verified). Note: Ghidra's own {@code
     * TransientProjectManager} registers a separate raw JVM shutdown hook that force-disposes
     * the still-open remote project, logging "Premature removal of active transient project"
     * (and "use count has gone negative", which also appears on normal headless exits). Those
     * lines are benign Ghidra-internal bookkeeping for force-stopping a parked ghidra://
     * session — the disconnect they perform is what releases the checkouts — and run
     * concurrently with this hook, so they cannot be ordered away from here.
     */
    /**
     * Install a JVM-wide default UncaughtExceptionHandler that halts the JVM on the
     * first OutOfMemoryError from any thread. The JDK_JAVA_OPTIONS flag
     * -XX:+ExitOnOutOfMemoryError is the primary safety net for OOM that reaches the
     * JVM's own uncaught-exception machinery; this handler is belt-and-suspenders for
     * OOM that reaches our default handler (which JDK fires before the JVM's
     * ExitOnOutOfMemoryError machinery for some Error subclasses).
     *
     * <p>Why this matters: observed 2026-09-28 on prod — the JVM threw
     * {@code OutOfMemoryError} from GhidraSwinglessTimer, main, rpc-client, and RMI
     * RenewClean threads, but no recovery path caught it. The
     * {@link RpcContext#noteConnectionLost} sites only fire from dispatch code
     * that catches "Not connected to repository server", and the disconnect-listener
     * daemon thread could not even allocate memory to run. The JVM stayed up
     * serving cached state forever.
     *
     * <p>Why {@link Runtime#halt(int)} and not {@link System#exit(int)}:
     * {@code Runtime.halt} terminates the JVM immediately, bypassing shutdown hooks
     * and finalizers — both of which may be unable to allocate memory in OOM
     * state, which is the very failure mode we are trying to escape. Exit code
     * 70 matches the stuck-dispatch watchdog in {@code RpcContext.watchdogLoop}
     * (signals "forced recovery, please restart"); with docker
     * {@code --restart=unless-stopped} the orchestrator restarts on any code;
     * with {@code --restart=on-failure} the non-zero code is what triggers
     * restart. {@code halt} is non-static, so we go through
     * {@link Runtime#getRuntime()} (which itself does not allocate beyond a
     * cached singleton).
     *
     * <p>Non-OOM throwables fall through to the JVM default handler (which prints
     * to stderr) — we deliberately do not change behavior for unrelated
     * exceptions.
     */
    private void installOomExitHandler() {
        Thread.setDefaultUncaughtExceptionHandler((thread, throwable) -> {
            if (throwable instanceof OutOfMemoryError) {
                // Best-effort log. Msg.error may itself fail to allocate under
                // OOM pressure — wrap in try/catch so the halt below is
                // unconditional regardless of how starved the heap is.
                try {
                    Msg.error(this, "OutOfMemoryError on thread '" + thread.getName()
                        + "' (" + throwable.getClass().getSimpleName() + "); halting "
                        + "JVM with exit code 70 so the orchestrator restarts us "
                        + "with a fresh heap.");
                } catch (Throwable ignored) {
                    // heap too starved to even log; that's fine
                }
                Runtime.getRuntime().halt(70);
            }
            // For non-OOM throwables, do nothing — let the JVM default handler
            // print to stderr. We deliberately don't chain to a "previous"
            // handler because at the time we install this, no application-level
            // handler is registered yet, and the JVM default (print to stderr)
            // is the right fallback.
        });
    }

    private void installShutdownHook() {
        mainThread = Thread.currentThread();
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            Msg.info(this, "Shutdown signal received; shutting down gracefully...");
            // Shutdown disconnects the repository; that is not a lost
            // connection, and must not turn a normal stop into exit 70.
            context.beginShutdown();
            stopping = true;  // drive the accept loop to exit (monitor.cancel is a no-op here)
            monitor.cancel(); // best-effort cancel of any in-flight work (if supported)
            ServerSocket s = serverSocket;
            if (s != null) {
                try {
                    s.close(); // interrupt a blocked accept() right away
                } catch (IOException ignored) {
                    // already closed / never opened
                }
            }
            try {
                mainThread.join(SHUTDOWN_WAIT_MS); // let the accept-loop teardown finish
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
        }, "rpc-shutdown"));
    }

    private void acceptLoop(ServerSocket server) {
        while (!stopping && !monitor.isCancelled()) {
            final Socket socket;
            try {
                socket = server.accept();
            } catch (SocketTimeoutException timeout) {
                continue; // poll the stop flag, then keep waiting
            } catch (IOException e) {
                if (stopping || monitor.isCancelled() || server.isClosed()) {
                    break; // socket closed by the shutdown hook
                }
                Msg.warn(this, "Accept failed: " + e.getMessage());
                continue;
            }
            long id = clientIds.incrementAndGet();
            clientPool.submit(() -> handleClient(socket, id));
        }
    }

    private void handleClient(Socket socket, long clientId) {
        String peer = socket.getRemoteSocketAddress() + " #" + clientId;
        Msg.debug(this, "Client connected: " + peer);
        try (Socket s = socket;
             BufferedReader in = new BufferedReader(
                     new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8))) {
            s.setTcpNoDelay(true);
            OutputStream out = s.getOutputStream();
            String line;
            while ((line = readBoundedLine(in, maxRequestChars)) != null) {
                if (stopping || monitor.isCancelled()) {
                    break;
                }
                if (line == OVERSIZED) {
                    // The rest of the oversized line is still in flight and
                    // cannot be resynchronised cheaply: answer once and drop
                    // the connection.
                    Msg.warn(this, "Client " + peer + " sent a request line over "
                        + maxRequestChars + " chars; closing connection.");
                    writeLine(out, gson.toJson(RpcResponse.error("Request line exceeds "
                        + maxRequestChars + " characters (RPC_MAX_REQUEST_BYTES).")));
                    break;
                }
                if (line.trim().isEmpty()) {
                    continue;
                }
                writeLine(out, gson.toJson(process(line)));
            }
        } catch (IOException e) {
            // client went away: nothing actionable
        } finally {
            Msg.debug(this, "Client disconnected: " + peer);
        }
    }

    private int configuredMaxRequestChars() {
        try {
            int configured = Integer.parseInt(
                env("RPC_MAX_REQUEST_BYTES", String.valueOf(DEFAULT_MAX_REQUEST_CHARS)));
            return configured > 0 ? configured : DEFAULT_MAX_REQUEST_CHARS;
        } catch (NumberFormatException e) {
            Msg.warn(this, "Ignoring unparseable RPC_MAX_REQUEST_BYTES; using "
                + DEFAULT_MAX_REQUEST_CHARS);
            return DEFAULT_MAX_REQUEST_CHARS;
        }
    }

    /** Sentinel returned by {@link #readBoundedLine} for a line over the limit (compared by identity). */
    private static final String OVERSIZED = new String("<oversized>");

    /**
     * {@link BufferedReader#readLine} with an upper bound. The stock method
     * buffers until it sees a newline, so one client streaming bytes without
     * one grows the heap until the JVM dies (and with
     * {@code -XX:+ExitOnOutOfMemoryError} takes every checkout with it) — no
     * authentication required. Returns null at EOF, {@link #OVERSIZED} once
     * {@code max} chars arrive without a line terminator. Accepts LF and CRLF.
     */
    private static String readBoundedLine(BufferedReader in, int max) throws IOException {
        StringBuilder sb = new StringBuilder(256);
        while (true) {
            int c = in.read();
            if (c < 0) {
                return sb.length() == 0 ? null : sb.toString();
            }
            if (c == '\n') {
                int n = sb.length();
                if (n > 0 && sb.charAt(n - 1) == '\r') {
                    sb.setLength(n - 1);
                }
                return sb.toString();
            }
            if (sb.length() >= max) {
                return OVERSIZED;
            }
            sb.append((char) c);
        }
    }

    /** Parse one request line, dispatch to its handler, produce a response. */
    private RpcResponse process(String line) {
        JsonObject request;
        try {
            request = JsonParser.parseString(line).getAsJsonObject();
        } catch (Exception e) {
            return RpcResponse.error("Invalid JSON: " + e.getMessage());
        }
        if (!request.has("procedure") || request.get("procedure").isJsonNull()) {
            return RpcResponse.error("Missing required field 'procedure'.");
        }
        // A non-string "procedure" ({}, [1,2]) makes getAsString() throw; that
        // used to escape process() and drop the connection with no response.
        if (!request.get("procedure").isJsonPrimitive()) {
            return RpcResponse.error("Field 'procedure' must be a string.");
        }
        String procedure = request.get("procedure").getAsString();
        RpcProcedure handler = resolve(procedure);
        if (handler == null) {
            return RpcResponse.error("Unknown procedure: "
                + (procedure.length() <= 100 ? procedure : procedure.substring(0, 100) + "...") + ".");
        }
        // Log the call (procedure + brief args) on entry, then the outcome on exit,
        // so every request shows up as a pair of lines in the server log. The args
        // summary is bounded (RpcContext.BRIEF_VALUE_MAX chars per value) so a giant
        // comment or base64 blob can't blow up the log line. The id is from a
        // monotonic counter (requestIds) — Thread.currentThread().getId() looks
        // tempting but is recycled by the JVM, so a long-running bursty workload
        // makes the log look like it's unwinding when pool workers churn.
        long reqId = requestIds.incrementAndGet();
        Msg.info(this, "Rpc #" + reqId
                + " call " + procedure + " " + RpcContext.briefArgs(request));
        RpcResponse response;
        try {
            response = context.dispatch(handler, request); // serializes program access
            if (response == null) {
                response = RpcResponse.error("Internal error: handler returned no response.");
            }
        } catch (OutOfMemoryError oom) {
            throw oom; // let the OOM exit path (installOomExitHandler / JVM flag) take over
        } catch (Exception | StackOverflowError | LinkageError | AssertionError e) {
            response = errorFor(e);
        } catch (Error e) {
            // Parser-generated Errors (e.g. Ghidra's CParser TokenMgrError) are
            // input errors, not JVM failures. dispatch has already rolled back
            // and released the lock in its finally blocks.
            response = errorFor(e);
        }
        Msg.info(this, "Rpc #" + reqId
                + " done " + procedure + " " + (response.success ? "ok" : "error")
                + (response.success ? "" : ": " + briefError(response)));
        return response;
    }

    private static RpcResponse errorFor(Throwable t) {
        String msg = t.getMessage();
        return RpcResponse.error(msg != null && !msg.isEmpty() ? msg
            : "Internal error: " + t.getClass().getSimpleName());
    }

    /** Trim an error message for the done-line log (don't echo multi-KB messages). */
    private static String briefError(RpcResponse r) {
        if (r == null || r.error == null) {
            return "";
        }
        String s = r.error;
        return RpcContext.logSafe(s.length() <= 200 ? s : s.substring(0, 200) + "...");
    }

    /** Pre-registered handler, else reflectively load <pkg>.<procedure>Handler. */
    private RpcProcedure resolve(String procedure) {
        RpcProcedure cached = handlers.get(procedure);
        if (cached != null) {
            return cached;
        }
        try {
            Class<?> cls = Class.forName(HANDLER_PKG + "." + procedure + "Handler",
                    true, getClass().getClassLoader());
            if (RpcProcedure.class.isAssignableFrom(cls)) {
                RpcProcedure handler = (RpcProcedure) cls.getDeclaredConstructor().newInstance();
                handlers.put(procedure, handler);
                return handler;
            }
        } catch (Throwable ignored) {
            // no matching handler class
        }
        return null;
    }

    /** Register one handler per non-deprecated ghidra.app.cmd.function command. */
    private void registerHandlers() {
        register("CreateFunctionCmd", new procedures.ghidra.app.cmd.function.CreateFunctionCmdHandler());
        register("CreateMultipleFunctionsCmd", new procedures.ghidra.app.cmd.function.CreateMultipleFunctionsCmdHandler());
        register("CreateThunkFunctionCmd", new procedures.ghidra.app.cmd.function.CreateThunkFunctionCmdHandler());
        register("CreateExternalFunctionCmd", new procedures.ghidra.app.cmd.function.CreateExternalFunctionCmdHandler());
        register("CreateFunctionDefinitionCmd", new procedures.ghidra.app.cmd.function.CreateFunctionDefinitionCmdHandler());
        register("DeleteFunctionCmd", new procedures.ghidra.app.cmd.function.DeleteFunctionCmdHandler());
        register("MergeFunctions", new procedures.ghidra.app.cmd.function.MergeFunctionsHandler());
        register("SetFunctionNameCmd", new procedures.ghidra.app.cmd.function.SetFunctionNameCmdHandler());
        register("SetFunctionRepeatableCommentCmd", new procedures.ghidra.app.cmd.function.SetFunctionRepeatableCommentCmdHandler());
        register("SetReturnDataTypeCmd", new procedures.ghidra.app.cmd.function.SetReturnDataTypeCmdHandler());
        register("SetFunctionVarArgsCommand", new procedures.ghidra.app.cmd.function.SetFunctionVarArgsCommandHandler());
        register("SetFunctionPurgeCommand", new procedures.ghidra.app.cmd.function.SetFunctionPurgeCommandHandler());
        register("SetStackDepthChangeCommand", new procedures.ghidra.app.cmd.function.SetStackDepthChangeCommandHandler());
        register("RemoveStackDepthChangeCommand", new procedures.ghidra.app.cmd.function.RemoveStackDepthChangeCommandHandler());
        register("CallSites", new procedures.ghidra.app.cmd.function.CallSitesHandler());
        register("ApplyFunctionSignatureCmd", new procedures.ghidra.app.cmd.function.ApplyFunctionSignatureCmdHandler());
        register("ApplyFunctionDataTypesCmd", new procedures.ghidra.app.cmd.function.ApplyFunctionDataTypesCmdHandler());
        register("CaptureFunctionDataTypesCmd", new procedures.ghidra.app.cmd.function.CaptureFunctionDataTypesCmdHandler());
        register("UpdateFunctionCommand", new procedures.ghidra.app.cmd.function.UpdateFunctionCommandHandler());
        register("AddFunctionTagCmd", new procedures.ghidra.app.cmd.function.AddFunctionTagCmdHandler());
        register("RemoveFunctionTagCmd", new procedures.ghidra.app.cmd.function.RemoveFunctionTagCmdHandler());
        register("CreateFunctionTagCmd", new procedures.ghidra.app.cmd.function.CreateFunctionTagCmdHandler());
        register("DeleteFunctionTagCmd", new procedures.ghidra.app.cmd.function.DeleteFunctionTagCmdHandler());
        register("ChangeFunctionTagCmd", new procedures.ghidra.app.cmd.function.ChangeFunctionTagCmdHandler());
        register("SetVariableNameCmd", new procedures.ghidra.app.cmd.function.SetVariableNameCmdHandler());
        register("SetVariableDataTypeCmd", new procedures.ghidra.app.cmd.function.SetVariableDataTypeCmdHandler());
        register("RetypeDecompilerVariable", new procedures.ghidra.app.cmd.function.RetypeDecompilerVariableHandler());
        register("RenameDecompilerVariable", new procedures.ghidra.app.cmd.function.RenameDecompilerVariableHandler());
        register("SplitDecompilerVariable", new procedures.ghidra.app.cmd.function.SplitDecompilerVariableHandler());
        register("DecompilerVariableGroups", new procedures.ghidra.app.cmd.function.DecompilerVariableGroupsHandler());
        register("SetVariableCommentCmd", new procedures.ghidra.app.cmd.function.SetVariableCommentCmdHandler());
        register("DeleteVariableCmd", new procedures.ghidra.app.cmd.function.DeleteVariableCmdHandler());
        register("AddStackVarCmd", new procedures.ghidra.app.cmd.function.AddStackVarCmdHandler());
        register("AddRegisterVarCmd", new procedures.ghidra.app.cmd.function.AddRegisterVarCmdHandler());
        register("AddMemoryVarCmd", new procedures.ghidra.app.cmd.function.AddMemoryVarCmdHandler());
        register("FunctionStackAnalysisCmd", new procedures.ghidra.app.cmd.function.FunctionStackAnalysisCmdHandler());
        register("NewFunctionStackAnalysisCmd", new procedures.ghidra.app.cmd.function.NewFunctionStackAnalysisCmdHandler());
        register("FunctionPurgeAnalysisCmd", new procedures.ghidra.app.cmd.function.FunctionPurgeAnalysisCmdHandler());
        register("FunctionResultStateStackAnalysisCmd", new procedures.ghidra.app.cmd.function.FunctionResultStateStackAnalysisCmdHandler());
        register("DecompilerParameterIdCmd", new procedures.ghidra.app.cmd.function.DecompilerParameterIdCmdHandler());
        register("DecompilerSwitchAnalysisCmd", new procedures.ghidra.app.cmd.function.DecompilerSwitchAnalysisCmdHandler());
        register("DecompilerParallelConventionAnalysisCmd", new procedures.ghidra.app.cmd.function.DecompilerParallelConventionAnalysisCmdHandler());

        // Procedures outside procedures.ghidra.app.cmd.function are not found by the
        // reflection fallback, so they must be pre-registered here.
        register("FlatDecompilerAPI", new procedures.ghidra.app.decompiler.flatapi.FlatDecompilerAPIHandler());
        register("ProgramLoader", new procedures.ghidra.app.util.importer.ProgramLoaderHandler());
        register("Analyze", new procedures.ghidra.app.plugin.core.analysis.AnalyzeHandler());
        register("Disassemble", new procedures.ghidra.program.model.listing.DisassembleHandler());
        register("Listings", new procedures.ghidra.program.model.listing.ListingsHandler());
        // Unified function search (replaces FindFunctionsByName + FindFunctionsByTag,
        // adds address lookup). See FindFunctionHandler.java for dispatch rules.
        register("FindFunction", new procedures.ghidra.program.model.listing.FindFunctionHandler());
        // Signature readback straight from the Function object — no decompile
        // path involved. Companion to UpdateFunctionCommand; see
        // ShowFunctionHandler.java.
        register("ShowFunction", new procedures.ghidra.program.model.listing.ShowFunctionHandler());
        register("GetXrefs", new procedures.ghidra.program.model.listing.GetXrefsHandler());
        register("GetImports", new procedures.ghidra.program.model.listing.GetImportsHandler());
        register("GetExports", new procedures.ghidra.program.model.listing.GetExportsHandler());
        register("Callgraph", new procedures.ghidra.program.model.listing.CallgraphHandler());
        // Memory: static-memory labels (create/rename/delete/set-primary/list/lookup/get) + raw bytes.
        register("CreateLabel", new procedures.ghidra.program.model.listing.CreateLabelHandler());
        register("RenameLabel", new procedures.ghidra.program.model.listing.RenameLabelHandler());
        register("DeleteLabel", new procedures.ghidra.program.model.listing.DeleteLabelHandler());
        register("SetPrimary", new procedures.ghidra.program.model.listing.SetPrimaryLabelHandler());
        register("ListLabels", new procedures.ghidra.program.model.listing.ListLabelsHandler());
        register("ListData", new procedures.ghidra.program.model.listing.ListDataHandler());
        register("LookupLabel", new procedures.ghidra.program.model.listing.LookupLabelHandler());
        register("GetLabel", new procedures.ghidra.program.model.listing.GetLabelHandler());
        register("ReadBytes", new procedures.ghidra.program.model.listing.ReadBytesHandler());
        // Memory undefine: remove listing entries (Data/Instruction definitions)
        // at one or more addresses; bytes are preserved. Mirrors the GUI's
        // "Clear Code Bytes" action; useful for undoing an apply-type, fixing
        // accidental overlaps, or stripping disassembled instructions.
        register("ClearCodeUnits", new procedures.ghidra.program.model.listing.ClearCodeUnitsHandler());
        register("DisassembleCommand", new procedures.ghidra.app.cmd.disassemble.DisassembleCommandHandler());
        // Strings: substring/regex search over the program's defined-string set
        // (--query optional; empty = list all), point lookup at one address,
        // mutating DefineString for materializing a string at an address, and
        // DeleteString for clearing the Data type (bytes preserved).
        register("SearchStrings", new procedures.ghidra.program.model.listing.SearchStringsHandler());
        register("GetString", new procedures.ghidra.program.model.listing.GetStringHandler());
        register("DefineString", new procedures.ghidra.program.model.listing.DefineStringHandler());
        register("DeleteString", new procedures.ghidra.program.model.listing.DeleteStringHandler());
        register("ListFiles", new procedures.ghidra.framework.model.ListFilesHandler());
        register("FileMetadata", new procedures.ghidra.framework.model.FileMetadataHandler());
        register("DeleteFile", new procedures.ghidra.framework.model.DeleteFileHandler());
        // PurgeVersions deletes old revisions of a single file, keeping the
        // most recent N. Gated by GHIDRA_RPC_ADMIN_PASSWORD (handler overrides
        // requiresAdmin()=true). Project-level: no program open, no checkout,
        // no dispatcher transaction; mutates()=true so the dispatcher rejects
        // the call if GHIDRA_RPC_WRITE_PASSWORD is also set without a matching value.
        register("PurgeVersions", new procedures.ghidra.framework.model.PurgeVersionsHandler());

        // Data-type management: list / show / create / replace / edit / delete / apply.
        // Built-ins (path "/" + BuiltIns/ANSI_C/windows_vs archive) are rejected by
        // edit/delete. Create fails on a name collision; Replace uses
        // DataTypeConflictHandler.REPLACE_HANDLER (silently overwrites in place).
        register("ListDataTypes", new procedures.ghidra.program.model.data.ListDataTypesHandler());
        register("ShowDataType", new procedures.ghidra.program.model.data.ShowDataTypeHandler());
        register("CreateDataType", new procedures.ghidra.program.model.data.CreateDataTypeHandler());
        register("ReplaceDataType", new procedures.ghidra.program.model.data.ReplaceDataTypeHandler());
        register("EditDataType", new procedures.ghidra.program.model.data.EditDataTypeHandler());
        register("DeleteDataType", new procedures.ghidra.program.model.data.DeleteDataTypeHandler());
        register("ApplyDataType", new procedures.ghidra.program.model.data.ApplyDataTypeHandler());
        // Per-element field setters: set a struct/union field's comment, its
        // type, or its name. All three go through DataTypeOps.resolveFieldIndex
        // for the shared <name|@offset|N> field-spec convention. The type-level
        // description is set via the `description` field on EditDataType
        // (above) — typedefs reject setDescription with
        // UnsupportedOperationException, which the handler turns into a clear
        // "edit the underlying type instead" error.
        register("SetDataTypeFieldComment", new procedures.ghidra.program.model.data.SetDataTypeFieldCommentHandler());
        register("SetDataTypeVariantComment",
            new procedures.ghidra.program.model.data.SetDataTypeVariantCommentHandler());
        register("SetDataTypeFieldType", new procedures.ghidra.program.model.data.SetDataTypeFieldTypeHandler());
        register("SetDataTypeFieldName", new procedures.ghidra.program.model.data.SetDataTypeFieldNameHandler());

        // Comment operations: 6 types x 4 ops = 24 procedures. Five CodeUnit-level
        // types (EOL/PRE/POST/REPEATABLE/PLATE) operate on the CodeUnit at the given
        // address; DECOMPILER mirrors the GUI Decompiler window's "Comments > Set..."
        // (PLATE at a function entry, PRE elsewhere in a function). Set/Append use
        // SetCommentCmd / AppendCommentCmd, like the GUI dialog.
        register("EolGet", new procedures.ghidra.app.cmd.comments.EolGetHandler());
        register("EolSet", new procedures.ghidra.app.cmd.comments.EolSetHandler());
        register("EolAppend", new procedures.ghidra.app.cmd.comments.EolAppendHandler());
        register("EolClear", new procedures.ghidra.app.cmd.comments.EolClearHandler());
        register("PreGet", new procedures.ghidra.app.cmd.comments.PreGetHandler());
        register("PreSet", new procedures.ghidra.app.cmd.comments.PreSetHandler());
        register("PreAppend", new procedures.ghidra.app.cmd.comments.PreAppendHandler());
        register("PreClear", new procedures.ghidra.app.cmd.comments.PreClearHandler());
        register("PostGet", new procedures.ghidra.app.cmd.comments.PostGetHandler());
        register("PostSet", new procedures.ghidra.app.cmd.comments.PostSetHandler());
        register("PostAppend", new procedures.ghidra.app.cmd.comments.PostAppendHandler());
        register("PostClear", new procedures.ghidra.app.cmd.comments.PostClearHandler());
        register("PlateGet", new procedures.ghidra.app.cmd.comments.PlateGetHandler());
        register("PlateSet", new procedures.ghidra.app.cmd.comments.PlateSetHandler());
        register("PlateAppend", new procedures.ghidra.app.cmd.comments.PlateAppendHandler());
        register("PlateClear", new procedures.ghidra.app.cmd.comments.PlateClearHandler());
        register("RepeatableGet", new procedures.ghidra.app.cmd.comments.RepeatableGetHandler());
        register("RepeatableSet", new procedures.ghidra.app.cmd.comments.RepeatableSetHandler());
        register("RepeatableAppend", new procedures.ghidra.app.cmd.comments.RepeatableAppendHandler());
        register("RepeatableClear", new procedures.ghidra.app.cmd.comments.RepeatableClearHandler());
        register("DecompilerGet", new procedures.ghidra.app.cmd.comments.DecompilerGetHandler());
        register("DecompilerSet", new procedures.ghidra.app.cmd.comments.DecompilerSetHandler());
        register("DecompilerAppend", new procedures.ghidra.app.cmd.comments.DecompilerAppendHandler());
        register("DecompilerClear", new procedures.ghidra.app.cmd.comments.DecompilerClearHandler());
    }

    private void register(String procedure, RpcProcedure handler) {
        handlers.put(procedure, handler);
    }

    private static void writeLine(OutputStream out, String json) throws IOException {
        synchronized (out) {
            out.write(json.getBytes(StandardCharsets.UTF_8));
            out.write('\n');
            out.flush();
        }
    }

    private static String env(String key, String dflt) {
        String v = System.getenv(key);
        return (v == null || v.isEmpty()) ? dflt : v;
    }
}
