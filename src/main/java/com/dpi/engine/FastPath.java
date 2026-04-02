package com.dpi.engine;

import com.dpi.model.*;
import com.dpi.parser.PacketParser;
import com.dpi.rules.RuleManager;
import com.dpi.sni.*;
import com.dpi.tracker.ConnectionTracker;

import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;

/**
 * Fast Path processor thread – one per FP.
 * Receives packets from its input queue, runs DPI, applies rules,
 * and calls the output callback.
 * Maps to C++ FastPathProcessor.
 */
public class FastPath implements Runnable {

    private final int id;
    private final RuleManager rules;
    private final BiConsumer<PacketJob, Boolean> outputCallback; // Boolean = forward?
    private final ConnectionTracker tracker;

    private final BlockingQueue<PacketJob> inputQueue = new LinkedBlockingQueue<>(10_000);
    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread thread;

    // Stats
    private final AtomicLong processed  = new AtomicLong();
    private final AtomicLong forwarded  = new AtomicLong();
    private final AtomicLong dropped    = new AtomicLong();
    private final AtomicLong sniHits    = new AtomicLong();

    public FastPath(int id, RuleManager rules, BiConsumer<PacketJob, Boolean> outputCallback) {
        this.id             = id;
        this.rules          = rules;
        this.outputCallback = outputCallback;
        this.tracker        = new ConnectionTracker(id);
    }

    // ── Lifecycle ─────────────────────────────────────────────────────────────

    public void start() {
        running.set(true);
        thread = new Thread(this, "FP-" + id);
        thread.setDaemon(true);
        thread.start();
        System.out.println("[FP" + id + "] Started");
    }

    public void stop() {
        running.set(false);
        if (thread != null) {
            thread.interrupt();
            try { thread.join(2000); } catch (InterruptedException ignored) {}
        }
        System.out.println("[FP" + id + "] Stopped (processed " + processed.get() + " packets)");
    }

    @Override
    public void run() {
        int cleanupCounter = 0;
        while (running.get()) {
            try {
                PacketJob job = inputQueue.poll(100, TimeUnit.MILLISECONDS);
                if (job == null) {
                    // Periodic stale-connection cleanup every ~30s of idle
                    if (++cleanupCounter > 300) {
                        tracker.cleanupStale(Duration.ofSeconds(300));
                        cleanupCounter = 0;
                    }
                    continue;
                }
                processPacket(job);
                processed.incrementAndGet();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    // ── Core processing ───────────────────────────────────────────────────────

    private void processPacket(PacketJob job) {
        Connection conn = tracker.getOrCreate(job.tuple);
        tracker.update(conn, job.data.length, true);

        // Update TCP state
        if (job.tuple.protocol == PacketParser.PROTO_TCP) {
            updateTcpState(conn, job.tcpFlags);
        }

        // Already blocked? drop immediately
        if (conn.state == Connection.State.BLOCKED) {
            dropped.incrementAndGet();
            outputCallback.accept(job, false);
            return;
        }

        // DPI classification if not done yet
        if (!conn.classified && job.payloadLength > 0) {
            inspect(job, conn);
        }

        // Rule check
        Optional<RuleManager.BlockReason> reason = rules.shouldBlock(
            job.tuple.srcIp, job.tuple.dstPort, conn.appType, conn.sni);

        if (reason.isPresent()) {
            System.out.printf("[FP%d] BLOCKED (%s: %s)%n",
                id, reason.get().type(), reason.get().detail());
            tracker.block(conn);
            dropped.incrementAndGet();
            outputCallback.accept(job, false);
        } else {
            forwarded.incrementAndGet();
            outputCallback.accept(job, true);
        }
    }

    private void inspect(PacketJob job, Connection conn) {
        byte[] data = job.data;
        int off = job.payloadOffset;
        int len = job.payloadLength;

        if (off < 0 || off >= data.length || len <= 0) return;
        len = Math.min(len, data.length - off);

        // 1. TLS SNI (port 443 or looks like TLS)
        if ((job.tuple.dstPort == 443 || len >= 50) && len > 5) {
            Optional<String> sni = SniExtractor.extract(data, off, len);
            if (sni.isPresent()) {
                sniHits.incrementAndGet();
                AppType app = AppType.fromSni(sni.get());
                tracker.classify(conn, app, sni.get());
                return;
            }
        }

        // 2. HTTP Host (port 80)
        if (job.tuple.dstPort == 80 && len > 10) {
            Optional<String> host = HttpHostExtractor.extract(data, off, len);
            if (host.isPresent()) {
                AppType app = AppType.fromSni(host.get());
                tracker.classify(conn, app, host.get());
                return;
            }
        }

        // 3. DNS (port 53)
        if (job.tuple.dstPort == 53 || job.tuple.srcPort == 53) {
            Optional<String> domain = DnsExtractor.extractQuery(data, off, len);
            if (domain.isPresent()) {
                tracker.classify(conn, AppType.DNS, domain.get());
                return;
            }
        }

        // 4. Port-based fallback (don't mark as fully classified)
        if (job.tuple.dstPort == 443 && conn.appType == AppType.UNKNOWN) {
            conn.appType = AppType.HTTPS;
        } else if (job.tuple.dstPort == 80 && conn.appType == AppType.UNKNOWN) {
            conn.appType = AppType.HTTP;
        }
    }

    private void updateTcpState(Connection conn, int flags) {
        if ((flags & PacketParser.TCP_SYN) != 0) {
            if ((flags & PacketParser.TCP_ACK) != 0) conn.synAckSeen = true;
            else conn.synSeen = true;
        }
        if (conn.synSeen && conn.synAckSeen && (flags & PacketParser.TCP_ACK) != 0) {
            if (conn.state == Connection.State.NEW)
                conn.state = Connection.State.ESTABLISHED;
        }
        if ((flags & PacketParser.TCP_FIN) != 0) conn.finSeen = true;
        if ((flags & PacketParser.TCP_RST) != 0) conn.state = Connection.State.CLOSED;
        if (conn.finSeen && (flags & PacketParser.TCP_ACK) != 0)
            conn.state = Connection.State.CLOSED;
    }

    // ── Accessors ─────────────────────────────────────────────────────────────

    public BlockingQueue<PacketJob> getInputQueue() { return inputQueue; }
    public ConnectionTracker       getTracker()     { return tracker; }
    public int                     getId()          { return id; }
    public long                    getProcessed()   { return processed.get(); }
    public long                    getForwarded()   { return forwarded.get(); }
    public long                    getDropped()     { return dropped.get(); }
    public long                    getSniHits()     { return sniHits.get(); }
}
