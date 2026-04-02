package com.dpi.engine;

import com.dpi.model.*;
import com.dpi.parser.PacketParser;
import com.dpi.parser.ParsedPacket;
import com.dpi.pcap.*;
import com.dpi.rules.RuleManager;
import com.dpi.tracker.ConnectionTracker;

import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/**
 * Main DPI Engine orchestrator.
 * Manages the Reader → LB → FP → OutputWriter pipeline.
 * Maps to C++ DPIEngine (dpi_mt.cpp / dpi_engine.cpp).
 *
 * Architecture:
 *   Reader thread → LB threads → FP threads → Output queue → Writer thread
 */
public class DpiEngine {

    // ── Configuration ─────────────────────────────────────────────────────────
    public static class Config {
        public int    numLbs    = 2;
        public int    fpsPerLb  = 2;
        public boolean verbose  = false;
        public String rulesFile = "";
    }

    // ── Pipeline components ───────────────────────────────────────────────────
    private final Config config;
    private final RuleManager rules;
    private final List<FastPath>     fps = new ArrayList<>();
    private final List<LoadBalancer> lbs = new ArrayList<>();

    private final BlockingQueue<PacketJob> outputQueue = new LinkedBlockingQueue<>(20_000);

    // ── Stats ─────────────────────────────────────────────────────────────────
    private final AtomicLong totalPackets = new AtomicLong();
    private final AtomicLong totalBytes   = new AtomicLong();
    private final AtomicLong tcpPackets   = new AtomicLong();
    private final AtomicLong udpPackets   = new AtomicLong();
    private final AtomicLong forwarded    = new AtomicLong();
    private final AtomicLong dropped      = new AtomicLong();

    // ── Per-app packet counts (guarded by appMutex) ───────────────────────────
    private final Map<AppType, Long>   appCounts    = new LinkedHashMap<>();
    private final Map<String, AppType> detectedSnis = new LinkedHashMap<>();
    private final Object               appMutex     = new Object();

    // ── Constructor ───────────────────────────────────────────────────────────

    public DpiEngine(Config config) {
        this.config = config;
        this.rules  = new RuleManager();

        int totalFps = config.numLbs * config.fpsPerLb;

        printBanner(config.numLbs, config.fpsPerLb, totalFps);

        // Create FP threads
        for (int i = 0; i < totalFps; i++) {
            final int fpId = i;
            fps.add(new FastPath(fpId, rules, (job, forward) -> {
                if (forward) {
                    forwarded.incrementAndGet();
                    outputQueue.offer(job);
                } else {
                    dropped.incrementAndGet();
                }
                // Record app stats
                ConnectionTracker ct = fps.get(fpId).getTracker();
                Connection conn = ct.get(job.tuple);
                if (conn != null) {
                    synchronized (appMutex) {
                        appCounts.merge(conn.appType, 1L, Long::sum);
                        if (!conn.sni.isEmpty()) {
                            detectedSnis.putIfAbsent(conn.sni, conn.appType);
                        }
                    }
                }
            }));
        }

        // Create LB threads, each owning a slice of FPs
        for (int lb = 0; lb < config.numLbs; lb++) {
            List<FastPath> slice = fps.subList(lb * config.fpsPerLb,
                                               lb * config.fpsPerLb + config.fpsPerLb);
            lbs.add(new LoadBalancer(lb, new ArrayList<>(slice)));
        }
    }

    // ── Rule API (delegate to RuleManager) ────────────────────────────────────

    public void blockIp(String ip)        { rules.blockIp(ip); }
    public void blockApp(String app)      { rules.blockApp(app); }
    public void blockApp(AppType app)     { rules.blockApp(app); }
    public void blockDomain(String dom)   { rules.blockDomain(dom); }
    public void blockPort(int port)       { rules.blockPort(port); }
    public boolean loadRules(String file) { return rules.loadRules(file); }
    public boolean saveRules(String file) { return rules.saveRules(file); }

    // ── Main processing entry point ────────────────────────────────────────────

    /**
     * Process input.pcap → output.pcap.
     * This is the main blocking call; it returns when all packets are processed.
     */
    public boolean process(String inputFile, String outputFile) {
        // Open input
        PcapReader reader = new PcapReader();
        if (!reader.open(inputFile)) return false;

        byte[] globalHeader = reader.getGlobalHeaderBytes();

        // Open output
        PcapWriter writer = new PcapWriter();
        if (!writer.open(outputFile, globalHeader)) {
            reader.close();
            return false;
        }

        // Start all threads
        fps.forEach(FastPath::start);
        lbs.forEach(LoadBalancer::start);

        // Output writer thread
        AtomicBoolean outputRunning = new AtomicBoolean(true);
        Thread outputThread = new Thread(() -> {
            while (outputRunning.get() || !outputQueue.isEmpty()) {
                try {
                    PacketJob job = outputQueue.poll(50, TimeUnit.MILLISECONDS);
                    if (job != null) writer.writePacket(job);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
            // Drain remaining
            PacketJob job;
            while ((job = outputQueue.poll()) != null) writer.writePacket(job);
        }, "OutputWriter");
        outputThread.setDaemon(true);
        outputThread.start();

        // ── Reader loop (main thread) ──
        System.out.println("[Reader] Processing packets...");
        RawPacket raw = new RawPacket();
        int pktId = 0;

        while (reader.readNextPacket(raw)) {
            ParsedPacket parsed = PacketParser.parse(raw);
            if (parsed == null) continue;
            if (!parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp)) continue;

            PacketJob job = buildJob(raw, parsed, pktId++);

            totalPackets.incrementAndGet();
            totalBytes.addAndGet(raw.data.length);
            if (parsed.hasTcp) tcpPackets.incrementAndGet();
            else if (parsed.hasUdp) udpPackets.incrementAndGet();

            // Hash tuple to select LB
            int lbIdx = Math.abs(job.tuple.hashCode()) % lbs.size();
            try {
                lbs.get(lbIdx).getInputQueue().put(job);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }

        System.out.println("[Reader] Done reading " + pktId + " packets");
        reader.close();

        // Let queues drain
        try { Thread.sleep(600); } catch (InterruptedException ignored) {}

        // Stop FP & LB threads
        lbs.forEach(LoadBalancer::stop);
        fps.forEach(FastPath::stop);

        // Stop output writer
        outputRunning.set(false);
        try { outputThread.join(3000); } catch (InterruptedException ignored) {}

        writer.close();

        printReport();
        return true;
    }

    // ── Build PacketJob from raw + parsed ─────────────────────────────────────

    private static PacketJob buildJob(RawPacket raw, ParsedPacket p, int id) {
        PacketJob job = new PacketJob();
        job.packetId  = id;
        job.tsSec     = raw.tsSec;
        job.tsUsec    = raw.tsUsec;
        job.data      = raw.data;
        job.tcpFlags  = p.tcpFlags;

        job.tuple = new FiveTuple(p.srcIpInt, p.dstIpInt, p.srcPort, p.dstPort, p.protocol);

        job.ethOffset       = 0;
        job.ipOffset        = 14;

        // IP header length
        if (raw.data.length > 14) {
            int ihl           = raw.data[14] & 0x0F;
            job.transportOffset = 14 + ihl * 4;

            if (p.hasTcp && raw.data.length > job.transportOffset + 12) {
                int tcpOff      = (raw.data[job.transportOffset + 12] >> 4) & 0x0F;
                job.payloadOffset = job.transportOffset + tcpOff * 4;
            } else if (p.hasUdp) {
                job.payloadOffset = job.transportOffset + 8;
            }

            if (job.payloadOffset < raw.data.length) {
                job.payloadLength = raw.data.length - job.payloadOffset;
            }
        }

        return job;
    }

    // ── Report ────────────────────────────────────────────────────────────────

    private void printReport() {
        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                      PROCESSING REPORT                        ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf( "║ Total Packets:      %12d                           ║%n", totalPackets.get());
        System.out.printf( "║ Total Bytes:        %12d                           ║%n", totalBytes.get());
        System.out.printf( "║ TCP Packets:        %12d                           ║%n", tcpPackets.get());
        System.out.printf( "║ UDP Packets:        %12d                           ║%n", udpPackets.get());
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf( "║ Forwarded:          %12d                           ║%n", forwarded.get());
        System.out.printf( "║ Dropped:            %12d                           ║%n", dropped.get());

        // Thread stats
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║ THREAD STATISTICS                                             ║");
        for (LoadBalancer lb : lbs) {
            System.out.printf("║   LB%d dispatched:   %12d                           ║%n",
                lb.getId(), lb.getDispatched());
        }
        for (FastPath fp : fps) {
            System.out.printf("║   FP%d processed:    %12d                           ║%n",
                fp.getId(), fp.getProcessed());
        }

        // App breakdown
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║                   APPLICATION BREAKDOWN                       ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");

        synchronized (appMutex) {
            long total = totalPackets.get();
            appCounts.entrySet().stream()
                .sorted(Map.Entry.<AppType, Long>comparingByValue().reversed())
                .forEach(e -> {
                    double pct = total > 0 ? 100.0 * e.getValue() / total : 0;
                    int bar = (int)(pct / 5);
                    String barStr = "#".repeat(Math.max(0, bar));
                    System.out.printf("║ %-15s %8d %5.1f%% %-20s  ║%n",
                        e.getKey().toDisplayString(), e.getValue(), pct, barStr);
                });
        }

        System.out.println("╚══════════════════════════════════════════════════════════════╝");

        synchronized (appMutex) {
            if (!detectedSnis.isEmpty()) {
                System.out.println("\n[Detected Domains/SNIs]");
                detectedSnis.forEach((sni, app) ->
                    System.out.println("  - " + sni + " -> " + app.toDisplayString()));
            }
        }
    }

    private static void printBanner(int numLbs, int fpsPerLb, int totalFps) {
        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║         DPI ENGINE v2.0 - Java Port (Multi-threaded)          ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf( "║ Load Balancers: %2d    FPs per LB: %2d    Total FPs: %2d        ║%n",
            numLbs, fpsPerLb, totalFps);
        System.out.println("╚══════════════════════════════════════════════════════════════╝");
        System.out.println();
    }

    public RuleManager getRules() { return rules; }
}
