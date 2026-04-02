package com.dpi.engine;

import com.dpi.model.*;
import com.dpi.parser.*;
import com.dpi.pcap.*;
import com.dpi.rules.RuleManager;
import com.dpi.sni.*;

import java.util.*;

/**
 * Simple single-threaded DPI engine.
 * Equivalent of C++ main_working.cpp – great for learning and small captures.
 *
 * Flow:
 *   ReadPacket → Parse → FiveTuple lookup → SNI/Host extraction → BlockCheck → Forward/Drop
 */
public class SimpleDpiEngine {

    private final RuleManager rules = new RuleManager();
    private final Map<FiveTuple, FlowEntry> flows = new HashMap<>();

    // ── Flow entry (equivalent of C++ Flow struct) ─────────────────────────────
    private static class FlowEntry {
        FiveTuple tuple;
        AppType   appType  = AppType.UNKNOWN;
        String    sni      = "";
        long      packets  = 0;
        long      bytes    = 0;
        boolean   blocked  = false;
    }

    // ── Rule API ──────────────────────────────────────────────────────────────
    public void blockIp(String ip)       { rules.blockIp(ip); }
    public void blockApp(String app)     { rules.blockApp(app); }
    public void blockDomain(String dom)  { rules.blockDomain(dom); }

    // ── Process ───────────────────────────────────────────────────────────────
    public boolean process(String inputFile, String outputFile) {
        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                    DPI ENGINE v1.0 (Simple)                   ║");
        System.out.println("╚══════════════════════════════════════════════════════════════╝");
        System.out.println();

        PcapReader reader = new PcapReader();
        if (!reader.open(inputFile)) return false;

        PcapWriter writer = new PcapWriter();
        if (!writer.open(outputFile, reader.getGlobalHeaderBytes())) {
            reader.close();
            return false;
        }

        System.out.println("[DPI] Processing packets...");
        RawPacket raw = new RawPacket();
        long totalPackets = 0, forwarded = 0, dropped = 0;
        Map<AppType, Long> appStats = new LinkedHashMap<>();

        while (reader.readNextPacket(raw)) {
            totalPackets++;

            ParsedPacket parsed = PacketParser.parse(raw);
            if (parsed == null || !parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp)) continue;

            FiveTuple tuple = new FiveTuple(
                parsed.srcIpInt, parsed.dstIpInt,
                parsed.srcPort, parsed.dstPort, parsed.protocol);

            FlowEntry flow = flows.computeIfAbsent(tuple, k -> {
                FlowEntry f = new FlowEntry(); f.tuple = k; return f;
            });
            flow.packets++;
            flow.bytes += raw.data.length;

            // ── SNI extraction (HTTPS / TLS) ──────────────────────────────
            if ((flow.appType == AppType.UNKNOWN || flow.appType == AppType.HTTPS)
                && flow.sni.isEmpty() && parsed.hasTcp && parsed.dstPort == 443) {

                int[] offLen = payloadOffsets(raw.data, parsed);
                if (offLen[1] > 5) {
                    Optional<String> sni = SniExtractor.extract(raw.data, offLen[0], offLen[1]);
                    if (sni.isPresent()) {
                        flow.sni     = sni.get();
                        flow.appType = AppType.fromSni(sni.get());
                    }
                }
            }

            // ── HTTP Host extraction ──────────────────────────────────────
            if ((flow.appType == AppType.UNKNOWN || flow.appType == AppType.HTTP)
                && flow.sni.isEmpty() && parsed.hasTcp && parsed.dstPort == 80) {

                int[] offLen = payloadOffsets(raw.data, parsed);
                if (offLen[1] > 0) {
                    Optional<String> host = HttpHostExtractor.extract(raw.data, offLen[0], offLen[1]);
                    if (host.isPresent()) {
                        flow.sni     = host.get();
                        flow.appType = AppType.fromSni(host.get());
                    }
                }
            }

            // ── DNS classification ────────────────────────────────────────
            if (flow.appType == AppType.UNKNOWN &&
                (parsed.dstPort == 53 || parsed.srcPort == 53)) {
                flow.appType = AppType.DNS;
            }

            // ── Port-based fallback ───────────────────────────────────────
            if (flow.appType == AppType.UNKNOWN) {
                if (parsed.dstPort == 443) flow.appType = AppType.HTTPS;
                else if (parsed.dstPort == 80) flow.appType = AppType.HTTP;
            }

            // ── Blocking ──────────────────────────────────────────────────
            if (!flow.blocked) {
                flow.blocked = rules.isBlocked(tuple.srcIp, flow.appType, flow.sni);
                if (flow.blocked) {
                    System.out.printf("[BLOCKED] %s -> %s (%s%s)%n",
                        parsed.srcIp, parsed.dstIp,
                        flow.appType.toDisplayString(),
                        flow.sni.isEmpty() ? "" : ": " + flow.sni);
                }
            }

            appStats.merge(flow.appType, 1L, Long::sum);

            if (flow.blocked) {
                dropped++;
            } else {
                forwarded++;
                writer.writePacket(raw);
            }
        }

        reader.close();
        writer.close();

        // ── Report ────────────────────────────────────────────────────────
        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                      PROCESSING REPORT                       ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf( "║ Total Packets:      %10d                             ║%n", totalPackets);
        System.out.printf( "║ Forwarded:          %10d                             ║%n", forwarded);
        System.out.printf( "║ Dropped:            %10d                             ║%n", dropped);
        System.out.printf( "║ Active Flows:       %10d                             ║%n", flows.size());
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║                    APPLICATION BREAKDOWN                     ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");

        final long finalTotal = totalPackets;
        appStats.entrySet().stream()
            .sorted(Map.Entry.<AppType, Long>comparingByValue().reversed())
            .forEach(e -> {
                double pct = finalTotal > 0 ? 100.0 * e.getValue() / finalTotal : 0;
                int bar = (int)(pct / 5);
                System.out.printf("║ %-15s %8d %5.1f%% %-20s  ║%n",
                    e.getKey().toDisplayString(), e.getValue(), pct,
                    "#".repeat(Math.max(0, bar)));
            });

        System.out.println("╚══════════════════════════════════════════════════════════════╝");

        // Unique SNIs
        System.out.println("\n[Detected Applications/Domains]");
        flows.values().stream()
            .filter(f -> !f.sni.isEmpty())
            .sorted(Comparator.comparing(f -> f.sni))
            .forEach(f -> System.out.println("  - " + f.sni + " -> " + f.appType.toDisplayString()));

        System.out.println("\nOutput written to: " + outputFile);
        return true;
    }

    // ── Helper: calculate payload offset + length ─────────────────────────────
    private static int[] payloadOffsets(byte[] data, ParsedPacket p) {
        int off = 14; // Ethernet
        if (data.length <= 14) return new int[]{0, 0};
        int ihl = data[14] & 0x0F;
        off += ihl * 4;

        if (p.hasTcp && off + 12 < data.length) {
            int tcpOff = (data[off + 12] >> 4) & 0x0F;
            off += tcpOff * 4;
        } else if (p.hasUdp) {
            off += 8;
        }

        int len = off < data.length ? data.length - off : 0;
        return new int[]{off, len};
    }
}
