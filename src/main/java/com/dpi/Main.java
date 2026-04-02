package com.dpi;

import com.dpi.engine.DpiEngine;
import java.util.ArrayList;

/**
 * Main entry point – multi-threaded DPI engine.
 * Equivalent of C++ main() in dpi_mt.cpp / main_dpi.cpp.
 */
public class Main {

    private static void printUsage() {
        System.out.println("\n╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║         DPI ENGINE v2.0 - Java Port (Multi-threaded)          ║");
        System.out.println("╚══════════════════════════════════════════════════════════════╝\n");
        System.out.println("Usage: java -cp dpi-engine.jar com.dpi.Main <input.pcap> <output.pcap> [options]\n");
        System.out.println("Options:");
        System.out.println("  --block-ip     <ip>       Block all traffic from this source IP");
        System.out.println("  --block-app    <app>      Block application (YouTube, Facebook, TikTok, ...)");
        System.out.println("  --block-domain <domain>   Block domain (substring or wildcard *.example.com)");
        System.out.println("  --block-port   <port>     Block destination port number");
        System.out.println("  --rules        <file>     Load blocking rules from a file");
        System.out.println("  --lbs          <n>        Number of load-balancer threads (default: 2)");
        System.out.println("  --fps          <n>        FP threads per LB (default: 2)");
        System.out.println("  --verbose                 Enable verbose output\n");
        System.out.println("Supported apps:");
        System.out.println("  Google, YouTube, Facebook, Instagram, Twitter, Netflix, Amazon,");
        System.out.println("  Microsoft, Apple, WhatsApp, Telegram, TikTok, Spotify, Zoom, Discord, GitHub\n");
        System.out.println("Examples:");
        System.out.println("  java -cp dpi-engine.jar com.dpi.Main capture.pcap filtered.pcap");
        System.out.println("  java -cp dpi-engine.jar com.dpi.Main capture.pcap out.pcap --block-app YouTube");
        System.out.println("  java -cp dpi-engine.jar com.dpi.Main capture.pcap out.pcap --block-ip 192.168.1.50 --block-domain tiktok");
        System.out.println("  java -cp dpi-engine.jar com.dpi.Main capture.pcap out.pcap --lbs 4 --fps 4\n");
    }

    public static void main(String[] args) {
        if (args.length < 2) { printUsage(); System.exit(1); }

        String inputFile  = args[0];
        String outputFile = args[1];

        DpiEngine.Config   cfg          = new DpiEngine.Config();
        ArrayList<String>  blockIps     = new ArrayList<>();
        ArrayList<String>  blockApps    = new ArrayList<>();
        ArrayList<String>  blockDomains = new ArrayList<>();
        ArrayList<Integer> blockPorts   = new ArrayList<>();
        String rulesFile = "";

        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--block-ip":     if (i+1 < args.length) blockIps.add(args[++i]);                            break;
                case "--block-app":    if (i+1 < args.length) blockApps.add(args[++i]);                           break;
                case "--block-domain": if (i+1 < args.length) blockDomains.add(args[++i]);                        break;
                case "--block-port":   if (i+1 < args.length) blockPorts.add(Integer.parseInt(args[++i]));        break;
                case "--rules":        if (i+1 < args.length) rulesFile = args[++i];                              break;
                case "--lbs":          if (i+1 < args.length) cfg.numLbs   = Integer.parseInt(args[++i]);         break;
                case "--fps":          if (i+1 < args.length) cfg.fpsPerLb = Integer.parseInt(args[++i]);         break;
                case "--verbose":      cfg.verbose = true;                                                         break;
                case "--help": case "-h": printUsage(); System.exit(0);                                            break;
                default: System.err.println("[Main] Unknown option: " + args[i]);
            }
        }

        DpiEngine engine = new DpiEngine(cfg);
        if (!rulesFile.isEmpty()) engine.loadRules(rulesFile);
        for (String ip  : blockIps)     engine.blockIp(ip);
        for (String app : blockApps)    engine.blockApp(app);
        for (String dom : blockDomains) engine.blockDomain(dom);
        for (int    p   : blockPorts)   engine.blockPort(p);

        if (!engine.process(inputFile, outputFile)) {
            System.err.println("[Main] Processing failed.");
            System.exit(1);
        }
        System.out.println("\nOutput written to: " + outputFile);
    }
}
