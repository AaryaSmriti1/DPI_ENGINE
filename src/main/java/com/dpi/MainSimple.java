package com.dpi;

import com.dpi.engine.SimpleDpiEngine;

/**
 * Main entry point – simple single-threaded DPI engine.
 * Equivalent of C++ main_working.cpp.
 */
public class MainSimple {

    public static void main(String[] args) {
        if (args.length < 2) {
            System.out.println("Usage: java -cp dpi-engine.jar com.dpi.MainSimple <input.pcap> <output.pcap> [options]");
            System.out.println("Options:");
            System.out.println("  --block-ip     <ip>");
            System.out.println("  --block-app    <app>    (YouTube, Facebook, ...)");
            System.out.println("  --block-domain <domain> (substring match)");
            System.out.println("Example:");
            System.out.println("  java -cp dpi-engine.jar com.dpi.MainSimple capture.pcap out.pcap --block-app YouTube");
            System.exit(1);
        }

        String inputFile  = args[0];
        String outputFile = args[1];
        SimpleDpiEngine engine = new SimpleDpiEngine();

        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--block-ip":     if (i+1 < args.length) engine.blockIp(args[++i]);     break;
                case "--block-app":    if (i+1 < args.length) engine.blockApp(args[++i]);    break;
                case "--block-domain": if (i+1 < args.length) engine.blockDomain(args[++i]); break;
                default: System.err.println("[MainSimple] Unknown option: " + args[i]);
            }
        }

        if (!engine.process(inputFile, outputFile)) {
            System.err.println("[MainSimple] Processing failed.");
            System.exit(1);
        }
    }
}
