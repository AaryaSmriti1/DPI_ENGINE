package com.dpi.rules;

import com.dpi.model.AppType;
import com.dpi.model.FiveTuple;

import java.io.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Thread-safe rule manager for blocking IPs, apps, domains, and ports.
 * Maps to C++ RuleManager.
 */
public class RuleManager {

    public enum BlockReasonType { IP, APP, DOMAIN, PORT }

    public record BlockReason(BlockReasonType type, String detail) {}

    // ── Rule sets (all concurrent-safe) ──
    private final Set<Integer>   blockedIps     = ConcurrentHashMap.newKeySet();
    private final Set<AppType>   blockedApps    = ConcurrentHashMap.newKeySet();
    private final Set<String>    blockedDomains = ConcurrentHashMap.newKeySet();
    private final List<String>   domainPatterns = new CopyOnWriteArrayList<>();
    private final Set<Integer>   blockedPorts   = ConcurrentHashMap.newKeySet();

    // ── IP ──
    public void blockIp(String ip) {
        blockedIps.add(FiveTuple.parseIp(ip));
        System.out.println("[Rules] Blocked IP: " + ip);
    }
    public void unblockIp(String ip)   { blockedIps.remove(FiveTuple.parseIp(ip)); }
    public boolean isIpBlocked(int ip) { return blockedIps.contains(ip); }

    // ── App ──
    public void blockApp(AppType app) {
        blockedApps.add(app);
        System.out.println("[Rules] Blocked app: " + app.toDisplayString());
    }
    public void blockApp(String appName) {
        for (AppType a : AppType.values()) {
            if (a.toDisplayString().equalsIgnoreCase(appName)) {
                blockApp(a);
                return;
            }
        }
        System.err.println("[Rules] Unknown app: " + appName);
    }
    public void unblockApp(AppType app)   { blockedApps.remove(app); }
    public boolean isAppBlocked(AppType a){ return blockedApps.contains(a); }

    // ── Domain ──
    public void blockDomain(String domain) {
        if (domain.contains("*")) {
            domainPatterns.add(domain);
        } else {
            blockedDomains.add(domain.toLowerCase());
        }
        System.out.println("[Rules] Blocked domain: " + domain);
    }
    public void unblockDomain(String domain) {
        if (domain.contains("*")) {
            domainPatterns.remove(domain);
        } else {
            blockedDomains.remove(domain.toLowerCase());
        }
    }
    public boolean isDomainBlocked(String domain) {
        if (domain == null || domain.isEmpty()) return false;
        String lower = domain.toLowerCase();
        if (blockedDomains.contains(lower)) return true;
        for (String pattern : domainPatterns) {
            if (matchesWildcard(lower, pattern.toLowerCase())) return true;
        }
        // substring match (same as simple version)
        for (String d : blockedDomains) {
            if (lower.contains(d)) return true;
        }
        return false;
    }

    // ── Port ──
    public void blockPort(int port) {
        blockedPorts.add(port);
        System.out.println("[Rules] Blocked port: " + port);
    }
    public void unblockPort(int port)      { blockedPorts.remove(port); }
    public boolean isPortBlocked(int port) { return blockedPorts.contains(port); }

    // ── Combined check ──
    public Optional<BlockReason> shouldBlock(int srcIp, int dstPort, AppType app, String domain) {
        if (isIpBlocked(srcIp))
            return Optional.of(new BlockReason(BlockReasonType.IP, FiveTuple.ipToString(srcIp)));
        if (isPortBlocked(dstPort))
            return Optional.of(new BlockReason(BlockReasonType.PORT, String.valueOf(dstPort)));
        if (isAppBlocked(app))
            return Optional.of(new BlockReason(BlockReasonType.APP, app.toDisplayString()));
        if (isDomainBlocked(domain))
            return Optional.of(new BlockReason(BlockReasonType.DOMAIN, domain));
        return Optional.empty();
    }

    /** Simple boolean check (for lightweight callers). */
    public boolean isBlocked(int srcIp, AppType app, String sni) {
        return shouldBlock(srcIp, 0, app, sni).isPresent();
    }

    // ── Persistence ──
    public boolean saveRules(String filename) {
        try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
            pw.println("[BLOCKED_IPS]");
            blockedIps.forEach(ip -> pw.println(FiveTuple.ipToString(ip)));
            pw.println("\n[BLOCKED_APPS]");
            blockedApps.forEach(a -> pw.println(a.toDisplayString()));
            pw.println("\n[BLOCKED_DOMAINS]");
            blockedDomains.forEach(pw::println);
            domainPatterns.forEach(pw::println);
            pw.println("\n[BLOCKED_PORTS]");
            blockedPorts.forEach(pw::println);
            System.out.println("[RuleManager] Rules saved to: " + filename);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    public boolean loadRules(String filename) {
        try (BufferedReader br = new BufferedReader(new FileReader(filename))) {
            String section = "";
            String line;
            while ((line = br.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty()) continue;
                if (line.startsWith("[")) { section = line; continue; }
                switch (section) {
                    case "[BLOCKED_IPS]"     -> blockIp(line);
                    case "[BLOCKED_APPS]"    -> blockApp(line);
                    case "[BLOCKED_DOMAINS]" -> blockDomain(line);
                    case "[BLOCKED_PORTS]"   -> blockPort(Integer.parseInt(line));
                }
            }
            System.out.println("[RuleManager] Rules loaded from: " + filename);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    public RuleStats getStats() {
        return new RuleStats(blockedIps.size(), blockedApps.size(),
            blockedDomains.size() + domainPatterns.size(), blockedPorts.size());
    }

    public record RuleStats(int blockedIps, int blockedApps, int blockedDomains, int blockedPorts) {}

    // ── Wildcard helper (*.example.com) ──
    private static boolean matchesWildcard(String domain, String pattern) {
        if (pattern.startsWith("*.")) {
            String suffix = pattern.substring(1); // .example.com
            if (domain.endsWith(suffix)) return true;
            if (domain.equals(pattern.substring(2))) return true;
        }
        return false;
    }
}
