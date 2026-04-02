package com.dpi.model;

import java.util.Objects;

/**
 * Five-tuple uniquely identifying a network connection/flow.
 * Maps to C++ FiveTuple struct.
 */
public final class FiveTuple {
    public final int srcIp;    // stored as int (unsigned 32-bit treated as signed)
    public final int dstIp;
    public final int srcPort;  // 0-65535
    public final int dstPort;
    public final int protocol; // TCP=6, UDP=17

    public FiveTuple(int srcIp, int dstIp, int srcPort, int dstPort, int protocol) {
        this.srcIp    = srcIp;
        this.dstIp    = dstIp;
        this.srcPort  = srcPort;
        this.dstPort  = dstPort;
        this.protocol = protocol;
    }

    /** Create the reverse (bidirectional matching). */
    public FiveTuple reverse() {
        return new FiveTuple(dstIp, srcIp, dstPort, srcPort, protocol);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof FiveTuple t)) return false;
        return srcIp == t.srcIp && dstIp == t.dstIp &&
               srcPort == t.srcPort && dstPort == t.dstPort &&
               protocol == t.protocol;
    }

    @Override
    public int hashCode() {
        // Same boost-style hash-combining as C++ FiveTupleHash
        long h = 0;
        h = combine(h, Integer.toUnsignedLong(srcIp));
        h = combine(h, Integer.toUnsignedLong(dstIp));
        h = combine(h, srcPort);
        h = combine(h, dstPort);
        h = combine(h, protocol);
        return (int) h;
    }

    private static long combine(long h, long value) {
        h ^= Long.hashCode(value) + 0x9e3779b9L + (h << 6) + (h >> 2);
        return h;
    }

    @Override
    public String toString() {
        String proto = protocol == 6 ? "TCP" : protocol == 17 ? "UDP" : "?";
        return String.format("%s:%d -> %s:%d (%s)",
            ipToString(srcIp), srcPort,
            ipToString(dstIp), dstPort,
            proto);
    }

    /** Parse dotted-decimal IP string to int (network byte order compatible). */
    public static int parseIp(String ip) {
        int result = 0;
        int octet  = 0;
        int shift  = 0;
        for (int i = 0; i < ip.length(); i++) {
            char c = ip.charAt(i);
            if (c == '.') {
                result |= (octet << shift);
                shift += 8;
                octet = 0;
            } else if (c >= '0' && c <= '9') {
                octet = octet * 10 + (c - '0');
            }
        }
        return result | (octet << shift);
    }

    /** Convert int IP to dotted-decimal string. */
    public static String ipToString(int ip) {
        return ((ip >> 0) & 0xFF) + "." +
               ((ip >> 8) & 0xFF) + "." +
               ((ip >> 16) & 0xFF) + "." +
               ((ip >> 24) & 0xFF);
    }
}
