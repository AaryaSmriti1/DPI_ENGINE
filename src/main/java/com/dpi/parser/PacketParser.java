package com.dpi.parser;

import com.dpi.pcap.RawPacket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Parses raw packet bytes into structured protocol fields.
 * Maps to C++ PacketParser.
 *
 * Ethernet (14 bytes) → IPv4 (20+ bytes) → TCP/UDP header → payload
 */
public class PacketParser {

    // ── EtherType constants ──
    public static final int ETHERTYPE_IPV4 = 0x0800;
    public static final int ETHERTYPE_IPV6 = 0x86DD;
    public static final int ETHERTYPE_ARP  = 0x0806;

    // ── Protocol numbers ──
    public static final int PROTO_ICMP = 1;
    public static final int PROTO_TCP  = 6;
    public static final int PROTO_UDP  = 17;

    // ── TCP flag bits ──
    public static final int TCP_FIN = 0x01;
    public static final int TCP_SYN = 0x02;
    public static final int TCP_RST = 0x04;
    public static final int TCP_PSH = 0x08;
    public static final int TCP_ACK = 0x10;
    public static final int TCP_URG = 0x20;

    /**
     * Parse a raw packet.
     * @return null on failure, or a filled ParsedPacket.
     */
    public static ParsedPacket parse(RawPacket raw) {
        if (raw == null || raw.data == null || raw.data.length < 14) return null;

        ParsedPacket p = new ParsedPacket();
        p.tsSec   = raw.tsSec;
        p.tsUsec  = raw.tsUsec;

        byte[] data = raw.data;
        int offset = 0;

        // ── Ethernet header (14 bytes) ──
        p.destMac  = macToString(data, 0);
        p.srcMac   = macToString(data, 6);
        p.etherType = readUint16BE(data, 12);
        offset = 14;

        if (p.etherType != ETHERTYPE_IPV4) {
            // Only handle IPv4 for now
            return p;
        }

        // ── IPv4 header ──
        if (data.length < offset + 20) return null;
        int versionIhl  = data[offset] & 0xFF;
        p.ipVersion     = (versionIhl >> 4) & 0xF;
        int ihl         = versionIhl & 0xF;
        int ipHeaderLen = ihl * 4;

        if (p.ipVersion != 4 || ipHeaderLen < 20 || data.length < offset + ipHeaderLen) return null;

        p.ttl      = data[offset + 8] & 0xFF;
        p.protocol = data[offset + 9] & 0xFF;

        // IPs stored in network byte order little-endian int
        p.srcIpInt  = readIpAsInt(data, offset + 12);
        p.dstIpInt  = readIpAsInt(data, offset + 16);
        p.srcIp     = intToIp(p.srcIpInt);
        p.dstIp     = intToIp(p.dstIpInt);
        p.hasIp     = true;
        offset     += ipHeaderLen;

        // ── Transport layer ──
        if (p.protocol == PROTO_TCP) {
            if (data.length < offset + 20) return null;
            p.srcPort    = readUint16BE(data, offset);
            p.dstPort    = readUint16BE(data, offset + 2);
            p.seqNumber  = readUint32BE(data, offset + 4);
            p.ackNumber  = readUint32BE(data, offset + 8);
            int dataOff  = (data[offset + 12] >> 4) & 0xF;
            int tcpHdrLen = dataOff * 4;
            p.tcpFlags   = data[offset + 13] & 0xFF;
            if (tcpHdrLen < 20 || data.length < offset + tcpHdrLen) return null;
            p.hasTcp   = true;
            offset    += tcpHdrLen;

        } else if (p.protocol == PROTO_UDP) {
            if (data.length < offset + 8) return null;
            p.srcPort = readUint16BE(data, offset);
            p.dstPort = readUint16BE(data, offset + 2);
            p.hasUdp  = true;
            offset   += 8;
        }

        // ── Payload ──
        if (offset < data.length) {
            p.payloadOffset = offset;
            p.payloadLength = data.length - offset;
        }

        return p;
    }

    // ── Byte-reading helpers ──

    public static int readUint16BE(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }

    public static long readUint32BE(byte[] data, int offset) {
        return ((long)(data[offset]     & 0xFF) << 24)
             | ((long)(data[offset + 1] & 0xFF) << 16)
             | ((long)(data[offset + 2] & 0xFF) << 8)
             |  (long)(data[offset + 3] & 0xFF);
    }

    /**
     * Read 4 IP bytes into an int stored the same way as C++ (LE packed).
     * Byte 0 → bits 0-7, Byte 1 → bits 8-15, etc.
     */
    public static int readIpAsInt(byte[] data, int offset) {
        return (data[offset]     & 0xFF)
             | ((data[offset + 1] & 0xFF) << 8)
             | ((data[offset + 2] & 0xFF) << 16)
             | ((data[offset + 3] & 0xFF) << 24);
    }

    public static String intToIp(int ip) {
        return ((ip)       & 0xFF) + "." +
               ((ip >> 8)  & 0xFF) + "." +
               ((ip >> 16) & 0xFF) + "." +
               ((ip >> 24) & 0xFF);
    }

    public static String macToString(byte[] data, int offset) {
        StringBuilder sb = new StringBuilder(17);
        for (int i = 0; i < 6; i++) {
            if (i > 0) sb.append(':');
            sb.append(String.format("%02x", data[offset + i] & 0xFF));
        }
        return sb.toString();
    }

    public static String protocolToString(int proto) {
        return switch (proto) {
            case PROTO_ICMP -> "ICMP";
            case PROTO_TCP  -> "TCP";
            case PROTO_UDP  -> "UDP";
            default -> "Unknown(" + proto + ")";
        };
    }

    public static String tcpFlagsToString(int flags) {
        StringBuilder sb = new StringBuilder();
        if ((flags & TCP_SYN) != 0) sb.append("SYN ");
        if ((flags & TCP_ACK) != 0) sb.append("ACK ");
        if ((flags & TCP_FIN) != 0) sb.append("FIN ");
        if ((flags & TCP_RST) != 0) sb.append("RST ");
        if ((flags & TCP_PSH) != 0) sb.append("PSH ");
        if ((flags & TCP_URG) != 0) sb.append("URG ");
        String s = sb.toString().trim();
        return s.isEmpty() ? "none" : s;
    }
}
