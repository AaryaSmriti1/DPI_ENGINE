package com.dpi.parser;

/**
 * Human-readable parsed representation of a network packet.
 * Maps to C++ ParsedPacket struct.
 */
public class ParsedPacket {
    // Timestamps
    public long   tsSec;
    public long   tsUsec;

    // Ethernet
    public String srcMac;
    public String destMac;
    public int    etherType;

    // IP
    public boolean hasIp   = false;
    public int     ipVersion;
    public String  srcIp;
    public String  dstIp;
    public int     srcIpInt;  // raw int for FiveTuple / Rules
    public int     dstIpInt;
    public int     protocol;
    public int     ttl;

    // Transport
    public boolean hasTcp  = false;
    public boolean hasUdp  = false;
    public int     srcPort;
    public int     dstPort;
    public int     tcpFlags;
    public long    seqNumber;
    public long    ackNumber;

    // Payload
    public int payloadOffset = 0;
    public int payloadLength = 0;
}
