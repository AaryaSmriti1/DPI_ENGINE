package com.dpi.pcap;

/**
 * A single raw packet read from a PCAP file.
 * Maps to C++ RawPacket.
 */
public class RawPacket {
    public long   tsSec;
    public long   tsUsec;
    public long   inclLen;
    public long   origLen;
    public byte[] data;
}
