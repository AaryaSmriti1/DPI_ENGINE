package com.dpi.model;

/**
 * Self-contained packet wrapper passed through the processing pipeline.
 * Maps to C++ PacketJob / Packet structs.
 */
public class PacketJob {
    public int    packetId;
    public FiveTuple tuple;
    public byte[] data;       // full raw bytes including all headers
    public long   tsSec;
    public long   tsUsec;
    public int    tcpFlags;

    // Byte offsets within data[]
    public int ethOffset       = 0;
    public int ipOffset        = 14;
    public int transportOffset = 0;
    public int payloadOffset   = 0;
    public int payloadLength   = 0;

    public PacketJob() {}

    /** Convenience: get payload slice without copying (if possible). */
    public byte[] getPayload() {
        if (payloadLength <= 0 || payloadOffset >= data.length) return new byte[0];
        int len = Math.min(payloadLength, data.length - payloadOffset);
        byte[] payload = new byte[len];
        System.arraycopy(data, payloadOffset, payload, 0, len);
        return payload;
    }
}
