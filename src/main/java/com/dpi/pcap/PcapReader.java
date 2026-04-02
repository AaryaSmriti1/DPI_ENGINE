package com.dpi.pcap;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Reads PCAP files from disk.
 * Maps to C++ PcapReader.
 *
 * PCAP global header: 24 bytes
 * PCAP packet header: 16 bytes per packet
 */
public class PcapReader implements Closeable {

    // ── PCAP magic numbers ──
    private static final int MAGIC_NATIVE  = 0xa1b2c3d4;
    private static final int MAGIC_SWAPPED = 0xd4c3b2a1;

    // ── Global header fields ──
    private int     magicNumber;
    private int     versionMajor;
    private int     versionMinor;
    private long    snaplen;
    private long    network;

    private boolean needsByteSwap = false;
    private DataInputStream in;
    private boolean opened = false;

    // ═════════════════════════════════════════════
    // Public API
    // ═════════════════════════════════════════════

    public boolean open(String filename) {
        try {
            in = new DataInputStream(new BufferedInputStream(new FileInputStream(filename)));
        } catch (FileNotFoundException e) {
            System.err.println("Error: Could not open file: " + filename);
            return false;
        }

        // Read global header (24 bytes)
        try {
            byte[] hdrBytes = in.readNBytes(24);
            if (hdrBytes.length < 24) {
                System.err.println("Error: Could not read PCAP global header");
                return false;
            }

            ByteBuffer buf = ByteBuffer.wrap(hdrBytes).order(ByteOrder.LITTLE_ENDIAN);
            magicNumber = buf.getInt();

            if (magicNumber == MAGIC_NATIVE) {
                needsByteSwap = false;
            } else if (Integer.reverseBytes(magicNumber) == MAGIC_NATIVE) {
                needsByteSwap = true;
                buf.order(ByteOrder.BIG_ENDIAN).rewind();
                magicNumber = buf.getInt(); // re-read
            } else {
                System.err.printf("Error: Invalid PCAP magic number: 0x%08X%n", magicNumber);
                return false;
            }

            ByteOrder order = needsByteSwap ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN;
            buf = ByteBuffer.wrap(hdrBytes).order(order);
            buf.getInt(); // magic
            versionMajor = buf.getShort() & 0xFFFF;
            versionMinor = buf.getShort() & 0xFFFF;
            buf.getInt(); // thiszone
            buf.getInt(); // sigfigs
            snaplen = Integer.toUnsignedLong(buf.getInt());
            network = Integer.toUnsignedLong(buf.getInt());

            System.out.println("Opened PCAP file: " + filename);
            System.out.printf("  Version: %d.%d%n", versionMajor, versionMinor);
            System.out.printf("  Snaplen: %d bytes%n", snaplen);
            System.out.printf("  Link type: %d%s%n", network, network == 1 ? " (Ethernet)" : "");

            opened = true;
            return true;
        } catch (IOException e) {
            System.err.println("Error reading PCAP header: " + e.getMessage());
            return false;
        }
    }

    /**
     * Read the next packet into rawPacket.
     * @return false when no more packets or on error.
     */
    public boolean readNextPacket(RawPacket rawPacket) {
        if (!opened) return false;

        try {
            // Packet header: 16 bytes
            byte[] phdrBytes = in.readNBytes(16);
            if (phdrBytes.length < 16) return false;

            ByteOrder order = needsByteSwap ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN;
            ByteBuffer buf = ByteBuffer.wrap(phdrBytes).order(order);

            rawPacket.tsSec   = Integer.toUnsignedLong(buf.getInt());
            rawPacket.tsUsec  = Integer.toUnsignedLong(buf.getInt());
            rawPacket.inclLen = Integer.toUnsignedLong(buf.getInt());
            rawPacket.origLen = Integer.toUnsignedLong(buf.getInt());

            if (rawPacket.inclLen > snaplen || rawPacket.inclLen > 65535) {
                System.err.println("Error: Invalid packet length: " + rawPacket.inclLen);
                return false;
            }

            rawPacket.data = in.readNBytes((int) rawPacket.inclLen);
            return rawPacket.data.length == (int) rawPacket.inclLen;
        } catch (EOFException e) {
            return false;
        } catch (IOException e) {
            return false;
        }
    }

    /** Get a byte[] snapshot of the global header for writing to output. */
    public byte[] getGlobalHeaderBytes() {
        ByteOrder order = needsByteSwap ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN;
        ByteBuffer buf = ByteBuffer.allocate(24).order(order);
        buf.putInt(magicNumber);
        buf.putShort((short) versionMajor);
        buf.putShort((short) versionMinor);
        buf.putInt(0); // thiszone
        buf.putInt(0); // sigfigs
        buf.putInt((int) snaplen);
        buf.putInt((int) network);
        return buf.array();
    }

    public boolean isOpen() { return opened; }

    @Override
    public void close() {
        if (in != null) {
            try { in.close(); } catch (IOException ignored) {}
        }
        opened = false;
    }
}
