package com.dpi.pcap;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import com.dpi.model.PacketJob;

/**
 * Writes packets to a PCAP file.
 * Used by the output writer thread.
 */
public class PcapWriter implements Closeable {

    private OutputStream out;
    private boolean opened = false;

    public boolean open(String filename, byte[] globalHeader) {
        try {
            out = new BufferedOutputStream(new FileOutputStream(filename));
            out.write(globalHeader);
            opened = true;
            return true;
        } catch (IOException e) {
            System.err.println("Cannot open output file: " + filename + " - " + e.getMessage());
            return false;
        }
    }

    public synchronized void writePacket(PacketJob job) {
        if (!opened) return;
        try {
            // 16-byte packet header (little-endian, same as input)
            ByteBuffer buf = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
            buf.putInt((int) job.tsSec);
            buf.putInt((int) job.tsUsec);
            buf.putInt(job.data.length);
            buf.putInt(job.data.length);
            out.write(buf.array());
            out.write(job.data);
        } catch (IOException e) {
            System.err.println("Error writing packet: " + e.getMessage());
        }
    }

    public synchronized void writePacket(RawPacket raw) {
        if (!opened) return;
        try {
            ByteBuffer buf = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
            buf.putInt((int) raw.tsSec);
            buf.putInt((int) raw.tsUsec);
            buf.putInt((int) raw.inclLen);
            buf.putInt((int) raw.origLen);
            out.write(buf.array());
            out.write(raw.data);
        } catch (IOException e) {
            System.err.println("Error writing raw packet: " + e.getMessage());
        }
    }

    @Override
    public void close() {
        if (out != null) {
            try { out.close(); } catch (IOException ignored) {}
        }
        opened = false;
    }
}
