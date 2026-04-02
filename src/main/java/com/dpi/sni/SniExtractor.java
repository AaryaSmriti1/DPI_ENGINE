package com.dpi.sni;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Extracts Server Name Indication (SNI) from TLS Client Hello packets.
 * Maps to C++ SNIExtractor.
 *
 * TLS record → Handshake layer → ClientHello → Extensions → SNI (type 0x0000)
 */
public class SniExtractor {

    private static final int CONTENT_TYPE_HANDSHAKE = 0x16;
    private static final int HANDSHAKE_CLIENT_HELLO = 0x01;
    private static final int EXTENSION_SNI          = 0x0000;
    private static final int SNI_TYPE_HOSTNAME      = 0x00;

    /**
     * @param payload  TCP payload bytes starting at offset 0
     * @param length   usable length
     * @return hostname string, or empty Optional if not found
     */
    public static Optional<String> extract(byte[] payload, int offset, int length) {
        if (!isTlsClientHello(payload, offset, length)) return Optional.empty();

        // Skip TLS record header (5 bytes)
        int pos = offset + 5;

        // Handshake header: type(1) + length(3)
        pos += 4; // skip type + 24-bit length

        // ClientHello body:
        pos += 2;  // client version
        pos += 32; // random

        // Session ID
        if (pos >= offset + length) return Optional.empty();
        int sessionIdLen = payload[pos] & 0xFF;
        pos += 1 + sessionIdLen;

        // Cipher suites
        if (pos + 2 > offset + length) return Optional.empty();
        int cipherLen = readUint16(payload, pos);
        pos += 2 + cipherLen;

        // Compression methods
        if (pos >= offset + length) return Optional.empty();
        int compLen = payload[pos] & 0xFF;
        pos += 1 + compLen;

        // Extensions total length
        if (pos + 2 > offset + length) return Optional.empty();
        int extTotalLen = readUint16(payload, pos);
        pos += 2;

        int extEnd = Math.min(pos + extTotalLen, offset + length);

        // Walk extensions
        while (pos + 4 <= extEnd) {
            int extType = readUint16(payload, pos);
            int extLen  = readUint16(payload, pos + 2);
            pos += 4;

            if (pos + extLen > extEnd) break;

            if (extType == EXTENSION_SNI) {
                // SNI list length (2) + SNI type (1) + SNI length (2) + value
                if (extLen < 5) break;
                // int sniListLen = readUint16(payload, pos);  // not needed
                int sniType   = payload[pos + 2] & 0xFF;
                int sniLen    = readUint16(payload, pos + 3);
                if (sniType != SNI_TYPE_HOSTNAME) break;
                if (sniLen > extLen - 5) break;

                return Optional.of(new String(payload, pos + 5, sniLen, StandardCharsets.US_ASCII));
            }
            pos += extLen;
        }
        return Optional.empty();
    }

    public static boolean isTlsClientHello(byte[] payload, int offset, int length) {
        if (length < 9) return false;
        if ((payload[offset] & 0xFF) != CONTENT_TYPE_HANDSHAKE) return false;
        int version = readUint16(payload, offset + 1);
        if (version < 0x0300 || version > 0x0304) return false;
        int recordLen = readUint16(payload, offset + 3);
        if (recordLen > length - 5) return false;
        if ((payload[offset + 5] & 0xFF) != HANDSHAKE_CLIENT_HELLO) return false;
        return true;
    }

    static int readUint16(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }
}
