package com.dpi.sni;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Extracts queried domain from a DNS request packet.
 * Maps to C++ DNSExtractor.
 */
public class DnsExtractor {

    public static boolean isDnsQuery(byte[] payload, int offset, int length) {
        if (length < 12) return false;
        // QR bit (byte 2, bit 7) should be 0 for query
        if ((payload[offset + 2] & 0x80) != 0) return false;
        // QDCOUNT (bytes 4-5) should be > 0
        int qdCount = ((payload[offset + 4] & 0xFF) << 8) | (payload[offset + 5] & 0xFF);
        return qdCount > 0;
    }

    public static Optional<String> extractQuery(byte[] payload, int offset, int length) {
        if (!isDnsQuery(payload, offset, length)) return Optional.empty();

        // DNS question starts at byte 12
        int pos = offset + 12;
        StringBuilder domain = new StringBuilder();

        while (pos < offset + length) {
            int labelLen = payload[pos] & 0xFF;
            if (labelLen == 0) break;
            if (labelLen > 63) break; // compression pointer

            pos++;
            if (pos + labelLen > offset + length) break;

            if (domain.length() > 0) domain.append('.');
            domain.append(new String(payload, pos, labelLen, StandardCharsets.US_ASCII));
            pos += labelLen;
        }

        return domain.length() == 0 ? Optional.empty() : Optional.of(domain.toString());
    }
}
