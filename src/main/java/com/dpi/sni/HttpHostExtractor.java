package com.dpi.sni;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Extracts Host header from plain HTTP requests.
 * Maps to C++ HTTPHostExtractor.
 */
public class HttpHostExtractor {

    private static final byte[][] HTTP_METHODS = {
        "GET ".getBytes(StandardCharsets.US_ASCII),
        "POST".getBytes(StandardCharsets.US_ASCII),
        "PUT ".getBytes(StandardCharsets.US_ASCII),
        "HEAD".getBytes(StandardCharsets.US_ASCII),
        "DELE".getBytes(StandardCharsets.US_ASCII),
        "PATC".getBytes(StandardCharsets.US_ASCII),
        "OPTI".getBytes(StandardCharsets.US_ASCII),
    };

    public static boolean isHttpRequest(byte[] payload, int offset, int length) {
        if (length < 4) return false;
        for (byte[] method : HTTP_METHODS) {
            if (payload[offset]     == method[0] &&
                payload[offset + 1] == method[1] &&
                payload[offset + 2] == method[2] &&
                payload[offset + 3] == method[3]) {
                return true;
            }
        }
        return false;
    }

    public static Optional<String> extract(byte[] payload, int offset, int length) {
        if (!isHttpRequest(payload, offset, length)) return Optional.empty();

        // Search for "Host:" header (case-insensitive)
        for (int i = offset; i + 5 < offset + length; i++) {
            char c0 = (char)(payload[i] & 0xFF);
            char c1 = (char)(payload[i+1] & 0xFF);
            char c2 = (char)(payload[i+2] & 0xFF);
            char c3 = (char)(payload[i+3] & 0xFF);
            char c4 = (char)(payload[i+4] & 0xFF);

            if ((c0 == 'H' || c0 == 'h') &&
                (c1 == 'o' || c1 == 'O') &&
                (c2 == 's' || c2 == 'S') &&
                (c3 == 't' || c3 == 'T') &&
                c4 == ':') {

                int start = i + 5;
                // skip whitespace
                while (start < offset + length &&
                       (payload[start] == ' ' || payload[start] == '\t')) {
                    start++;
                }
                int end = start;
                while (end < offset + length &&
                       payload[end] != '\r' && payload[end] != '\n') {
                    end++;
                }
                if (end > start) {
                    String host = new String(payload, start, end - start, StandardCharsets.US_ASCII);
                    // strip port
                    int colon = host.indexOf(':');
                    if (colon >= 0) host = host.substring(0, colon);
                    return Optional.of(host);
                }
            }
        }
        return Optional.empty();
    }
}
