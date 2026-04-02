package com.dpi.model;

import java.time.Instant;

/**
 * Represents a tracked network flow/connection.
 * Maps to C++ Connection struct + FlowEntry struct.
 */
public class Connection {

    public enum State { NEW, ESTABLISHED, CLASSIFIED, BLOCKED, CLOSED }

    public FiveTuple tuple;
    public State state = State.NEW;
    public AppType appType = AppType.UNKNOWN;
    public String sni = "";

    public long packetsIn  = 0;
    public long packetsOut = 0;
    public long bytesIn    = 0;
    public long bytesOut   = 0;

    public Instant firstSeen = Instant.now();
    public Instant lastSeen  = Instant.now();

    // TCP state flags
    public boolean synSeen    = false;
    public boolean synAckSeen = false;
    public boolean finSeen    = false;

    // Simplified blocking flag (used by fast path)
    public boolean blocked    = false;
    public boolean classified = false;

    public Connection(FiveTuple tuple) {
        this.tuple = tuple;
    }
}
