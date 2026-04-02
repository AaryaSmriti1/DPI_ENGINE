package com.dpi.tracker;

import com.dpi.model.*;
import java.time.Instant;
import java.time.Duration;
import java.util.*;

/**
 * Per-FP connection/flow table.
 * Maps to C++ ConnectionTracker.
 *
 * Each FastPath thread owns exactly one ConnectionTracker so no
 * synchronization is needed inside this class.
 */
public class ConnectionTracker {

    private final int fpId;
    private final int maxConnections;
    private final LinkedHashMap<FiveTuple, Connection> connections;

    private long totalSeen        = 0;
    private long classifiedCount  = 0;
    private long blockedCount     = 0;

    public ConnectionTracker(int fpId) {
        this(fpId, 100_000);
    }

    public ConnectionTracker(int fpId, int maxConnections) {
        this.fpId = fpId;
        this.maxConnections = maxConnections;
        // LinkedHashMap with access-order = simple LRU eviction
        this.connections = new LinkedHashMap<>(1024, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<FiveTuple, Connection> eldest) {
                return size() > maxConnections;
            }
        };
    }

    /** Get existing connection or create a new one. */
    public Connection getOrCreate(FiveTuple tuple) {
        return connections.computeIfAbsent(tuple, k -> {
            totalSeen++;
            Connection c = new Connection(k);
            c.firstSeen = Instant.now();
            c.lastSeen  = c.firstSeen;
            return c;
        });
    }

    /** Get existing connection, also checks reverse tuple. */
    public Connection get(FiveTuple tuple) {
        Connection c = connections.get(tuple);
        if (c == null) c = connections.get(tuple.reverse());
        return c;
    }

    public void update(Connection conn, int packetSize, boolean isOutbound) {
        if (conn == null) return;
        conn.lastSeen = Instant.now();
        if (isOutbound) { conn.packetsOut++; conn.bytesOut += packetSize; }
        else            { conn.packetsIn++;  conn.bytesIn  += packetSize; }
    }

    public void classify(Connection conn, AppType app, String sni) {
        if (conn == null || conn.state == Connection.State.CLASSIFIED) return;
        conn.appType    = app;
        conn.sni        = sni;
        conn.state      = Connection.State.CLASSIFIED;
        conn.classified = true;
        classifiedCount++;
    }

    public void block(Connection conn) {
        if (conn == null) return;
        conn.state   = Connection.State.BLOCKED;
        conn.blocked = true;
        blockedCount++;
    }

    public void close(FiveTuple tuple) {
        Connection c = connections.get(tuple);
        if (c != null) c.state = Connection.State.CLOSED;
    }

    /** Remove stale/closed connections older than timeout. */
    public int cleanupStale(Duration timeout) {
        Instant cutoff = Instant.now().minus(timeout);
        int removed = 0;
        Iterator<Map.Entry<FiveTuple, Connection>> it = connections.entrySet().iterator();
        while (it.hasNext()) {
            Connection c = it.next().getValue();
            if (c.lastSeen.isBefore(cutoff) || c.state == Connection.State.CLOSED) {
                it.remove();
                removed++;
            }
        }
        return removed;
    }

    public Collection<Connection> getAll()    { return Collections.unmodifiableCollection(connections.values()); }
    public int    getActiveCount()            { return connections.size(); }
    public long   getTotalSeen()              { return totalSeen; }
    public long   getClassifiedCount()        { return classifiedCount; }
    public long   getBlockedCount()           { return blockedCount; }
    public int    getFpId()                   { return fpId; }
}
