package com.dpi.engine;

import com.dpi.model.PacketJob;

import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Load Balancer thread.
 * Receives packets from the Reader, hashes the five-tuple, and
 * dispatches to the appropriate FastPath queue.
 * Maps to C++ LoadBalancer.
 */
public class LoadBalancer implements Runnable {

    private final int id;
    private final List<FastPath> fps;

    private final BlockingQueue<PacketJob> inputQueue = new LinkedBlockingQueue<>(10_000);
    private final AtomicBoolean running    = new AtomicBoolean(false);
    private final AtomicLong    dispatched = new AtomicLong();
    private Thread thread;

    public LoadBalancer(int id, List<FastPath> fps) {
        this.id  = id;
        this.fps = fps;
    }

    // ── Lifecycle ─────────────────────────────────────────────────────────────

    public void start() {
        running.set(true);
        thread = new Thread(this, "LB-" + id);
        thread.setDaemon(true);
        thread.start();
        System.out.printf("[LB%d] Started (serving FP%d–FP%d)%n",
            id, fps.get(0).getId(), fps.get(fps.size() - 1).getId());
    }

    public void stop() {
        running.set(false);
        if (thread != null) {
            thread.interrupt();
            try { thread.join(2000); } catch (InterruptedException ignored) {}
        }
        System.out.println("[LB" + id + "] Stopped");
    }

    @Override
    public void run() {
        while (running.get()) {
            try {
                PacketJob job = inputQueue.poll(100, TimeUnit.MILLISECONDS);
                if (job == null) continue;

                // Hash five-tuple to select FP
                int fpIdx = Math.abs(job.tuple.hashCode()) % fps.size();
                fps.get(fpIdx).getInputQueue().put(job);
                dispatched.incrementAndGet();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    // ── Accessors ─────────────────────────────────────────────────────────────

    public BlockingQueue<PacketJob> getInputQueue() { return inputQueue; }
    public long                     getDispatched() { return dispatched.get(); }
    public int                      getId()         { return id; }
}
