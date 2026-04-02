# DPI Engine – Java Port

A high-performance Deep Packet Inspection engine built in Java.
Uses only the Java standard library — no external dependencies.

---

## Project Structure

```
dpi-java/
├── pom.xml                              ← Maven build file (Java 21, fat-JAR)
└── src/main/java/com/dpi/
    ├── Main.java                        ← Entry point – multi-threaded engine
    ├── MainSimple.java                  ← Entry point – single-threaded engine
    │
    ├── model/
    │   ├── AppType.java                 ← Application enum + SNI→App mapping
    │   ├── FiveTuple.java               ← Connection identifier (src/dst IP:port + proto)
    │   ├── Connection.java              ← Per-flow state
    │   └── PacketJob.java               ← Self-contained packet passed between threads
    │
    ├── pcap/
    │   ├── PcapReader.java              ← Reads .pcap files (global header + packets)
    │   ├── PcapWriter.java              ← Writes filtered .pcap output
    │   └── RawPacket.java               ← Raw bytes + header timestamps
    │
    ├── parser/
    │   ├── PacketParser.java            ← Ethernet → IPv4 → TCP/UDP parsing
    │   └── ParsedPacket.java            ← Parsed field DTO
    │
    ├── sni/
    │   ├── SniExtractor.java            ← TLS Client Hello → SNI hostname
    │   ├── HttpHostExtractor.java       ← HTTP Host header extraction
    │   └── DnsExtractor.java            ← DNS query domain extraction
    │
    ├── rules/
    │   └── RuleManager.java             ← Thread-safe IP/App/Domain/Port blocking rules
    │
    ├── tracker/
    │   └── ConnectionTracker.java       ← Per-FP flow table with LRU eviction
    │
    └── engine/
        ├── FastPath.java                ← FP thread: DPI + rule check + forward/drop
        ├── LoadBalancer.java            ← LB thread: consistent hash dispatch to FPs
        ├── DpiEngine.java               ← Multi-threaded orchestrator
        └── SimpleDpiEngine.java         ← Single-threaded engine (learning / small files)
```

---



## JAVA mapping

| Java File | Purpose |
|---|---|
| `model/AppType.java` | Application enum + SNI→App mapping |
| `model/FiveTuple.java` | Connection identifier (src/dst IP:port + protocol) |
| `model/Connection.java` | Per-flow state tracking |
| `model/PacketJob.java` | Self-contained packet passed between threads |
| `pcap/PcapReader.java` | Reads `.pcap` files |
| `pcap/PcapWriter.java` | Writes filtered `.pcap` output |
| `pcap/RawPacket.java` | Raw bytes + header timestamps |
| `parser/PacketParser.java` | Ethernet → IPv4 → TCP/UDP parsing |
| `parser/ParsedPacket.java` | Parsed packet fields |
| `sni/SniExtractor.java` | TLS Client Hello → SNI hostname |
| `sni/HttpHostExtractor.java` | HTTP Host header extraction |
| `sni/DnsExtractor.java` | DNS query domain extraction |
| `rules/RuleManager.java` | Thread-safe IP/App/Domain/Port blocking rules |
| `tracker/ConnectionTracker.java` | Per-FP flow table with LRU eviction |
| `engine/FastPath.java` | FP thread: DPI + rule check + forward/drop |
| `engine/LoadBalancer.java` | LB thread: consistent hash dispatch to FPs |
| `engine/DpiEngine.java` | Multi-threaded orchestrator |
| `engine/SimpleDpiEngine.java` | Single-threaded engine |
| `Main.java` | Entry point – multi-threaded engine |
| `MainSimple.java` | Entry point – single-threaded engine |
---

## Building

**Requirements:** Java 21+, Maven 3.8+

```bash
cd dpi-java
mvn package -q
# Produces: target/dpi-engine.jar
```

---

## Running

### Multi-threaded version (production)

```bash
java -jar target/dpi-engine.jar <input.pcap> <output.pcap> [options]
```

### Single-threaded version (learning / small files)

```bash
java -cp target/dpi-engine.jar com.dpi.MainSimple <input.pcap> <output.pcap> [options]
```

### Options

| Option | Description |
|---|---|
| `--block-ip <ip>` | Block all traffic from this source IP |
| `--block-app <name>` | Block application (YouTube, Facebook, TikTok, …) |
| `--block-domain <dom>` | Block domain – substring or `*.example.com` wildcard |
| `--block-port <port>` | Block destination port |
| `--rules <file>` | Load rules from a saved rules file |
| `--lbs <n>` | Number of load-balancer threads (default: 2) |
| `--fps <n>` | FP threads per LB (default: 2) |
| `--verbose` | Enable verbose output |

### Examples

```bash
# Basic – forward everything
java -jar target/dpi-engine.jar capture.pcap filtered.pcap

# Block YouTube and TikTok
java -jar target/dpi-engine.jar capture.pcap filtered.pcap \
    --block-app YouTube --block-app TikTok

# Block an IP and a domain
java -jar target/dpi-engine.jar capture.pcap filtered.pcap \
    --block-ip 192.168.1.50 --block-domain facebook

# 4 LBs × 4 FPs = 16 processing threads
java -jar target/dpi-engine.jar large_capture.pcap out.pcap \
    --lbs 4 --fps 4
```

---

## Architecture

```
                    ┌─────────────────┐
                    │  Reader Thread  │  (main thread reads PCAP)
                    └────────┬────────┘
                             │ hash(5-tuple) % numLbs
              ┌──────────────┴──────────────┐
              │                             │
       ┌──────▼──────┐               ┌──────▼──────┐
       │  LB-0 Thread│               │  LB-1 Thread│
       └──────┬──────┘               └──────┬──────┘
              │ hash(5-tuple) % fpsPerLb     │
      ┌───────┴───────┐             ┌────────┴───────┐
      │               │             │                │
 ┌────▼────┐    ┌─────▼───┐   ┌────▼────┐    ┌──────▼──┐
 │  FP-0   │    │  FP-1   │   │  FP-2   │    │  FP-3   │
 │ DPI+Rules│   │ DPI+Rules│  │ DPI+Rules│   │ DPI+Rules│
 └────┬────┘    └─────┬───┘   └────┬────┘    └──────┬──┘
      │               │             │                │
      └───────────────┴─────────────┴────────────────┘
                          │
                   ┌──────▼──────┐
                   │ Output Queue │
                   └──────┬──────┘
                          │
                   ┌──────▼──────┐
                   │OutputWriter │  (daemon thread writes PCAP)
                   └─────────────┘
```

**Key design decisions preserved from C++:**

- **Consistent hashing**: same 5-tuple always goes to the same FP thread, enabling stateful per-flow tracking without locks.
- **Per-FP connection table**: `ConnectionTracker` is not shared between threads – no synchronisation needed inside it.
- **Thread-safe rules**: `RuleManager` uses `ConcurrentHashMap`/`CopyOnWriteArrayList` for lock-free reads from FP threads.
- **Self-contained `PacketJob`**: copies packet bytes into the job so the reader's buffer can be reused.
- **Java `LinkedBlockingQueue`** replaces the custom C++ `ThreadSafeQueue<T>` template.

---

## Supported Applications (SNI classification)

Google, YouTube, Facebook, Instagram, WhatsApp, Twitter/X, Netflix, Amazon, Microsoft, Apple, Telegram, TikTok, Spotify, Zoom, Discord, GitHub, Cloudflare
