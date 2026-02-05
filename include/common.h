#ifndef COMMON_H
#define COMMON_H

#include <string>
#include <cstdint>
#include <ctime>

// Network flow structure for tracking connections
struct NetworkFlow {
    std::string src_ip;
    std::string dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t protocol;  // IPPROTO_TCP, IPPROTO_UDP, etc.
    uint64_t bytes;
    uint64_t packets;
    time_t last_seen;
    
    NetworkFlow() : src_port(0), dst_port(0), protocol(0), 
                    bytes(0), packets(0), last_seen(0) {}
};

// System performance metrics
struct SystemMetrics {
    double cpu_per_core[8];      // M4: 4P+4E cores
    uint64_t memory_used;
    uint64_t memory_total;
    uint64_t packets_per_sec;
    uint64_t bytes_per_sec;
    time_t timestamp;
    
    SystemMetrics() : memory_used(0), memory_total(0), 
                     packets_per_sec(0), bytes_per_sec(0), timestamp(0) {
        for (int i = 0; i < 8; i++) {
            cpu_per_core[i] = 0.0;
        }
    }
};

// Packet statistics
struct PacketStats {
    uint64_t total_packets;
    uint64_t total_bytes;
    uint64_t tcp_packets;
    uint64_t udp_packets;
    uint64_t icmp_packets;
    uint64_t other_packets;
    
    PacketStats() : total_packets(0), total_bytes(0), tcp_packets(0),
                   udp_packets(0), icmp_packets(0), other_packets(0) {}
};

#endif // COMMON_H
