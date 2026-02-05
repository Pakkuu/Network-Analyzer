#include "packet_capture.h"
#include "protocol_parser.h"
#include "flow_tracker.h"
#include "performance_monitor.h"
#include "common.h"
#include <iostream>
#include <iomanip>
#include <sstream>
#include <csignal>
#include <sys/event.h>
#include <unistd.h>

// Global state for signal handling
static volatile bool running = true;
static FlowTracker* g_flow_tracker = nullptr;
static PerformanceMonitor* g_perf_monitor = nullptr;
static PacketStats g_stats;

// Signal handler for graceful shutdown
void signal_handler(int signum) {
    if (signum == SIGINT) {
        running = false;
    }
}

// Packet callback function
void packet_handler(u_char* user_data, const struct pcap_pkthdr* pkthdr, const u_char* packet) {
    (void)user_data;  // Unused
    
    // Update global statistics
    g_stats.total_packets++;
    g_stats.total_bytes += pkthdr->len;
    
    // Parse the packet
    auto parsed = ProtocolParser::parse(packet, pkthdr->len);
    
    if (!parsed.valid) {
        return;
    }
    
    // Update protocol statistics
    switch (parsed.protocol) {
        case IPPROTO_TCP:
            g_stats.tcp_packets++;
            break;
        case IPPROTO_UDP:
            g_stats.udp_packets++;
            break;
        case IPPROTO_ICMP:
            g_stats.icmp_packets++;
            break;
        default:
            g_stats.other_packets++;
            break;
    }
    
    // Update flow tracker
    if (g_flow_tracker && parsed.src_port > 0 && parsed.dst_port > 0) {
        g_flow_tracker->updateFlow(parsed.src_ip, parsed.dst_ip,
                                   parsed.src_port, parsed.dst_port,
                                   parsed.protocol, pkthdr->len);
    }
    
    // Update performance monitor
    if (g_perf_monitor) {
        g_perf_monitor->updatePacketStats(1, pkthdr->len);
    }
}

// Format bytes to human-readable string
std::string formatBytes(uint64_t bytes) {
    const char* units[] = {"B", "KB", "MB", "GB", "TB"};
    int unit_index = 0;
    double size = static_cast<double>(bytes);
    
    while (size >= 1024.0 && unit_index < 4) {
        size /= 1024.0;
        unit_index++;
    }
    
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(1) << size << " " << units[unit_index];
    return oss.str();
}

// Format bits per second to human-readable string
std::string formatBandwidth(uint64_t bytes_per_sec) {
    uint64_t bits_per_sec = bytes_per_sec * 8;
    const char* units[] = {"bps", "Kbps", "Mbps", "Gbps"};
    int unit_index = 0;
    double rate = static_cast<double>(bits_per_sec);
    
    while (rate >= 1000.0 && unit_index < 3) {
        rate /= 1000.0;
        unit_index++;
    }
    
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(1) << rate << " " << units[unit_index];
    return oss.str();
}

// Display current statistics
void display_stats(const std::string& interface) {
    // Clear screen (ANSI escape code)
    std::cout << "\033[2J\033[H";
    
    std::cout << "========================================" << std::endl;
    std::cout << "Network Traffic Monitor" << std::endl;
    std::cout << "========================================" << std::endl;
    std::cout << std::endl;
    
    // Get metrics
    SystemMetrics metrics = g_perf_monitor->getMetrics();
    
    // Interface and packet rate
    std::cout << "Interface: " << interface << std::endl;
    std::cout << "Packets/sec: " << std::setw(10) << metrics.packets_per_sec 
              << " | Bandwidth: " << formatBandwidth(metrics.bytes_per_sec) << std::endl;
    std::cout << std::endl;
    
    // CPU usage
    std::cout << "CPU Usage:" << std::endl;
    std::cout << "  P-Core 0: " << std::setw(3) << static_cast<int>(metrics.cpu_per_core[0]) << "% | "
              << "P-Core 1: " << std::setw(3) << static_cast<int>(metrics.cpu_per_core[1]) << "% | "
              << "P-Core 2: " << std::setw(3) << static_cast<int>(metrics.cpu_per_core[2]) << "% | "
              << "P-Core 3: " << std::setw(3) << static_cast<int>(metrics.cpu_per_core[3]) << "%" << std::endl;
    std::cout << "  E-Core 0: " << std::setw(3) << static_cast<int>(metrics.cpu_per_core[4]) << "% | "
              << "E-Core 1: " << std::setw(3) << static_cast<int>(metrics.cpu_per_core[5]) << "% | "
              << "E-Core 2: " << std::setw(3) << static_cast<int>(metrics.cpu_per_core[6]) << "% | "
              << "E-Core 3: " << std::setw(3) << static_cast<int>(metrics.cpu_per_core[7]) << "%" << std::endl;
    std::cout << std::endl;
    
    // Memory usage
    double memory_pct = (static_cast<double>(metrics.memory_used) / 
                        static_cast<double>(metrics.memory_total)) * 100.0;
    std::cout << "Memory: " << formatBytes(metrics.memory_used) << " / " 
              << formatBytes(metrics.memory_total) 
              << " (" << std::fixed << std::setprecision(1) << memory_pct << "%)" << std::endl;
    std::cout << std::endl;
    
    // Top flows
    std::cout << "Top Flows:" << std::endl;
    auto top_flows = g_flow_tracker->getTopFlows(5);
    for (const auto& flow : top_flows) {
        std::cout << "  " << flow.src_ip << ":" << flow.src_port << " → "
                  << flow.dst_ip << ":" << flow.dst_port 
                  << " (" << ProtocolParser::protocolToString(flow.protocol) << "): "
                  << formatBytes(flow.bytes) << std::endl;
    }
    if (top_flows.empty()) {
        std::cout << "  (none)" << std::endl;
    }
    std::cout << std::endl;
    
    // Protocol distribution
    uint64_t total = g_stats.tcp_packets + g_stats.udp_packets + 
                     g_stats.icmp_packets + g_stats.other_packets;
    if (total > 0) {
        std::cout << "Protocols: ";
        std::cout << "TCP " << (g_stats.tcp_packets * 100 / total) << "% | ";
        std::cout << "UDP " << (g_stats.udp_packets * 100 / total) << "% | ";
        std::cout << "ICMP " << (g_stats.icmp_packets * 100 / total) << "%";
        if (g_stats.other_packets > 0) {
            std::cout << " | Other " << (g_stats.other_packets * 100 / total) << "%";
        }
        std::cout << std::endl;
    }
    std::cout << std::endl;
    
    // Total statistics
    std::cout << "Total: " << g_stats.total_packets << " packets, " 
              << formatBytes(g_stats.total_bytes) << std::endl;
    std::cout << "Active flows: " << g_flow_tracker->getFlowCount() << std::endl;
    
    std::cout << std::endl;
    std::cout << "Press Ctrl+C to stop..." << std::endl;
}

int main(int argc, char* argv[]) {
    // Parse command-line arguments
    if (argc != 2) {
        std::cerr << "Usage: " << argv[0] << " <interface>" << std::endl;
        std::cerr << "Example: sudo " << argv[0] << " en0" << std::endl;
        return 1;
    }
    
    std::string interface = argv[1];
    
    // Set up signal handler
    signal(SIGINT, signal_handler);
    
    // Initialize modules
    FlowTracker flow_tracker(60);  // 60 second timeout
    PerformanceMonitor perf_monitor;
    g_flow_tracker = &flow_tracker;
    g_perf_monitor = &perf_monitor;
    
    // Initialize packet capture
    PacketCapture capture(interface);
    std::string error;
    
    if (!capture.initialize(error)) {
        std::cerr << "Failed to initialize packet capture: " << error << std::endl;
        return 1;
    }
    
    std::cout << "Started capturing on interface: " << interface << std::endl;
    std::cout << "Initializing..." << std::endl;
    
    // Create kqueue for event multiplexing
    int kq = kqueue();
    if (kq == -1) {
        std::cerr << "Failed to create kqueue" << std::endl;
        return 1;
    }
    
    // Set up events
    struct kevent events[2];
    int pcap_fd = capture.getFileDescriptor();
    
    // Monitor packet capture file descriptor for read events
    EV_SET(&events[0], pcap_fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
    
    // Set up timer for display updates (100ms = 10 Hz)
    EV_SET(&events[1], 1, EVFILT_TIMER, EV_ADD, NOTE_USECONDS, 100000, NULL);
    
    if (kevent(kq, events, 2, NULL, 0, NULL) == -1) {
        std::cerr << "Failed to register kqueue events" << std::endl;
        close(kq);
        return 1;
    }
    
    // Main event loop
    struct kevent triggered_events[10];
    int display_counter = 0;
    
    while (running) {
        // Wait for events (1 second timeout)
        struct timespec timeout;
        timeout.tv_sec = 1;
        timeout.tv_nsec = 0;
        
        int nev = kevent(kq, NULL, 0, triggered_events, 10, &timeout);
        
        if (nev < 0) {
            if (errno == EINTR) {
                continue;  // Interrupted by signal, check running flag
            }
            std::cerr << "kevent error" << std::endl;
            break;
        }
        
        for (int i = 0; i < nev; i++) {
            if (triggered_events[i].filter == EVFILT_READ) {
                // Packet data available
                capture.startCapture(packet_handler, nullptr);
            } else if (triggered_events[i].filter == EVFILT_TIMER) {
                // Timer fired - update display every 10 ticks (1 second)
                display_counter++;
                if (display_counter >= 10) {
                    display_stats(interface);
                    flow_tracker.cleanupExpiredFlows();
                    display_counter = 0;
                }
            }
        }
    }
    
    // Cleanup
    close(kq);
    
    // Display final statistics
    std::cout << "\n\n========================================" << std::endl;
    std::cout << "Final Statistics" << std::endl;
    std::cout << "========================================" << std::endl;
    std::cout << "Total packets captured: " << g_stats.total_packets << std::endl;
    std::cout << "Total bytes: " << formatBytes(g_stats.total_bytes) << std::endl;
    std::cout << "Total flows: " << flow_tracker.getTotalFlows() << std::endl;
    
    uint64_t received, dropped;
    if (capture.getStats(received, dropped, error)) {
        std::cout << "Packets received by filter: " << received << std::endl;
        std::cout << "Packets dropped by kernel: " << dropped << std::endl;
        if (received > 0) {
            double drop_rate = (static_cast<double>(dropped) / static_cast<double>(received)) * 100.0;
            std::cout << "Drop rate: " << std::fixed << std::setprecision(2) << drop_rate << "%" << std::endl;
        }
    }
    
    std::cout << "\nShutdown complete." << std::endl;
    
    return 0;
}
