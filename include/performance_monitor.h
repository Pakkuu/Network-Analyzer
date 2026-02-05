#ifndef PERFORMANCE_MONITOR_H
#define PERFORMANCE_MONITOR_H

#include "common.h"
#include <mach/mach.h>
#include <sys/sysctl.h>

class PerformanceMonitor {
public:
    PerformanceMonitor();
    
    // Get current system metrics
    SystemMetrics getMetrics();
    
    // Update packet statistics (for rate calculation)
    void updatePacketStats(uint64_t packets, uint64_t bytes);
    
    // Reset packet rate counters
    void resetPacketStats();
    
private:
    // CPU monitoring
    void getCPUUsage(double* cpu_per_core, int max_cores);
    int getNumCPUs();
    
    // Memory monitoring
    void getMemoryUsage(uint64_t* used, uint64_t* total);
    
    // Previous CPU tick counts for delta calculation
    struct CPUTicks {
        uint64_t user;
        uint64_t system;
        uint64_t idle;
        uint64_t nice;
    };
    
    CPUTicks* prev_ticks_;
    int num_cpus_;
    
    // Packet tracking for rate calculation
    uint64_t last_packets_;
    uint64_t last_bytes_;
    time_t last_update_;
    
    // Total accumulated packets/bytes
    uint64_t total_packets_;
    uint64_t total_bytes_;
};

#endif // PERFORMANCE_MONITOR_H
