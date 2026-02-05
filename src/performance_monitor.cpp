#include "performance_monitor.h"
#include <mach/mach_host.h>
#include <mach/processor_info.h>
#include <mach/vm_statistics.h>
#include <sys/types.h>
#include <cstring>

PerformanceMonitor::PerformanceMonitor()
    : prev_ticks_(nullptr), num_cpus_(0),
      last_packets_(0), last_bytes_(0), last_update_(0),
      total_packets_(0), total_bytes_(0) {
    
    num_cpus_ = getNumCPUs();
    if (num_cpus_ > 0) {
        prev_ticks_ = new CPUTicks[num_cpus_];
        std::memset(prev_ticks_, 0, sizeof(CPUTicks) * num_cpus_);
    }
    
    last_update_ = time(nullptr);
}

int PerformanceMonitor::getNumCPUs() {
    int mib[2] = {CTL_HW, HW_NCPU};
    int num_cpus = 0;
    size_t len = sizeof(num_cpus);
    
    if (sysctl(mib, 2, &num_cpus, &len, NULL, 0) == -1) {
        return 0;
    }
    
    return num_cpus;
}

void PerformanceMonitor::getCPUUsage(double* cpu_per_core, int max_cores) {
    natural_t num_cpus_u = 0;
    processor_info_array_t cpu_info;
    mach_msg_type_number_t num_cpu_info;
    
    kern_return_t kr = host_processor_info(mach_host_self(),
                                          PROCESSOR_CPU_LOAD_INFO,
                                          &num_cpus_u,
                                          &cpu_info,
                                          &num_cpu_info);
    
    if (kr != KERN_SUCCESS) {
        // Failed to get CPU info, return zeros
        for (int i = 0; i < max_cores; i++) {
            cpu_per_core[i] = 0.0;
        }
        return;
    }
    
    int num_cpus = static_cast<int>(num_cpus_u);
    if (num_cpus > max_cores) {
        num_cpus = max_cores;
    }
    
    processor_cpu_load_info_t cpu_load = (processor_cpu_load_info_t)cpu_info;
    
    for (int i = 0; i < num_cpus; i++) {
        uint64_t user = cpu_load[i].cpu_ticks[CPU_STATE_USER];
        uint64_t system = cpu_load[i].cpu_ticks[CPU_STATE_SYSTEM];
        uint64_t idle = cpu_load[i].cpu_ticks[CPU_STATE_IDLE];
        uint64_t nice = cpu_load[i].cpu_ticks[CPU_STATE_NICE];
        
        // Calculate deltas
        uint64_t user_delta = user - prev_ticks_[i].user;
        uint64_t system_delta = system - prev_ticks_[i].system;
        uint64_t idle_delta = idle - prev_ticks_[i].idle;
        uint64_t nice_delta = nice - prev_ticks_[i].nice;
        
        uint64_t total_delta = user_delta + system_delta + idle_delta + nice_delta;
        
        if (total_delta > 0) {
            uint64_t active_delta = user_delta + system_delta + nice_delta;
            cpu_per_core[i] = (static_cast<double>(active_delta) / static_cast<double>(total_delta)) * 100.0;
        } else {
            cpu_per_core[i] = 0.0;
        }
        
        // Save current values for next iteration
        prev_ticks_[i].user = user;
        prev_ticks_[i].system = system;
        prev_ticks_[i].idle = idle;
        prev_ticks_[i].nice = nice;
    }
    
    // Fill remaining cores with 0
    for (int i = num_cpus; i < max_cores; i++) {
        cpu_per_core[i] = 0.0;
    }
    
    // Free the CPU info
    vm_deallocate(mach_task_self(), (vm_address_t)cpu_info, num_cpu_info);
}

void PerformanceMonitor::getMemoryUsage(uint64_t* used, uint64_t* total) {
    // Get total physical memory
    int mib[2] = {CTL_HW, HW_MEMSIZE};
    int64_t physical_memory = 0;
    size_t length = sizeof(physical_memory);
    
    if (sysctl(mib, 2, &physical_memory, &length, NULL, 0) == -1) {
        *total = 0;
        *used = 0;
        return;
    }
    
    *total = static_cast<uint64_t>(physical_memory);
    
    // Get VM statistics
    vm_statistics64_data_t vm_stat;
    mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
    
    kern_return_t kr = host_statistics64(mach_host_self(),
                                        HOST_VM_INFO64,
                                        (host_info64_t)&vm_stat,
                                        &count);
    
    if (kr != KERN_SUCCESS) {
        *used = 0;
        return;
    }
    
    // Calculate used memory (active + wired + compressed - free - inactive - speculative)
    // This is an approximation of "memory pressure"
    uint64_t active = vm_stat.active_count;
    uint64_t wired = vm_stat.wire_count;
    uint64_t compressed = vm_stat.compressor_page_count;
    
    // Get page size
    vm_size_t page_size;
    host_page_size(mach_host_self(), &page_size);
    
    *used = (active + wired + compressed) * page_size;
}

SystemMetrics PerformanceMonitor::getMetrics() {
    SystemMetrics metrics;
    
    // Get CPU usage
    getCPUUsage(metrics.cpu_per_core, 8);
    
    // Get memory usage
    getMemoryUsage(&metrics.memory_used, &metrics.memory_total);
    
    // Calculate packet/byte rates
    time_t now = time(nullptr);
    time_t elapsed = now - last_update_;
    
    if (elapsed > 0) {
        metrics.packets_per_sec = (total_packets_ - last_packets_) / elapsed;
        metrics.bytes_per_sec = (total_bytes_ - last_bytes_) / elapsed;
        
        last_packets_ = total_packets_;
        last_bytes_ = total_bytes_;
        last_update_ = now;
    } else {
        metrics.packets_per_sec = 0;
        metrics.bytes_per_sec = 0;
    }
    
    metrics.timestamp = now;
    
    return metrics;
}

void PerformanceMonitor::updatePacketStats(uint64_t packets, uint64_t bytes) {
    total_packets_ += packets;
    total_bytes_ += bytes;
}

void PerformanceMonitor::resetPacketStats() {
    last_packets_ = 0;
    last_bytes_ = 0;
    total_packets_ = 0;
    total_bytes_ = 0;
    last_update_ = time(nullptr);
}
