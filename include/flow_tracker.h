#ifndef FLOW_TRACKER_H
#define FLOW_TRACKER_H

#include "common.h"
#include <unordered_map>
#include <vector>
#include <string>
#include <mutex>

class FlowTracker {
public:
    FlowTracker(int timeout_seconds = 60);
    
    // Update or create a flow with new packet data
    void updateFlow(const std::string& src_ip, const std::string& dst_ip,
                   uint16_t src_port, uint16_t dst_port,
                   uint8_t protocol, uint32_t bytes);
    
    // Get top N flows sorted by bytes transferred
    std::vector<NetworkFlow> getTopFlows(int count);
    
    // Clean up flows that haven't seen traffic in timeout_seconds
    void cleanupExpiredFlows();
    
    // Get current number of active flows
    size_t getFlowCount() const;
    
    // Get total flows ever seen
    uint64_t getTotalFlows() const { return total_flows_; }
    
private:
    std::unordered_map<std::string, NetworkFlow> flows_;
    int timeout_seconds_;
    uint64_t total_flows_;
    mutable std::mutex mutex_;  // Thread safety for concurrent access
    
    // Generate unique flow key from 5-tuple
    std::string makeFlowKey(const std::string& src_ip, uint16_t src_port,
                           const std::string& dst_ip, uint16_t dst_port,
                           uint8_t protocol) const;
};

#endif // FLOW_TRACKER_H
