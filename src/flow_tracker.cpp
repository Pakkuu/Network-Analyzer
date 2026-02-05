#include "flow_tracker.h"
#include <algorithm>
#include <sstream>

FlowTracker::FlowTracker(int timeout_seconds)
    : timeout_seconds_(timeout_seconds), total_flows_(0) {
}

void FlowTracker::updateFlow(const std::string& src_ip, const std::string& dst_ip,
                             uint16_t src_port, uint16_t dst_port,
                             uint8_t protocol, uint32_t bytes) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    std::string key = makeFlowKey(src_ip, src_port, dst_ip, dst_port, protocol);
    
    auto it = flows_.find(key);
    if (it != flows_.end()) {
        // Update existing flow
        it->second.bytes += bytes;
        it->second.packets++;
        it->second.last_seen = time(nullptr);
    } else {
        // Create new flow
        NetworkFlow flow;
        flow.src_ip = src_ip;
        flow.dst_ip = dst_ip;
        flow.src_port = src_port;
        flow.dst_port = dst_port;
        flow.protocol = protocol;
        flow.bytes = bytes;
        flow.packets = 1;
        flow.last_seen = time(nullptr);
        
        flows_[key] = flow;
        total_flows_++;
    }
}

std::vector<NetworkFlow> FlowTracker::getTopFlows(int count) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    // Copy flows to vector
    std::vector<NetworkFlow> flow_list;
    flow_list.reserve(flows_.size());
    
    for (const auto& pair : flows_) {
        flow_list.push_back(pair.second);
    }
    
    // Sort by bytes (descending)
    std::sort(flow_list.begin(), flow_list.end(),
              [](const NetworkFlow& a, const NetworkFlow& b) {
                  return a.bytes > b.bytes;
              });
    
    // Return top N flows
    if (count < (int)flow_list.size()) {
        flow_list.resize(count);
    }
    
    return flow_list;
}

void FlowTracker::cleanupExpiredFlows() {
    std::lock_guard<std::mutex> lock(mutex_);
    
    time_t now = time(nullptr);
    
    // Remove expired flows
    auto it = flows_.begin();
    while (it != flows_.end()) {
        if (now - it->second.last_seen > timeout_seconds_) {
            it = flows_.erase(it);
        } else {
            ++it;
        }
    }
}

size_t FlowTracker::getFlowCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return flows_.size();
}

std::string FlowTracker::makeFlowKey(const std::string& src_ip, uint16_t src_port,
                                     const std::string& dst_ip, uint16_t dst_port,
                                     uint8_t protocol) const {
    std::ostringstream oss;
    oss << src_ip << ":" << src_port << "->"
        << dst_ip << ":" << dst_port << ":"
        << static_cast<int>(protocol);
    return oss.str();
}
