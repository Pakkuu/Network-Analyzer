#ifndef PACKET_CAPTURE_H
#define PACKET_CAPTURE_H

#include <string>
#include <pcap/pcap.h>

class PacketCapture {
public:
    PacketCapture(const std::string& interface);
    ~PacketCapture();
    
    // Initialize packet capture on the interface
    bool initialize(std::string& error);
    
    // Set BPF filter (e.g., "tcp port 80" or "udp")
    bool setFilter(const std::string& filter_exp, std::string& error);
    
    // Start capturing packets with callback
    int startCapture(pcap_handler callback, u_char* user_data);
    
    // Stop packet capture
    void stop();
    
    // Get capture statistics
    bool getStats(uint64_t& received, uint64_t& dropped, std::string& error);
    
    // Check if capture is active
    bool isActive() const { return handle_ != nullptr; }
    
    // Get the pcap file descriptor for kqueue integration
    int getFileDescriptor() const;
    
private:
    std::string interface_;
    pcap_t* handle_;
    struct bpf_program filter_;
    bool filter_set_;
};

#endif // PACKET_CAPTURE_H
