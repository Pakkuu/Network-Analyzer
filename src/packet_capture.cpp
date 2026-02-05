#include "packet_capture.h"
#include <iostream>
#include <cstring>

PacketCapture::PacketCapture(const std::string& interface)
    : interface_(interface), handle_(nullptr), filter_set_(false) {
    std::memset(&filter_, 0, sizeof(filter_));
}

PacketCapture::~PacketCapture() {
    stop();
}

bool PacketCapture::initialize(std::string& error) {
    char errbuf[PCAP_ERRBUF_SIZE];
    
    // Open device for packet capture
    // Parameters: device, snaplen, promiscuous mode, timeout (ms), error buffer
    handle_ = pcap_open_live(interface_.c_str(), BUFSIZ, 1, 1000, errbuf);
    
    if (handle_ == nullptr) {
        error = "Failed to open device " + interface_ + ": " + std::string(errbuf);
        return false;
    }
    
    // Set non-blocking mode for integration with kqueue
    if (pcap_setnonblock(handle_, 1, errbuf) == -1) {
        error = "Failed to set non-blocking mode: " + std::string(errbuf);
        pcap_close(handle_);
        handle_ = nullptr;
        return false;
    }
    
    return true;
}

bool PacketCapture::setFilter(const std::string& filter_exp, std::string& error) {
    if (!handle_) {
        error = "Capture not initialized";
        return false;
    }
    
    // Compile the filter
    if (pcap_compile(handle_, &filter_, filter_exp.c_str(), 0, PCAP_NETMASK_UNKNOWN) == -1) {
        error = "Failed to compile filter: " + std::string(pcap_geterr(handle_));
        return false;
    }
    
    // Apply the filter
    if (pcap_setfilter(handle_, &filter_) == -1) {
        error = "Failed to set filter: " + std::string(pcap_geterr(handle_));
        pcap_freecode(&filter_);
        return false;
    }
    
    filter_set_ = true;
    return true;
}

int PacketCapture::startCapture(pcap_handler callback, u_char* user_data) {
    if (!handle_) {
        return -1;
    }
    
    // Process packets - in non-blocking mode, this returns immediately
    // Returns: number of packets processed, -1 on error, -2 if breakloop was called
    return pcap_dispatch(handle_, -1, callback, user_data);
}

void PacketCapture::stop() {
    if (handle_) {
        if (filter_set_) {
            pcap_freecode(&filter_);
            filter_set_ = false;
        }
        pcap_close(handle_);
        handle_ = nullptr;
    }
}

bool PacketCapture::getStats(uint64_t& received, uint64_t& dropped, std::string& error) {
    if (!handle_) {
        error = "Capture not initialized";
        return false;
    }
    
    struct pcap_stat stats;
    if (pcap_stats(handle_, &stats) == -1) {
        error = "Failed to get stats: " + std::string(pcap_geterr(handle_));
        return false;
    }
    
    received = stats.ps_recv;
    dropped = stats.ps_drop;
    return true;
}

int PacketCapture::getFileDescriptor() const {
    if (!handle_) {
        return -1;
    }
    return pcap_get_selectable_fd(handle_);
}
