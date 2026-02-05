#ifndef PROTOCOL_PARSER_H
#define PROTOCOL_PARSER_H

#include <string>
#include <cstdint>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <net/ethernet.h>

class ProtocolParser {
public:
    struct ParsedPacket {
        bool valid;
        std::string src_ip;
        std::string dst_ip;
        uint16_t src_port;
        uint16_t dst_port;
        uint8_t protocol;           // IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMP, etc.
        uint32_t payload_length;
        std::string protocol_name;  // "TCP", "UDP", "HTTP", "HTTPS", "DNS", "ICMP"
        
        ParsedPacket() : valid(false), src_port(0), dst_port(0), 
                        protocol(0), payload_length(0) {}
    };
    
    // Parse a packet from raw bytes
    static ParsedPacket parse(const u_char* packet, int length);
    
    // Convert protocol number to string
    static std::string protocolToString(uint8_t proto);
    
    // Detect application-layer protocol based on port
    static std::string detectApplicationProtocol(uint8_t transport_proto, 
                                                 uint16_t src_port, 
                                                 uint16_t dst_port);
    
private:
    // Helper functions for parsing different layers
    static bool parseEthernet(const u_char* packet, int length, uint16_t& ethertype, int& offset);
    static bool parseIPv4(const u_char* packet, int length, int offset, ParsedPacket& result);
    static bool parseTCP(const u_char* packet, int length, int offset, ParsedPacket& result);
    static bool parseUDP(const u_char* packet, int length, int offset, ParsedPacket& result);
    
    // Convert IP address to string
    static std::string ipToString(uint32_t ip);
};

#endif // PROTOCOL_PARSER_H
