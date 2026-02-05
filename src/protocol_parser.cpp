#include "protocol_parser.h"
#include <arpa/inet.h>
#include <sstream>
#include <iomanip>

ProtocolParser::ParsedPacket ProtocolParser::parse(const u_char* packet, int length) {
    ParsedPacket result;
    
    if (!packet || length <= 0) {
        return result;
    }
    
    // Parse Ethernet header
    uint16_t ethertype;
    int offset = 0;
    if (!parseEthernet(packet, length, ethertype, offset)) {
        return result;
    }
    
    // Only handle IPv4 for now
    if (ethertype == ETHERTYPE_IP) {
        if (parseIPv4(packet, length, offset, result)) {
            result.valid = true;
        }
    }
    
    return result;
}

bool ProtocolParser::parseEthernet(const u_char* packet, int length, uint16_t& ethertype, int& offset) {
    if (length < (int)sizeof(struct ether_header)) {
        return false;
    }
    
    const struct ether_header* eth = (struct ether_header*)packet;
    ethertype = ntohs(eth->ether_type);
    offset = sizeof(struct ether_header);
    
    return true;
}

bool ProtocolParser::parseIPv4(const u_char* packet, int length, int offset, ParsedPacket& result) {
    if (length < offset + (int)sizeof(struct ip)) {
        return false;
    }
    
    const struct ip* iph = (struct ip*)(packet + offset);
    
    // Verify IP version
    if (iph->ip_v != 4) {
        return false;
    }
    
    // Extract IP addresses
    result.src_ip = ipToString(ntohl(iph->ip_src.s_addr));
    result.dst_ip = ipToString(ntohl(iph->ip_dst.s_addr));
    result.protocol = iph->ip_p;
    
    // Calculate IP header length (in bytes)
    int ip_header_len = iph->ip_hl * 4;
    offset += ip_header_len;
    
    // Parse transport layer based on protocol
    switch (iph->ip_p) {
        case IPPROTO_TCP:
            return parseTCP(packet, length, offset, result);
        case IPPROTO_UDP:
            return parseUDP(packet, length, offset, result);
        case IPPROTO_ICMP:
            result.protocol_name = "ICMP";
            result.src_port = 0;
            result.dst_port = 0;
            return true;
        default:
            result.protocol_name = protocolToString(iph->ip_p);
            result.src_port = 0;
            result.dst_port = 0;
            return true;
    }
}

bool ProtocolParser::parseTCP(const u_char* packet, int length, int offset, ParsedPacket& result) {
    if (length < offset + (int)sizeof(struct tcphdr)) {
        return false;
    }
    
    const struct tcphdr* tcph = (struct tcphdr*)(packet + offset);
    
    result.src_port = ntohs(tcph->th_sport);
    result.dst_port = ntohs(tcph->th_dport);
    
    // Detect application-layer protocol
    result.protocol_name = detectApplicationProtocol(IPPROTO_TCP, result.src_port, result.dst_port);
    
    // Calculate payload length
    int tcp_header_len = tcph->th_off * 4;
    result.payload_length = length - offset - tcp_header_len;
    
    return true;
}

bool ProtocolParser::parseUDP(const u_char* packet, int length, int offset, ParsedPacket& result) {
    if (length < offset + (int)sizeof(struct udphdr)) {
        return false;
    }
    
    const struct udphdr* udph = (struct udphdr*)(packet + offset);
    
    result.src_port = ntohs(udph->uh_sport);
    result.dst_port = ntohs(udph->uh_dport);
    
    // Detect application-layer protocol
    result.protocol_name = detectApplicationProtocol(IPPROTO_UDP, result.src_port, result.dst_port);
    
    // Calculate payload length
    result.payload_length = ntohs(udph->uh_ulen) - sizeof(struct udphdr);
    
    return true;
}

std::string ProtocolParser::protocolToString(uint8_t proto) {
    switch (proto) {
        case IPPROTO_TCP: return "TCP";
        case IPPROTO_UDP: return "UDP";
        case IPPROTO_ICMP: return "ICMP";
        case IPPROTO_IGMP: return "IGMP";
        default: return "OTHER";
    }
}

std::string ProtocolParser::detectApplicationProtocol(uint8_t transport_proto, 
                                                       uint16_t src_port, 
                                                       uint16_t dst_port) {
    // Check well-known ports for common protocols
    if (transport_proto == IPPROTO_TCP) {
        if (src_port == 80 || dst_port == 80) return "HTTP";
        if (src_port == 443 || dst_port == 443) return "HTTPS";
        if (src_port == 22 || dst_port == 22) return "SSH";
        if (src_port == 21 || dst_port == 21) return "FTP";
        if (src_port == 25 || dst_port == 25) return "SMTP";
        if (src_port == 587 || dst_port == 587) return "SMTP";
        if (src_port == 993 || dst_port == 993) return "IMAPS";
        if (src_port == 995 || dst_port == 995) return "POP3S";
        return "TCP";
    } else if (transport_proto == IPPROTO_UDP) {
        if (src_port == 53 || dst_port == 53) return "DNS";
        if (src_port == 67 || dst_port == 67) return "DHCP";
        if (src_port == 68 || dst_port == 68) return "DHCP";
        if (src_port == 123 || dst_port == 123) return "NTP";
        if (src_port == 161 || dst_port == 161) return "SNMP";
        return "UDP";
    }
    
    return "UNKNOWN";
}

std::string ProtocolParser::ipToString(uint32_t ip) {
    std::ostringstream oss;
    oss << ((ip >> 24) & 0xFF) << "."
        << ((ip >> 16) & 0xFF) << "."
        << ((ip >> 8) & 0xFF) << "."
        << (ip & 0xFF);
    return oss.str();
}
