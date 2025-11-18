/*
    Link-local IPv6 address filtering for mdns-reflector
    Add this code to handle filtering of fe80::/10 addresses from mDNS packets
*/

#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "packet_filter.h"

/**
 * Check if an IPv6 address is link-local (fe80::/10)
 */
static inline bool is_ipv6_link_local(const struct in6_addr *addr) {
    return (addr->s6_addr[0] == 0xfe) && ((addr->s6_addr[1] & 0xc0) == 0x80);
}

/**
 * DNS record types
 */
#define DNS_TYPE_AAAA  28   // IPv6 address

/**
 * Skip over a DNS name (handles both labels and compression pointers)
 * Returns the number of bytes consumed, or 0 on error
 */
static size_t skip_dns_name(const uint8_t *ptr, size_t remaining, const uint8_t *packet_start) {
    size_t consumed = 0;
    while (remaining > 0 && *ptr != 0) {
        if ((*ptr & 0xc0) == 0xc0) {
            // Compression pointer - 2 bytes
            return consumed + 2;
        } else if (*ptr < 64) {
            // Normal label
            uint8_t len = *ptr;
            if (len + 1 > remaining) return 0;
            ptr += len + 1;
            remaining -= len + 1;
            consumed += len + 1;
        } else {
            // Invalid label type
            return 0;
        }
    }
    if (remaining > 0 && *ptr == 0) {
        return consumed + 1;  // Include null terminator
    }
    return 0;
}

/**
 * Filter link-local IPv6 addresses from an mDNS packet
 * 
 * @param packet: pointer to the mDNS packet buffer
 * @param packet_len: pointer to packet length (will be updated if packet is modified)
 * @return: true if packet should be forwarded, false if it should be dropped
 */
bool filter_link_local_aaaa(uint8_t *packet, size_t *packet_len) {
    if (*packet_len < 12) {
        return true; // Invalid/too small packet, let it through
    }
    
    const uint8_t *packet_start = packet;
    uint8_t *ptr = packet + 12;
    size_t remaining = *packet_len - 12;
    
    // Extract counts from header (network byte order)
    uint16_t qdcount = ntohs(*(uint16_t*)(packet + 4));
    uint16_t ancount = ntohs(*(uint16_t*)(packet + 6));
    uint16_t nscount = ntohs(*(uint16_t*)(packet + 8));
    uint16_t arcount = ntohs(*(uint16_t*)(packet + 10));
    
    // Skip question section
    for (int i = 0; i < qdcount && remaining >= 4; i++) {
        size_t name_len = skip_dns_name(ptr, remaining, packet_start);
        if (name_len == 0 || name_len > remaining) return true;
        ptr += name_len;
        remaining -= name_len;
        
        if (remaining < 4) return true;
        ptr += 4;  // Skip QTYPE (2) and QCLASS (2)
        remaining -= 4;
    }
    
    // Process answer, authority, and additional sections
    uint16_t total_rr = ancount + nscount + arcount;
    uint16_t an_filtered = 0, ns_filtered = 0, ar_filtered = 0;
    bool has_non_link_local_aaaa = false;
    bool has_any_aaaa = false;
    
    uint8_t *write_ptr = ptr;
    uint16_t current_section = 0; // 0=answer, 1=authority, 2=additional
    uint16_t section_counts[3] = {ancount, nscount, arcount};
    uint16_t rr_in_section = 0;
    
    for (int i = 0; i < total_rr && remaining >= 10; i++) {
        // Track which section we're in
        while (current_section < 3 && rr_in_section >= section_counts[current_section]) {
            current_section++;
            rr_in_section = 0;
        }
        
        uint8_t *rr_start = ptr;
        
        // Parse name
        size_t name_len = skip_dns_name(ptr, remaining, packet_start);
        if (name_len == 0 || name_len > remaining) break;
        ptr += name_len;
        remaining -= name_len;
        
        if (remaining < 10) break;
        
        // Parse RR fixed fields
        uint16_t rr_type = ntohs(*(uint16_t*)ptr);
        uint16_t rr_rdlength = ntohs(*(uint16_t*)(ptr + 8));
        
        ptr += 10;
        remaining -= 10;
        
        if (remaining < rr_rdlength) break;
        
        uint8_t *rdata = ptr;
        bool should_filter = false;
        
        // Check if this is an AAAA record with link-local address
        if (rr_type == DNS_TYPE_AAAA && rr_rdlength == 16) {
            has_any_aaaa = true;
            struct in6_addr addr;
            memcpy(&addr, rdata, 16);
            
            if (is_ipv6_link_local(&addr)) {
                should_filter = true;
                if (current_section == 0) an_filtered++;
                else if (current_section == 1) ns_filtered++;
                else ar_filtered++;
            } else {
                has_non_link_local_aaaa = true;
            }
        }
        
        // Copy record if not filtered
        size_t rr_total_len = (ptr + rr_rdlength) - rr_start;
        if (!should_filter) {
            if (write_ptr != rr_start) {
                memmove(write_ptr, rr_start, rr_total_len);
            }
            write_ptr += rr_total_len;
        }
        
        ptr += rr_rdlength;
        remaining -= rr_rdlength;
        rr_in_section++;
    }
    
    // If we filtered any records, update the packet
    uint16_t total_filtered = an_filtered + ns_filtered + ar_filtered;
    if (total_filtered > 0) {
        *packet_len = write_ptr - packet;
        
        // Update section counts in header
        *(uint16_t*)(packet + 6) = htons(ancount - an_filtered);
        *(uint16_t*)(packet + 8) = htons(nscount - ns_filtered);
        *(uint16_t*)(packet + 10) = htons(arcount - ar_filtered);
        
        // If packet had AAAA records but now has none (all were link-local), drop it
        if (has_any_aaaa && !has_non_link_local_aaaa) {
            return false;
        }
    }
    
    return true;
}

/*
 * Integration instructions for reflector.c:
 * 
 * 1. Add this entire code block to a new file: packet_filter.c
 * 
 * 2. Create packet_filter.h with:
 *    #ifndef PACKET_FILTER_H
 *    #define PACKET_FILTER_H
 *    #include <stdint.h>
 *    #include <stdbool.h>
 *    bool filter_link_local_aaaa(uint8_t *packet, size_t *packet_len);
 *    #endif
 * 
 * 3. In reflector.c, add at the top:
 *    #include "packet_filter.h"
 * 
 * 4. In the main event loop (around line 420), BEFORE forwarding packets,
 *    add the filtering call. Replace this section:
 * 
 *    for (struct reflection_if *dst_rif = rif->zone->first_if; dst_rif; dst_rif = dst_rif->next) {
 *        if (dst_rif == rif)
 *            continue;
 * 
 *    With:
 * 
 *    // Filter link-local IPv6 addresses before forwarding
 *    size_t filtered_size = (size_t)recv_size;
 *    if (!filter_link_local_aaaa((uint8_t*)buffer, &filtered_size)) {
 *        log_msg(LOG_INFO, "dropping packet with only link-local IPv6 addresses");
 *        continue;  // Skip forwarding this packet
 *    }
 *    if (filtered_size != (size_t)recv_size) {
 *        log_msg(LOG_DEBUG, "filtered link-local addresses, packet size %zd -> %zd", 
 *                recv_size, filtered_size);
 *    }
 * 
 *    for (struct reflection_if *dst_rif = rif->zone->first_if; dst_rif; dst_rif = dst_rif->next) {
 *        if (dst_rif == rif)
 *            continue;
 * 
 * 5. Update the sendto call to use filtered_size instead of recv_size:
 * 
 *    if (sendto(dst_rif->send_fd, buffer, filtered_size, 0, dst, dst_len) == -1) {
 * 
 * 6. Update Makefile/build system to compile packet_filter.c
 */
