/*
    This file is part of mDNS Reflector (mdns-reflector), a lightweight and performant multicast DNS (mDNS) reflector.
    Copyright (C) 2021 Yuxiang Zhu <me@yux.im>

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

#ifndef PACKET_FILTER_H
#define PACKET_FILTER_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

/**
 * Filter link-local IPv6 addresses (fe80::/10) from mDNS packets.
 * 
 * This function removes AAAA records containing link-local IPv6 addresses
 * from mDNS response packets. Link-local addresses are interface-specific
 * and should not be forwarded across network segments.
 * 
 * @param packet: Pointer to the mDNS packet buffer (will be modified in-place)
 * @param packet_len: Pointer to packet length (will be updated if records are filtered)
 * @return: true if packet should be forwarded, false if it should be dropped
 *          (returns false when all AAAA records were link-local)
 */
bool filter_link_local_aaaa(uint8_t *packet, size_t *packet_len);

#endif /* PACKET_FILTER_H */
