//
// Created by prem-choithani on 12/3/26.
//

#ifndef PACKET_INSPECTOR_BYTE_ORDER_H
#define PACKET_INSPECTOR_BYTE_ORDER_H
#include <stddef.h>
#include <stdint.h>


uint16_t network_to_host_short(const uint8_t * data  , size_t offset);
uint32_t network_to_host_long(const uint8_t * data  , size_t offset);

uint16_t host_to_network_short(const uint8_t * data  , size_t offset);
uint32_t host_to_network_long(const uint8_t * data  , size_t offset);

#endif //PACKET_INSPECTOR_BYTE_ORDER_H
