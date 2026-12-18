//
// Created by prem-choithani on 12/6/26.
//

#ifndef PACKET_INSPECTOR_IP_H
#define PACKET_INSPECTOR_IP_H
#include <stdint.h>

#include "common.h"

typedef struct {
    uint8_t version_ihl;
    uint8_t type_of_service;
    uint16_t total_length;
    uint16_t identification;
    uint16_t flags_fragment;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t checksum;
    uint8_t source_address[4];
    uint8_t destination_address[4];
}pi_ip_header;

pi_status pi_parse_ipv4(
    pi_byte_view input,
    pi_ip_header *output,
    pi_byte_view * options,
    pi_byte_view * payload
);


#define IP_VERSION_OFFSET       0
#define IP_IHL_OFFSET           0
#define IP_TOS_OFFSET           1
#define IP_TOTAL_LENGTH_OFFSET  2
#define IP_IDENTIFICATION_OFFSET 4
#define IP_FLAGS_OFFSET         6
#define IP_FRAGMENT_OFFSET      6
#define IP_TTL_OFFSET           8
#define IP_PROTOCOL_OFFSET      9
#define IP_CHECKSUM_OFFSET      10
#define IP_SRC_ADDR_OFFSET      12
#define IP_DST_ADDR_OFFSET      16
#define IP_HEADER_SIZE          20

#endif //PACKET_INSPECTOR_IP_H
