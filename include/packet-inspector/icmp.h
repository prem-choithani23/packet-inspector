//
// Created by prem-choithani on 12/3/26.
//

#ifndef PACKET_INSPECTOR_ICMP_H
#define PACKET_INSPECTOR_ICMP_H
#include <stdint.h>

#include "common.h"


typedef struct {
    uint8_t type;
    uint8_t code;
    uint16_t checksum;
    uint16_t identifier;
    uint16_t sequence_no;
} pi_icmp_echo_header;

pi_status pi_parse_icmp_echo(
    pi_byte_view input,
    pi_icmp_echo_header *output,
    pi_byte_view *data
);

uint16_t pi_icmp_checksum(pi_byte_view input);

#define ICMP_HEADER_SIZE 8
#define ICMP_ECHO_REPLY 0
#define ICMP_ECHO_REQUEST 8
#define ICMP_TYPE_OFFSET 0
#define ICMP_IDENTIFIER_OFFSET 4
#define ICMP_SEQUENCE_OFFSET 6
#define ICMP_CODE_OFFSET 1
#define ICMP_CHECKSUM_OFFSET 2


#endif //PACKET_INSPECTOR_ICMP_H
