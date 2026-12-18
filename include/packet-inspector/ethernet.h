//
// Created by prem-choithani on 12/3/26.
//

#ifndef PACKET_INSPECTOR_ETHERNET_H
#define PACKET_INSPECTOR_ETHERNET_H

#include "common.h"
typedef struct {
    uint8_t destination_mac[6];
    uint8_t source_mac[6];
    uint16_t ether_type;
}pi_ethernet_header;

pi_status pi_parse_ethernet( pi_byte_view  input,  pi_ethernet_header * output ,  pi_byte_view * payload);



#define MIN_ETHERNET_HDR_LEN 14
#define LEN_MAC_ADDRESS 6
#define LEN_ETH_TYPE_FIELD 2


#define OFF_DST_MAC 0
#define OFF_SRC_MAC 6
#define OFF_ETH_TYPE 12

#endif //PACKET_INSPECTOR_ETHERNET_H
