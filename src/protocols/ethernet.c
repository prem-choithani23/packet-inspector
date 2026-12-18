//
// Created by prem-choithani on 12/3/26.
//

#include "packet-inspector/common.h"
#include "packet-inspector/ethernet.h"

#include <string.h>
#include <netinet/in.h>

pi_status pi_parse_ethernet(pi_byte_view input , pi_ethernet_header * output ,pi_byte_view * payload) {
    if (input.data == NULL || output == NULL || payload == NULL) return PI_ERR_INVALID_ARGUMENT;

    if (input.length < MIN_ETHERNET_HDR_LEN) {
        memset(output, 0, sizeof(*output));
        payload->data = NULL;
        payload->length = 0;
        return PI_ERR_TRUNCATED;
    }

    memcpy(output->destination_mac , &input.data[OFF_DST_MAC] , LEN_MAC_ADDRESS);
    memcpy(output->source_mac , &input.data[OFF_SRC_MAC] , LEN_MAC_ADDRESS);

    output->ether_type = network_to_host_short(input.data , OFF_ETH_TYPE);

    payload->data = input.data + MIN_ETHERNET_HDR_LEN;
    payload->length = input.length - MIN_ETHERNET_HDR_LEN;

    return PI_OK;
}
