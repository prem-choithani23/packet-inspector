//
// Created by prem-choithani on 12/6/26.
//

#include "packet-inspector/ip.h"

#include <stdbool.h>
#include <string.h>

#include "packet-inspector/byte-order.h"


void reset_output_options_payload( pi_ip_header * output, pi_byte_view *options , pi_byte_view * payload) {
    if (output != NULL) memset(output, 0, sizeof(*output));

    if (options != NULL) {
        options->data = NULL;
        options->length = 0;
    }

    if (payload != NULL) {
        payload->data = NULL;
        payload->length = 0;
    }
}

pi_status pi_parse_ipv4(pi_byte_view input, pi_ip_header *output, pi_byte_view * options , pi_byte_view * payload) {

    reset_output_options_payload(output, options ,payload);

    if (input.data == NULL || output == NULL)
        return PI_ERR_INVALID_ARGUMENT;

    if (input.length < IP_HEADER_SIZE)
        return PI_ERR_TRUNCATED;

    const uint8_t version = (input.data[IP_VERSION_OFFSET] & 0XF0) >> 4;
    const uint8_t ihl = input.data[IP_VERSION_OFFSET] & 0x0F;
    const uint8_t type_of_service = input.data[IP_TOS_OFFSET];
    const uint16_t total_length = network_to_host_short(input.data , IP_TOTAL_LENGTH_OFFSET);
    const uint16_t identification = network_to_host_short(input.data , IP_IDENTIFICATION_OFFSET);
    const uint8_t ttl = input.data[IP_TTL_OFFSET];
    const uint8_t protocol = input.data[IP_PROTOCOL_OFFSET];
    const uint16_t checksum = network_to_host_short(input.data , IP_CHECKSUM_OFFSET);

    if (version != 4)
        return PI_ERR_UNSUPPORTED;

    if (ihl < 5)
        return PI_ERR_MALFORMED;

    const size_t header_length = (size_t)ihl * 4;

    if (total_length < header_length)
        return PI_ERR_MALFORMED;

    if (input.length < header_length)
        return PI_ERR_TRUNCATED;

    if (total_length > input.length)
        return PI_ERR_TRUNCATED;

    output->version_ihl = input.data[IP_VERSION_OFFSET];
    output->type_of_service = type_of_service;
    output->total_length = total_length;
    output->checksum = checksum;
    output->ttl = ttl;
    output->identification  = identification;
    output->protocol = protocol;
    output->flags_fragment = network_to_host_short(input.data , IP_FRAGMENT_OFFSET);
    memcpy(output->source_address , input.data + IP_SRC_ADDR_OFFSET , sizeof(output->source_address));
    memcpy(output->destination_address, input.data + IP_DST_ADDR_OFFSET , sizeof(output->destination_address));

    if (options != NULL && ihl > 5) {
        options->data = input.data + IP_HEADER_SIZE;
        options->length = header_length - IP_HEADER_SIZE;
    }
    if (payload != NULL) {
        payload->data = input.data + header_length;
        payload->length = total_length - header_length;
    }
    return PI_OK;
}
