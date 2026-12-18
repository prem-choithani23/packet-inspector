//
// Created by prem-choithani on 12/3/26.
//



#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <netinet/in.h>

#include "packet-inspector/byte-order.h"
#include "packet-inspector/icmp.h"

void reset_output_data( pi_icmp_echo_header *output, pi_byte_view *data) {
    if (output != NULL) memset(output, 0, sizeof(*output));

    if (data != NULL) {
        data->data = NULL;
        data->length = 0;
    }
}

pi_status pi_parse_icmp_echo(pi_byte_view input, pi_icmp_echo_header *output, pi_byte_view *data) {

    reset_output_data(output, data);

    if (input.data == NULL || output == NULL ) return PI_ERR_INVALID_ARGUMENT;

    if (input.length < 8 ) {
        return PI_ERR_TRUNCATED;
    }

    const uint8_t type = input.data[ICMP_TYPE_OFFSET];
    const uint8_t code = input.data[ICMP_CODE_OFFSET];
    const uint16_t identification = network_to_host_short(input.data , ICMP_IDENTIFIER_OFFSET);
    const uint16_t sequence = network_to_host_short(input.data , ICMP_SEQUENCE_OFFSET);

    if (type != ICMP_ECHO_REQUEST && type != ICMP_ECHO_REPLY) {
        return PI_ERR_UNSUPPORTED;
    }

    if (code != 0){
        return PI_ERR_MALFORMED;
    }

    output->type = type;
    output->code = code;
    output->identifier = identification;
    output->sequence_no= sequence;
    output->checksum = network_to_host_short(input.data , ICMP_CHECKSUM_OFFSET);

    if (data != NULL) {
        data->data = input.data + ICMP_HEADER_SIZE;
        data->length = input.length - ICMP_HEADER_SIZE;
    }

    return PI_OK;

}

uint16_t pi_icmp_checksum(pi_byte_view input) {

    const void *buf = input.data;
    size_t len = input.length;
    uint32_t accumulator = 0;

    size_t oddLen = len%2;

    size_t iterations = len/2 + oddLen;

    const uint8_t *bytes = buf;

    for (size_t word=0; word < iterations; word++) {

        uint16_t value;
        if (oddLen && word == iterations - 1) {
            value = (uint16_t)((uint16_t)bytes[word * 2] << 8);
        }
        else {
            value = network_to_host_short(bytes , word*2);
        }
        accumulator += value;
    }

    uint16_t upper_half = accumulator >> 16;
    uint16_t lower_half = accumulator & 0xFFFF;

    // perform folded sum
    accumulator = lower_half + upper_half;

    // check if carry is generated from folded sum again
    accumulator = (accumulator >> 16 )+ (accumulator & 0xFFFF);

    uint16_t checksum = ~(uint16_t)(accumulator & 0xFFFF);

    // void * buffer = (void *)&buf;


    return checksum;
}

#include <stdio.h>
