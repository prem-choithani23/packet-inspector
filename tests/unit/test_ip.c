//
// Created by prem-choithani on 12/6/26.
//

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "packet-inspector/ip.h"

/*
 * Helper: Creates a valid IPv4 packet.
 *
 * version = 4
 * IHL     = 5 (20 bytes)
 * TOS     = 0
 * Total Length = 24 bytes
 * Identification = 0x1234
 * Flags/Fragment = 0x4000 (Don't Fragment)
 * TTL = 64
 * Protocol = 6 (TCP)
 * Checksum = 0xABCD
 * Source = 192.168.1.10
 * Destination = 192.168.1.20
 * Payload = DE AD BE EF
 */
static uint8_t valid_packet[] = {
    0x45, 0x00,
    0x00, 0x18,
    0x12, 0x34,
    0x40, 0x00,
    0x40, 0x06,
    0xAB, 0xCD,
    0xC0, 0xA8, 0x01, 0x0A,
    0xC0, 0xA8, 0x01, 0x14,
    0xDE, 0xAD, 0xBE, 0xEF
};


/* 1. Valid IPv4 packet */
static void test_valid_ipv4_packet(void) {

    pi_byte_view input = {
        .data = valid_packet,
        .length = sizeof(valid_packet)
    };

    pi_ip_header header = {0};
    pi_byte_view options = {0};
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ipv4(
        input, &header, &options, &payload
    );

    assert(status == PI_OK);

    assert(header.version_ihl == 0x45);
    assert(header.type_of_service == 0x00);
    assert(header.total_length == 24);
    assert(header.identification == 0x1234);
    assert(header.flags_fragment == 0x4000);
    assert(header.ttl == 64);
    assert(header.protocol == 6);
    assert(header.checksum == 0xABCD);

    assert(memcmp(header.source_address,
                  (uint8_t[]){192, 168, 1, 10}, 4) == 0);

    assert(memcmp(header.destination_address,
                  (uint8_t[]){192, 168, 1, 20}, 4) == 0);

    assert(options.length == 0);
    assert(payload.length == 4);

    assert(memcmp(payload.data,
                  (uint8_t[]){0xDE, 0xAD, 0xBE, 0xEF}, 4) == 0);
}


/* 2. Valid IPv4 packet with options */
static void test_ipv4_with_options(void) {

    uint8_t packet[] = {
        0x46, 0x00,
        0x00, 0x1C,
        0x12, 0x34,
        0x40, 0x00,
        0x40, 0x06,
        0xAB, 0xCD,
        0xC0, 0xA8, 0x01, 0x0A,
        0xC0, 0xA8, 0x01, 0x14,

        /* 4 bytes of IPv4 options */
        0x01, 0x01, 0x00, 0x00,

        /* Payload */
        0xDE, 0xAD, 0xBE, 0xEF
    };

    pi_byte_view input = {
        .data = packet,
        .length = sizeof(packet)
    };

    pi_ip_header header = {0};
    pi_byte_view options = {0};
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ipv4(
        input, &header, &options, &payload
    );

    assert(status == PI_OK);

    assert(header.version_ihl == 0x46);

    assert(options.length == 4);
    assert(options.data == packet + IP_HEADER_SIZE);

    assert(memcmp(options.data,
                  (uint8_t[]){0x01, 0x01, 0x00, 0x00}, 4) == 0);

    assert(payload.length == 4);
    assert(payload.data == packet + 24);

    assert(memcmp(payload.data,
                  (uint8_t[]){0xDE, 0xAD, 0xBE, 0xEF}, 4) == 0);
}


/* 3. IPv4 packet with maximum IHL (60 bytes) */
static void test_maximum_ihl(void) {

    uint8_t packet[64] = {0};

    packet[0] = 0x4F;  /* Version 4, IHL 15 = 60 bytes */
    packet[2] = 0x00;
    packet[3] = 0x40;  /* Total length = 64 */

    packet[8] = 64;
    packet[9] = 17;    /* UDP */

    pi_byte_view input = {
        .data = packet,
        .length = sizeof(packet)
    };

    pi_ip_header header = {0};
    pi_byte_view options = {0};
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ipv4(
        input, &header, &options, &payload
    );

    assert(status == PI_OK);

    assert(options.length == 40);
    assert(options.data == packet + 20);

    assert(payload.length == 4);
    assert(payload.data == packet + 60);
}


/* 4. Unsupported IP version */
static void test_unsupported_ip_version(void) {

    uint8_t packet[20] = {0};

    packet[0] = 0x65;  /* Version 6, IHL 5 */

    pi_byte_view input = {
        .data = packet,
        .length = sizeof(packet)
    };

    pi_ip_header header = {0};
    pi_byte_view options = {0};
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ipv4(
        input, &header, &options, &payload
    );

    assert(status == PI_ERR_UNSUPPORTED);
}


/* 5. Invalid IHL (less than 5) */
static void test_invalid_ihl(void) {

    uint8_t packet[20] = {0};

    packet[0] = 0x44;  /* Version 4, IHL 4 */

    pi_byte_view input = {
        .data = packet,
        .length = sizeof(packet)
    };

    pi_ip_header header = {0};
    pi_byte_view options = {0};
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ipv4(
        input, &header, &options, &payload
    );

    assert(status == PI_ERR_MALFORMED);
}


/* 6. IHL indicates header larger than available input */
static void test_header_length_exceeds_input(void) {

    uint8_t packet[20] = {0};

    packet[0] = 0x46;  /* IHL = 24 bytes */

    pi_byte_view input = {
        .data = packet,
        .length = sizeof(packet)
    };

    pi_ip_header header = {0};
    pi_byte_view options = {0};
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ipv4(
        input, &header, &options, &payload
    );

    assert(status == PI_ERR_TRUNCATED);
}


/* 7. Input shorter than minimum IPv4 header */
static void test_input_shorter_than_header(void) {

    uint8_t packet[19] = {0};

    packet[0] = 0x45;

    pi_byte_view input = {
        .data = packet,
        .length = sizeof(packet)
    };

    pi_ip_header header = {0};
    pi_byte_view options = {0};
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ipv4(
        input, &header, &options, &payload
    );

    assert(status == PI_ERR_TRUNCATED);
}


/* 8. Total length smaller than header length */
static void test_total_length_smaller_than_header(void) {

    uint8_t packet[20] = {0};

    packet[0] = 0x45;
    packet[2] = 0x00;
    packet[3] = 0x10;  /* Total length = 16 */

    pi_byte_view input = {
        .data = packet,
        .length = sizeof(packet)
    };

    pi_ip_header header = {0};
    pi_byte_view options = {0};
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ipv4(
        input, &header, &options, &payload
    );

    assert(status == PI_ERR_MALFORMED);
}


/* 9. Total length exceeds available input */
static void test_total_length_exceeds_input(void) {

    uint8_t packet[20] = {0};

    packet[0] = 0x45;
    packet[2] = 0x00;
    packet[3] = 0x40;  /* Total length = 64 */

    pi_byte_view input = {
        .data = packet,
        .length = sizeof(packet)
    };

    pi_ip_header header = {0};
    pi_byte_view options = {0};
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ipv4(
        input, &header, &options, &payload
    );

    assert(status == PI_ERR_TRUNCATED);
}


/* 10. NULL input */
static void test_null_input(void) {

    pi_byte_view input = {
        .data = NULL,
        .length = 20
    };

    pi_ip_header header = {0};
    pi_byte_view options = {0};
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ipv4(
        input, &header, &options, &payload
    );

    assert(status == PI_ERR_INVALID_ARGUMENT);
}


/* 11. NULL header output */
static void test_null_header_output(void) {

    pi_byte_view input = {
        .data = valid_packet,
        .length = sizeof(valid_packet)
    };

    pi_byte_view options = {0};
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ipv4(
        input, NULL, &options, &payload
    );

    assert(status == PI_ERR_INVALID_ARGUMENT);
}


/* 12. NULL optional options output */
static void test_null_optional_options_output(void) {

    pi_byte_view input = {
        .data = valid_packet,
        .length = sizeof(valid_packet)
    };

    pi_ip_header header = {0};
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ipv4(
        input, &header, NULL, &payload
    );

    assert(status == PI_OK);

    assert(header.version_ihl == 0x45);
    assert(header.protocol == 6);
    assert(payload.length == 4);
}


/* 13. NULL optional payload output */
static void test_null_optional_payload_output(void) {

    pi_byte_view input = {
        .data = valid_packet,
        .length = sizeof(valid_packet)
    };

    pi_ip_header header = {0};
    pi_byte_view options = {0};

    pi_status status = pi_parse_ipv4(
        input, &header, &options, NULL
    );

    assert(status == PI_OK);

    assert(header.version_ihl == 0x45);
    assert(header.identification == 0x1234);
    assert(options.length == 0);
}


/* 14. Empty payload (exactly 20-byte IPv4 packet) */
static void test_empty_payload(void) {

    uint8_t packet[20] = {0};

    packet[0] = 0x45;
    packet[2] = 0x00;
    packet[3] = 0x14;

    pi_byte_view input = {
        .data = packet,
        .length = sizeof(packet)
    };

    pi_ip_header header = {0};
    pi_byte_view options = {0};

    pi_byte_view payload = {
        .data = packet,
        .length = 99
    };

    pi_status status = pi_parse_ipv4(
        input, &header, &options, &payload
    );

    assert(status == PI_OK);

    assert(options.length == 0);
    assert(payload.data == packet + IP_HEADER_SIZE);
    assert(payload.length == 0);
}


/* 15. Verify output reset on failure */
static void test_output_reset_on_failure(void) {

    pi_ip_header header = {
        .version_ihl = 0xFF,
        .type_of_service = 0xFF,
        .total_length = 0xFFFF,
        .identification = 0xFFFF,
        .flags_fragment = 0xFFFF,
        .ttl = 0xFF,
        .protocol = 0xFF,
        .checksum = 0xFFFF,
        .source_address = {255, 255, 255, 255},
        .destination_address = {255, 255, 255, 255}
    };

    uint8_t dummy = 0x42;

    pi_byte_view options = {
        .data = &dummy,
        .length = 123
    };

    pi_byte_view payload = {
        .data = &dummy,
        .length = 456
    };

    uint8_t bad_packet[4] = {
        0x45, 0x00, 0x00, 0x18
    };

    pi_byte_view input = {
        .data = bad_packet,
        .length = sizeof(bad_packet)
    };

    pi_status status = pi_parse_ipv4(
        input, &header, &options, &payload
    );

    assert(status != PI_OK);

    assert(header.version_ihl == 0);
    assert(header.type_of_service == 0);
    assert(header.total_length == 0);
    assert(header.identification == 0);
    assert(header.flags_fragment == 0);
    assert(header.ttl == 0);
    assert(header.protocol == 0);
    assert(header.checksum == 0);

    assert(memcmp(header.source_address,
                  (uint8_t[]){0, 0, 0, 0}, 4) == 0);

    assert(memcmp(header.destination_address,
                  (uint8_t[]){0, 0, 0, 0}, 4) == 0);

    assert(options.data == NULL);
    assert(options.length == 0);

    assert(payload.data == NULL);
    assert(payload.length == 0);
}


/* 16. Verify payload pointer and length */
static void test_payload_pointer_and_length(void) {

    pi_byte_view input = {
        .data = valid_packet,
        .length = sizeof(valid_packet)
    };

    pi_ip_header header = {0};
    pi_byte_view options = {0};
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ipv4(
        input, &header, &options, &payload
    );

    assert(status == PI_OK);

    assert(payload.data == valid_packet + IP_HEADER_SIZE);
    assert(payload.length == 4);

    assert(payload.data[0] == 0xDE);
    assert(payload.data[1] == 0xAD);
    assert(payload.data[2] == 0xBE);
    assert(payload.data[3] == 0xEF);
}


/* 17. Verify Ethernet padding is excluded from IPv4 payload */
static void test_trailing_bytes_excluded(void) {

    uint8_t packet[] = {
        0x45, 0x00,
        0x00, 0x18,
        0x12, 0x34,
        0x40, 0x00,
        0x40, 0x06,
        0xAB, 0xCD,
        0xC0, 0xA8, 0x01, 0x0A,
        0xC0, 0xA8, 0x01, 0x14,

        /* IPv4 payload */
        0xDE, 0xAD, 0xBE, 0xEF,

        /* Extra trailing bytes (Ethernet padding) */
        0xAA, 0xBB, 0xCC, 0xDD
    };

    pi_byte_view input = {
        .data = packet,
        .length = sizeof(packet)
    };

    pi_ip_header header = {0};
    pi_byte_view options = {0};
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ipv4(
        input, &header, &options, &payload
    );

    assert(status == PI_OK);

    assert(header.total_length == 24);

    assert(payload.length == 4);
    assert(payload.data == packet + IP_HEADER_SIZE);

    assert(memcmp(payload.data,
                  (uint8_t[]){0xDE, 0xAD, 0xBE, 0xEF}, 4) == 0);
}


int main(void) {

    test_valid_ipv4_packet();
    test_ipv4_with_options();
    test_maximum_ihl();
    test_unsupported_ip_version();
    test_invalid_ihl();
    test_header_length_exceeds_input();
    test_input_shorter_than_header();
    test_total_length_smaller_than_header();
    test_total_length_exceeds_input();
    test_null_input();
    test_null_header_output();
    test_null_optional_options_output();
    test_null_optional_payload_output();
    test_empty_payload();
    test_output_reset_on_failure();
    test_payload_pointer_and_length();
    test_trailing_bytes_excluded();

    printf("All IPv4 parser tests passed successfully!\n");

    return 0;
}
