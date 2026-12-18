//
// Created by prem-choithani on 12/3/26.
//

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "packet-inspector/ethernet.h"

#define ETHERTYPE_IPV4 0x0800
#define ETHERTYPE_ARP  0x0806

#define RUN_TEST(test_fn) do { \
    printf("Running %-40s ... ", #test_fn); \
    test_fn(); \
    printf("PASSED\n"); \
} while (0)

/* 1. Valid Ethernet frame containing IPv4 EtherType */
static void test_valid_ipv4_frame(void) {
    uint8_t raw_frame[] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, /* Dst MAC */
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, /* Src MAC */
        0x08, 0x00,                         /* EtherType: IPv4 */
        0x45, 0x00, 0x00, 0x28              /* Payload */
    };

    pi_byte_view input = { .data = raw_frame, .length = sizeof(raw_frame) };
    pi_ethernet_header header = {0};
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ethernet(input, &header, &payload);

    assert(status == PI_OK);
    assert(memcmp(header.destination_mac, &raw_frame[0], 6) == 0);
    assert(memcmp(header.source_mac, &raw_frame[6], 6) == 0);
    assert(header.ether_type == ETHERTYPE_IPV4);
}

/* 2. Valid Ethernet frame containing ARP EtherType */
static void test_valid_arp_frame(void) {
    uint8_t raw_frame[] = {
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, /* Dst MAC */
        0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, /* Src MAC */
        0x08, 0x06,                         /* EtherType: ARP */
        0x00, 0x01                          /* Payload */
    };

    pi_byte_view input = { .data = raw_frame, .length = sizeof(raw_frame) };
    pi_ethernet_header header = {0};
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ethernet(input, &header, &payload);

    assert(status == PI_OK);
    assert(memcmp(header.destination_mac, &raw_frame[0], 6) == 0);
    assert(memcmp(header.source_mac, &raw_frame[6], 6) == 0);
    assert(header.ether_type == ETHERTYPE_ARP);
}

/* 3. Input shorter than 14 bytes */
static void test_input_shorter_than_14_bytes(void) {
    uint8_t short_frame[13] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x08
    };

    pi_byte_view input = { .data = short_frame, .length = sizeof(short_frame) };
    pi_ethernet_header header = {0};
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ethernet(input, &header, &payload);
    assert(status == PI_ERR_TRUNCATED);

    /* 0-length input */
    pi_byte_view empty_input = { .data = short_frame, .length = 0 };
    status = pi_parse_ethernet(empty_input, &header, &payload);
    assert(status == PI_ERR_TRUNCATED);
}

/* 4. NULL input pointer */
static void test_null_input_pointer(void) {
    pi_byte_view input = { .data = NULL, .length = 20 };
    pi_ethernet_header header = {0};
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ethernet(input, &header, &payload);
    assert(status == PI_ERR_INVALID_ARGUMENT);
}

/* 5. NULL header output pointer */
static void test_null_header_output_pointer(void) {
    uint8_t raw_frame[18] = {0};
    raw_frame[12] = 0x08;
    raw_frame[13] = 0x00;

    pi_byte_view input = { .data = raw_frame, .length = sizeof(raw_frame) };
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ethernet(input, NULL, &payload);
    assert(status == PI_ERR_INVALID_ARGUMENT);
}

/* 6. NULL payload output pointer */
static void test_null_payload_output_pointer(void) {
    uint8_t raw_frame[18] = {0};
    raw_frame[12] = 0x08;
    raw_frame[13] = 0x00;

    pi_byte_view input = { .data = raw_frame, .length = sizeof(raw_frame) };
    pi_ethernet_header header = {0};

    pi_status status = pi_parse_ethernet(input, &header, NULL);
    assert(status == PI_ERR_INVALID_ARGUMENT);
}

/* 7. Verify that the original input bytes remain unchanged */
static void test_input_remains_unchanged(void) {
    uint8_t raw_frame[] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
        0x08, 0x00,
        0xDE, 0xAD, 0xBE, 0xEF
    };
    uint8_t original_copy[sizeof(raw_frame)];
    memcpy(original_copy, raw_frame, sizeof(raw_frame));

    pi_byte_view input = { .data = raw_frame, .length = sizeof(raw_frame) };
    pi_ethernet_header header = {0};
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ethernet(input, &header, &payload);

    assert(status == PI_OK);
    assert(memcmp(raw_frame, original_copy, sizeof(raw_frame)) == 0);
}

/* 8. Verify that the payload points to the correct offset and has the correct length */
static void test_payload_offset_and_length(void) {
    uint8_t raw_frame[] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x08, 0x00,
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60
    };

    pi_byte_view input = { .data = raw_frame, .length = sizeof(raw_frame) };
    pi_ethernet_header header = {0};
    pi_byte_view payload = {0};

    pi_status status = pi_parse_ethernet(input, &header, &payload);

    assert(status == PI_OK);
    assert(payload.data == (raw_frame + MIN_ETHERNET_HDR_LEN));
    assert(payload.length == 6);
    assert(payload.data[0] == 0x10);
    assert(payload.data[5] == 0x60);

    /* Exact 14-byte header-only frame (0-byte payload) */
    pi_byte_view header_only = { .data = raw_frame, .length = MIN_ETHERNET_HDR_LEN };
    pi_byte_view empty_payload = {0};

    status = pi_parse_ethernet(header_only, &header, &empty_payload);

    assert(status == PI_OK);
    assert(empty_payload.length == 0);
}

int main(void) {
    RUN_TEST(test_valid_ipv4_frame);
    RUN_TEST(test_valid_arp_frame);
    RUN_TEST(test_input_shorter_than_14_bytes);
    RUN_TEST(test_null_input_pointer);
    RUN_TEST(test_null_header_output_pointer);
    RUN_TEST(test_null_payload_output_pointer);
    RUN_TEST(test_input_remains_unchanged);
    RUN_TEST(test_payload_offset_and_length);

    printf("All tests passed!\n");
    return 0;
}
