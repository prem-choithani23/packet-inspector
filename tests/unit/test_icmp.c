
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../include/packet-inspector/icmp.h"

/* 1. Valid Echo Request (Type 8, Code 0) */
static void test_valid_echo_request(void) {
    uint8_t packet[] = {
        0x08, 0x00,
        0xF7, 0xFF,
        0x12, 0x34,
        0x00, 0x01,
        'p', 'i', 'n', 'g'
    };

    pi_byte_view input = { .data = packet, .length = sizeof(packet) };
    pi_icmp_echo_header header = {0};
    pi_byte_view data = {0};

    pi_status status = pi_parse_icmp_echo(input, &header, &data);

    assert(status == PI_OK);
    assert(header.type == ICMP_ECHO_REQUEST);
    assert(header.code == 0);
    assert(header.checksum == 0xF7FF);
    assert(header.identifier == 0x1234);
    assert(header.sequence_no == 1);
    assert(data.length == 4);
    assert(memcmp(data.data, "ping", 4) == 0);
}

/* 2. Valid Echo Reply (Type 0, Code 0) */
static void test_valid_echo_reply(void) {
    uint8_t packet[] = {
        0x00, 0x00,
        0xFF, 0xFF,
        0xAB, 0xCD,
        0x00, 0x0A,
        'p', 'o', 'n', 'g'
    };

    pi_byte_view input = { .data = packet, .length = sizeof(packet) };
    pi_icmp_echo_header header = {0};
    pi_byte_view data = {0};

    pi_status status = pi_parse_icmp_echo(input, &header, &data);

    assert(status == PI_OK);
    assert(header.type == ICMP_ECHO_REPLY);
    assert(header.code == 0);
    assert(header.checksum == 0xFFFF);
    assert(header.identifier == 0xABCD);
    assert(header.sequence_no == 10);
    assert(data.length == 4);
    assert(memcmp(data.data, "pong", 4) == 0);
}

/* 3. Unsupported ICMP type */
static void test_unsupported_icmp_type(void) {
    uint8_t packet[8] = {
        0x03, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00
    };

    pi_byte_view input = { .data = packet, .length = sizeof(packet) };
    pi_icmp_echo_header header = {0};
    pi_byte_view data = {0};

    pi_status status = pi_parse_icmp_echo(input, &header, &data);

    assert(status == PI_ERR_UNSUPPORTED);
}

/* 4. Echo Request with nonzero code */
static void test_echo_request_nonzero_code(void) {
    uint8_t packet[8] = {
        ICMP_ECHO_REQUEST, 0x01,
        0x00, 0x00,
        0x12, 0x34,
        0x00, 0x01
    };

    pi_byte_view input = { .data = packet, .length = sizeof(packet) };
    pi_icmp_echo_header header = {0};
    pi_byte_view data = {0};

    pi_status status = pi_parse_icmp_echo(input, &header, &data);

    assert(status == PI_ERR_MALFORMED);
}

/* 5. Echo Reply with nonzero code */
static void test_echo_reply_nonzero_code(void) {
    uint8_t packet[8] = {
        ICMP_ECHO_REPLY, 0x05,
        0x00, 0x00,
        0x12, 0x34,
        0x00, 0x01
    };

    pi_byte_view input = { .data = packet, .length = sizeof(packet) };
    pi_icmp_echo_header header = {0};
    pi_byte_view data = {0};

    pi_status status = pi_parse_icmp_echo(input, &header, &data);

    assert(status == PI_ERR_MALFORMED);
}

/* 6. Input shorter than 8 bytes */
static void test_input_shorter_than_8_bytes(void) {
    uint8_t short_packet[7] = {
        ICMP_ECHO_REQUEST, 0x00, 0x00, 0x00,
        0x12, 0x34, 0x00
    };

    pi_byte_view input = { .data = short_packet, .length = sizeof(short_packet) };
    pi_icmp_echo_header header = {0};
    pi_byte_view data = {0};

    pi_status status = pi_parse_icmp_echo(input, &header, &data);

    assert(status == PI_ERR_TRUNCATED);

    pi_byte_view empty_input = { .data = short_packet, .length = 0 };

    status = pi_parse_icmp_echo(empty_input, &header, &data);

    assert(status == PI_ERR_TRUNCATED);
}

/* 7. NULL input */
static void test_null_input(void) {
    pi_byte_view input = { .data = NULL, .length = 12 };
    pi_icmp_echo_header header = {0};
    pi_byte_view data = {0};

    pi_status status = pi_parse_icmp_echo(input, &header, &data);

    assert(status == PI_ERR_INVALID_ARGUMENT);
}

/* 8. NULL header output */
static void test_null_header_output(void) {
    uint8_t packet[8] = {
        ICMP_ECHO_REQUEST, 0x00, 0x00, 0x00,
        0x12, 0x34, 0x00, 0x01
    };

    pi_byte_view input = { .data = packet, .length = sizeof(packet) };
    pi_byte_view data = {0};

    pi_status status = pi_parse_icmp_echo(input, NULL, &data);

    assert(status == PI_ERR_INVALID_ARGUMENT);
}

/* 9. NULL optional data output */
static void test_null_optional_data_output(void) {
    uint8_t packet[] = {
        ICMP_ECHO_REQUEST, 0x00, 0x00, 0x00,
        0x12, 0x34, 0x00, 0x01,
        0xDE, 0xAD, 0xBE, 0xEF
    };

    pi_byte_view input = { .data = packet, .length = sizeof(packet) };
    pi_icmp_echo_header header = {0};

    pi_status status = pi_parse_icmp_echo(input, &header, NULL);

    assert(status == PI_OK);
    assert(header.type == ICMP_ECHO_REQUEST);
    assert(header.identifier == 0x1234);
    assert(header.sequence_no == 1);
}

/* 10. Empty ICMP data (exactly 8 bytes) */
static void test_empty_icmp_data(void) {
    uint8_t packet[ICMP_HEADER_SIZE] = {
        ICMP_ECHO_REQUEST, 0x00, 0x00, 0x00,
        0x55, 0x66, 0x00, 0x02
    };

    pi_byte_view input = { .data = packet, .length = sizeof(packet) };
    pi_icmp_echo_header header = {0};
    pi_byte_view data = { .data = packet, .length = 99 };

    pi_status status = pi_parse_icmp_echo(input, &header, &data);

    assert(status == PI_OK);
    assert(data.data == packet + ICMP_HEADER_SIZE);
    assert(data.length == 0);
}

/* 11. Verify payload pointer and length */
static void test_payload_pointer_and_length(void) {
    uint8_t packet[] = {
        ICMP_ECHO_REPLY, 0x00, 0x00, 0x00,
        0x11, 0x22, 0x00, 0x03,
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE
    };

    pi_byte_view input = { .data = packet, .length = sizeof(packet) };
    pi_icmp_echo_header header = {0};
    pi_byte_view data = {0};

    pi_status status = pi_parse_icmp_echo(input, &header, &data);

    assert(status == PI_OK);
    assert(data.data == packet + ICMP_HEADER_SIZE);
    assert(data.length == 5);
    assert(data.data[0] == 0xAA);
    assert(data.data[4] == 0xEE);
}

/* 12. Verify output reset on failure */
static void test_output_reset_on_failure(void) {
    pi_icmp_echo_header header = {
        .type = 0xFF,
        .code = 0xFF,
        .checksum = 0xFFFF,
        .identifier = 0xFFFF,
        .sequence_no = 0xFFFF
    };

    uint8_t dummy = 0x42;

    pi_byte_view data = {
        .data = &dummy,
        .length = 123
    };

    uint8_t bad_packet[4] = {
        ICMP_ECHO_REQUEST, 0x00, 0x00, 0x00
    };

    pi_byte_view input = {
        .data = bad_packet,
        .length = sizeof(bad_packet)
    };

    pi_status status = pi_parse_icmp_echo(input, &header, &data);

    assert(status != PI_OK);
    assert(header.type == 0);
    assert(header.code == 0);
    assert(header.checksum == 0);
    assert(header.identifier == 0);
    assert(header.sequence_no == 0);
    assert(data.data == NULL);
    assert(data.length == 0);
}

int main(void) {
    test_valid_echo_request();
    test_valid_echo_reply();
    test_unsupported_icmp_type();
    test_echo_request_nonzero_code();
    test_echo_reply_nonzero_code();
    test_input_shorter_than_8_bytes();
    test_null_input();
    test_null_header_output();
    test_null_optional_data_output();
    test_empty_icmp_data();
    test_payload_pointer_and_length();
    test_output_reset_on_failure();

    return 0;
}
