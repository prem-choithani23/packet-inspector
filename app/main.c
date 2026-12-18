#include <stdio.h>

#include "packet-inspector/version.h"

#include <stdio.h>

#include "packet-inspector/common.h"
#include "packet-inspector/icmp.h"

int main(void) {
    const uint8_t packet[] = {
        0x08, 0x00,             // Type: 8 (Echo Request), Code: 0
        0x00, 0x00,             // Checksum: 0x0000 (zeroed for calculation)
        0x04, 0xD2,             // Identifier: 1234 (0x04D2)
        0x00, 0x01,             // Sequence Number: 1
        0xF0, 0xF0, 0xF0        // Payload (3 bytes - tests odd-length padding)
    };

    pi_byte_view view = {
        .data = packet,
        .length = sizeof(packet)
    };

    uint16_t csum = pi_icmp_checksum(view);
    printf("Computed Checksum: 0x%04X (expected: 0x123B)\n", csum);

    // Optional: Verify parsing the same packet
    pi_icmp_echo_header header;
    pi_byte_view payload;
    pi_status status = pi_parse_icmp_echo(view, &header, &payload);

    if (status == PI_OK) {
        printf("Parsed -> Type: %u, Code: %u, ID: %u, Seq: %u, Payload Len: %zu\n",
               header.type, header.code, header.identifier,
               header.sequence_no, payload.length);
    }


    return 0;
}
