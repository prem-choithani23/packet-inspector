#include <stdio.h>

#include "../include/packet-inspector/version.h"

int main(void) {
    printf("Packet Inspector v%s!\n" , pi_version());
    return 0;
}
