#include <assert.h>
#include <string.h>

#include "packet-inspector/version.h"


int main(void)
{
    const char *version = pi_version();

    assert(version != NULL);
    assert(strcmp(version, "0.1.0") == 0);

    return 0;
}