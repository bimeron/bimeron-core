#include "libBimeronCore.h"

#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 2 || (strcmp(argv[1], "accept") && strcmp(argv[1], "reject"))) {
        return 1;
    }
    int accept = strcmp(argv[1], "accept") == 0;
    char profile[4096];
    size_t size = fread(profile, 1, sizeof(profile), stdin);
    if (ferror(stdin) || size == 0 || size == sizeof(profile)) {
        return 2;
    }
    char *result = RLValidateConfigWithGeoData(profile, (int)size, NULL, 0, NULL, 0);
    if (result == NULL) {
        return 3;
    }
    puts(result);
    RLFree(result);

    unsigned long long handle = RLCreateWithGeoData(profile, (int)size, NULL, 0, NULL, 0);
    int matched = (handle != 0) == accept;
    if (handle != 0 && RLStop(handle) != 0) {
        return 4;
    }
    return matched ? 0 : 5;
}
