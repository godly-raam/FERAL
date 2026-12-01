/* Sanitised equivalent: bounded copy, explicit terminator. */
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    char buffer[32];
    if (argc < 2) {
        return 0;
    }
    strncpy(buffer, argv[1], sizeof(buffer) - 1);
    buffer[sizeof(buffer) - 1] = '\0';
    printf("%s\n", buffer);
    return 0;
}
