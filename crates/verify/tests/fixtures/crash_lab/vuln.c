/* Deliberately vulnerable sample: unbounded copy into a 32-byte stack buffer. */
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    char buffer[32];
    if (argc < 2) {
        return 0;
    }
    strcpy(buffer, argv[1]);
    printf("%s\n", buffer);
    return 0;
}
