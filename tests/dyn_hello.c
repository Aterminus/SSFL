// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
#include <unistd.h>
int main(int argc, char **argv) {
    write(1, "hello from dynamic glibc on skyline\n", 36);
    return 0;
}