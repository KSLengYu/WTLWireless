// <wtl> project: wtlwireless | file: tools/awdltune.c | author: KSLengYu </wtl>
// SPDX-License-Identifier: ISC
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <key> <val>\n", argv[0]);
        return 2;
    }
    uint64_t kv[2] = {strtoull(argv[1], NULL, 0), strtoull(argv[2], NULL, 0)};
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("WTLWireless"));
    if (!svc) {
        fprintf(stderr, "WTLWireless service not found\n");
        return 1;
    }
    io_connect_t conn = 0;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
    IOObjectRelease(svc);
    if (kr != KERN_SUCCESS || !conn) {
        fprintf(stderr, "IOServiceOpen failed: 0x%x\n", kr);
        return 1;
    }
    kr = IOConnectCallScalarMethod(conn, 5 /* kMtkUcTune */, kv, 2, NULL, NULL);
    IOServiceClose(conn);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "kMtkUcTune(%llu, %llu) failed: 0x%x\n", kv[0], kv[1], kr);
        return 1;
    }
    printf("ok %llu=%llu\n", kv[0], kv[1]);
    return 0;
}
