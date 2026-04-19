/* Small BOF used to exercise the local loader. */

#include "../../bof-launcher/src/beacon/beacon.h"

void go(char *args, int arg_len)
{
    BeaconPrintf(CALLBACK_OUTPUT, "Hello from BOF running on Linux!\n");
    BeaconPrintf(CALLBACK_OUTPUT, "arg_len = %d\n", arg_len);

    if (args && arg_len > 0) {
        datap parser;
        BeaconDataParse(&parser, args, arg_len);
        int remaining = BeaconDataLength(&parser);
        BeaconPrintf(CALLBACK_OUTPUT, "Parsed %d bytes of args.\n", remaining);
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "No args passed.\n");
    }

    const char msg[] = "BeaconOutput test\n";
    BeaconOutput(CALLBACK_OUTPUT, (char *)msg, sizeof(msg) - 1);
}
