#include <stdio.h>
#include <unistd.h>
int main(void) { printf("{\"launchProbeReady\":true,\"pid\":%d,\"ppid\":%d}\n", getpid(), getppid()); return 0; }
