/* M1 link test: prove the portable engine links against Winsock. */
#include <stdio.h>
#include <winsock2.h>
#include "core.h"

const char *proxychains_get_version(void);

int main(void) {
	WSADATA data;
	if(WSAStartup(MAKEWORD(2, 2), &data) != 0) {
		fprintf(stderr, "WSAStartup failed\n");
		return 1;
	}
	core_initialize();
	printf("proxychains-ng %s core linked\n", proxychains_get_version());
	core_unload();
	WSACleanup();
	return 0;
}
