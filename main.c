//              ---- main.c ----
// this source code (making up part of the auth engine)
// is copyright 2006 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#include "os/os.h"
#include "stdlib.h"
#include "string.h"
#include "extra/diag.h"
#include "auth/auth.h"

#include "auth_structs.h"

// Deal with a packet, and the caps that came with it
static void do_packet(char *data, size_t size, const cap_id *caps){
	auth_packet *ap = (auth_packet *)data;
	if(size < sizeof(auth_packet) || size - sizeof(auth_packet) < ap->data_length){
		debug_printf("bad packet (%u)\n", (unsigned)size);
		return;
	}
	switch(ap->type){
		case AUTH_ADD_SERV: {
			auth_add_service *aas = (auth_add_service *)ap->data;
			if(caps[0].id == 0 || ap->data_length < sizeof(auth_add_service) || ap->data_length - sizeof(auth_add_service) < (size_t)aas->nlength + 1 || aas->name[aas->nlength] != '\0'){
				debug_printf("bad service\n");
				break;
			}
			aas->cap = caps[0];
			debug_printf("adding service %s with capid 0x%x\n",aas->name, aas->cap.id);
			add_service(aas);
			break;
		}
		default:
			debug_printf("didnt understand %u (%u)\n", (unsigned)ap->type , (unsigned)ap->data_length);
			break;
	}
}

#define DATA_SIZE 4096
#define CAPS 10

void entry(void){
	set_description("auth");
	debug_printf("Hello from AUTH\n");
	char *data = malloc(DATA_SIZE);
	if(!init_structs() || data == NULL){
		debug_printf("AUTH: no memory\n");
		return;
	}
	while(1){
		cap_id from = { CAP_ALL }; // (from anyone)
		cap_id caps[CAPS];
		memset(caps, 0, sizeof(caps)); // (those that don't come stay 0)
		size_t s = ipc_recv(&from, data , DATA_SIZE , caps , CAPS , true);
		if(s == 0){
			continue; // (it doesn't wait yet)
		}
		debug_printf("GOT PACKET (%u)\n", (unsigned)s);
		do_packet(data, s, caps);
	}
}
