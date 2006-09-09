//              ---- main.c ----
// this source code (making up part of the auth engine)
// is copyright 2006 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#include "os/os.h"
#include "stdlib.h"
#include "extra/diag.h"
#include "auth/auth.h"

#include "auth_structs.h"

// Deal with the first packet in what was received. Returns its size, or 0 if
// it isn't all there
static size_t do_packet(char *data, size_t size){
	auth_packet *ap = (auth_packet *)data;
	if(size < sizeof(auth_packet) || size - sizeof(auth_packet) < ap->data_length){
		debug_printf("bad packet (%u)\n", (unsigned)size);
		return 0;
	}
	switch(ap->type){
		case AUTH_ADD_SERV: {
			auth_add_service *aas = (auth_add_service *)ap->data;
			if(ap->data_length < sizeof(auth_add_service) || ap->data_length - sizeof(auth_add_service) < (size_t)aas->nlength + 1 || aas->name[aas->nlength] != '\0'){
				debug_printf("bad service\n");
				break;
			}
			debug_printf("adding service %s with capid %u\n",aas->name, (unsigned)aas->cap);
			add_service(aas);
			break;
		}
		default:
			debug_printf("didnt understand %u (%u)\n", (unsigned)ap->type , (unsigned)ap->data_length);
			break;
	}
	return sizeof(auth_packet) + ap->data_length;
}

void entry(void){
	debug_printf("Hello from AUTH\n");
	char *data = malloc(4096);
	if(!init_structs() || data == NULL){
		debug_printf("AUTH: no memory\n");
		return;
	}
	while(1){
		cap_id from = 0; // (from anyone)
		size_t s = ipc_recv(&from, data , 4096 , true);
		if(s == 0){
			continue; // (it doesn't wait yet)
		}
		debug_printf("GOT PACKET (%u)\n", (unsigned)s);
		// (there can be a few)
		for(size_t done = 0, len; done < s; done += len){
			len = do_packet(data + done, s - done);
			if(len == 0){
				break;
			}
		}
	}
}
