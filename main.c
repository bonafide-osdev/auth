//              ---- main.c ----
// this source code (making up part of the auth engine)
// is copyright 2006 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#include "sys/os.h"
#include "stdlib.h"
#include "string.h"
#include "extra/diag.h"
#include "auth/auth.h"

#include "auth_structs.h"
#include "auth_users.h"

// Deal with a packet, who it's from, and the caps that came with it
static void do_packet(cap_id from, char *data, size_t size, const cap_id *caps){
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
			if(add_service(aas) && !ipc_reply(caps[0], data, size, NULL, 0)){
				debug_printf("Couldn't talk to it\n");
			}
			break;
		}
		case AUTH_AUTH_USER: {
			user_auth_t *aau = (user_auth_t *)ap->data;
			if(ap->data_length < sizeof(user_auth_t) || memchr(aau->name, '\0', sizeof(aau->name)) == NULL || memchr(aau->secret, '\0', sizeof(aau->secret)) == NULL){
				debug_printf("bad user\n");
				break;
			}
			aau->success = authenticate_user(aau->name, aau->secret);
			memset(aau->secret, 0, sizeof(aau->secret));
			debug_printf("trying to identify '%s' was %s\n", aau->name, aau->success ? "successful" : "a failure");
			if(!ipc_reply(from, data, size, NULL, 0)){
				debug_printf("Couldn't answer\n");
			}
			break;
		}
		default:
			debug_printf("didnt understand %u (%u)\n", (unsigned)ap->type , (unsigned)ap->data_length);
			break;
	}
}

// Someone who can log in
static bool add_tester(void){
	static struct userauth ua = { .t = ua_pass, .v.pass = "imatester" };
	struct user *tester = add_user("tester");
	if(tester == NULL){
		return false;
	}
	tester->ua = &ua;
	return true;
}

#define DATA_SIZE 4096
#define CAPS 10

int main(void){
	set_description("auth");
	debug_printf("Hello from AUTH\n");
	char *data = malloc(DATA_SIZE);
	if(!init_structs() || !add_tester() || data == NULL){
		debug_printf("AUTH: no memory\n");
		return 1;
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
		do_packet(from, data, s, caps);
	}
}
