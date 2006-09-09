//              ---- auth_structs.c ----
// this source code (making up part of the auth engine)
// is copyright 2006 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#include "os/os.h"
#include "stdlib.h"
#include "string.h"
#include "extra/diag.h"
#include "auth_structs.h"

struct a_system *a_system;

bool init_structs(void){
	a_system = malloc(sizeof(struct a_system));
	if(a_system == NULL){
		return false;
	}
	a_system->service_c = 0;
	a_system->user_c = 0;
	a_system->users = NULL;
	a_system->services = NULL;
	return true;
}

// (its name has been checked: it's all there, and ended by a 0)
bool add_service(const auth_add_service *aas){
	struct service *s = malloc(sizeof(struct service) + aas->nlength + 1);
	struct service **services = realloc(a_system->services, sizeof(struct service *) * (a_system->service_c + 1));
	if(services != NULL){
		a_system->services = services;
	}
	if(s == NULL || services == NULL){
		debug_printf("expanding a_system FAILED\n");
		free(s);
		return false;
	}
	s->cap = aas->cap;
	s->nlen = aas->nlength;
	memcpy(s->name, aas->name, aas->nlength + 1);
	services[a_system->service_c++] = s;
	return true;
}
