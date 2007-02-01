//              ---- auth_users.c ----
// this source code (making up part of the auth engine)
// is copyright 2006 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#include "sys/os.h"
#include "stdlib.h"
#include "string.h"
#include "time.h"
#include "extra/diag.h"

#include "auth_structs.h"
#include "auth_users.h"

struct user *find_user(const char *name){
	for(size_t i = 0; i < a_system->user_c; i++){
		if(strcmp(a_system->users[i]->name, name) == 0){
			return a_system->users[i];
		}
	}
	return NULL;
}

struct user *add_user(const char *name){
	struct user *u = find_user(name);
	if(u != NULL) return u;
	struct user **users = realloc(a_system->users, sizeof(struct user *) * (a_system->user_c + 1));
	if(users == NULL){
		debug_printf("expanding a_system->users FAILED\n");
		return NULL;
	}
	a_system->users = users;
	u = calloc(1, sizeof(struct user)); // (no access to anything, and no way to log in)
	char *copy = strdup(name);
	if(u == NULL || copy == NULL){
		debug_printf("failed to allocate space for new user !!!\n");
		free(u);
		free(copy);
		return NULL;
	}
	u->name = copy;
	users[a_system->user_c++] = u;
	return u;
}

// Check one part of a user's authentication tree.
static bool authenticate_userauth(const struct userauth *ua, const struct tm *now, const char *pass){
	int value;
	switch(ua->t){
		case ua_disable:
			return false;
		case ua_pass:
			return pass != NULL && strcmp(ua->v.pass, pass) == 0;
		case ua_device:
		case ua_sdevice:
			return false; // cant handle these atm
		case ua_month:
			value = now->tm_mon;
			break;
		case ua_dayofyear:
			value = now->tm_yday;
			break;
		case ua_dayofmonth:
			value = now->tm_mday;
			break;
		case ua_dayofweek:
			value = now->tm_wday;
			break;
		case ua_hourmin:
			value = now->tm_hour * 60 + now->tm_min;
			break;
		case ua_not:
			return !authenticate_userauth(ua->v.child, now, pass);
		case ua_and:
			for(size_t i = 0; i < ua->v.children.count; i++){
				if(!authenticate_userauth(&ua->v.children.array[i], now, pass)){
					return false;
				}
			}
			return true;
		case ua_or:
			for(size_t i = 0; i < ua->v.children.count; i++){
				if(authenticate_userauth(&ua->v.children.array[i], now, pass)){
					return true;
				}
			}
			return false;
		default:
			debug_printf("Urrm .. wtf ??\n");
			return false;
	}
	return ua->v.time[0] <= value && value <= ua->v.time[1];
}

bool authenticate_user(const char *name, const char *pass){
	if(name == NULL){
		return false;
	}
	const struct user *u = find_user(name);
	if(u == NULL || u->ua == NULL){ // no such user, or no conditions exist (default is block)
		return false;
	}
	// Check the whole authentication tree.
	time_t now = time(NULL);
	return authenticate_userauth(u->ua, localtime(&now), pass);
}
