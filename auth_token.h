#ifndef auth_token_h
#define auth_token_h

#include "types.h"

typedef struct auth_internal_token_s {
	u32 tid;	/* Token ID */
	u32 rand;	/* Our random "key" */
	u32 uhash;	/* Hash of the username (oneway) */
	u32 purpose;
	
	int magic;	/* Magic number 0x61546F6B ("aTok") */
	struct auth_internal_token_s *next;
	struct auth_internal_token_s *prev;
} auth_internal_token_t;


u32 check_create_token(u32 creator); // check if there is a pending auth token for this process creation
#endif
