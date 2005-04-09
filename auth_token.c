#include "malloc.h"
#include "stdlib.h"
#include "string.h"
#include "stdio.h"
#include "diag.h"
#include "auth.h"

#include "auth_structs.h"

#define ATOK_MAGIC 0x61546F6B

extern struct a_system *a_system; // all about the system

/* username hash function (do NOT hash passwords) */
static u32 user_hash(const char *str)
{
	u32 hash = 0x1F2E3D4C;
	unsigned low;
	while( *str )
	{
		// rotate right by the character's low five bits, and add it
		// (a rotation by 0 leaves it: svn's shift by 32 was undefined)
		low = (*str & 0x1f);
		if (low)
			hash = (hash << (32-low)) + (hash >> low);
		hash += *str;
		str++;
	}
	return hash;
}

static auth_internal_token_t *tok_list = NULL;
static unsigned int num_toks = 0, next_tid = 0;

/* This malloc()s some space for the token, zeros it & inserts it into the list */
static auth_internal_token_t *add_token(void)
{
	auth_internal_token_t *token = (auth_internal_token_t *)malloc(sizeof(auth_internal_token_t));
	if(token == NULL)
		return NULL;
	
	memset(token, 0 , sizeof(auth_internal_token_t));
	
	token->magic = ATOK_MAGIC;
	token->tid = next_tid++;
	
	token->next = tok_list;
	if(tok_list != NULL)
		tok_list->prev = token;
	tok_list = token;
	num_toks++;
	return token;
}

static inline int invalid_purpose(int purpose)
{
	if(purpose == AUTH_TOKEN_GET_PRIVS) {
		return 0; /* Aye */
	} else
		return -1; /* Nay */
}

auth_token_t *create_token(thread_num sender, int purpose)
{
	if(invalid_purpose(purpose))
		return NULL;
	
	/* (the token is for the sender's user, so it needs one) */
	struct process *sender_process = get_process(sender.pid);
	if(sender_process == NULL || sender_process->user == NULL)
		return NULL;
	
	auth_token_t *retval = (auth_token_t *)malloc(sizeof(auth_token_t));
	if(retval == NULL)
		return NULL;
	
	auth_internal_token_t *token = add_token();
	if(token == NULL) {
		free(retval);
		return NULL;
	}
	
	/* Hash owner of sender's username */
	token->uhash = user_hash(sender_process->user->name);
	dprintf("Create_token: hashed \"%s\" to 0x%X\n", sender_process->user->name, (unsigned int)token->uhash);
	
	token->rand = rand();
	token->purpose = purpose;
	token->owner_pid = sender.pid;
	
	retval->tid = token->tid;
	retval->rand = token->rand;
	retval->uhash = token->uhash;
	retval->purpose = purpose;
	
	return retval;
}

/* Walks through the token list looking for a match, returns the address of the match, or 0. */
static auth_internal_token_t *validate_token(const auth_token_t *token)
{
	for(auth_internal_token_t *walker = tok_list; walker != NULL; walker = walker->next) {
		if((token->tid == walker->tid) &&
		   (token->rand == walker->rand) &&
		   (token->uhash == walker->uhash) &&
		   (token->purpose == walker->purpose)) { /* Whoo! Found a match */
			return walker;
		}
	}
	return 0; /* No match :-( */
}

static void remove_token(auth_internal_token_t *token)
{
	if(token->next != NULL) {
		token->next->prev = token->prev;
	}
	if(token->prev != NULL) {
		token->prev->next = token->next;
	} else {
		tok_list = token->next; /* it was the first */
	}
	num_toks--;
	free(token);
}

/*****************************************************************************************/
static auth_token_create_pending_t *tok_pending = NULL;	

static int add_pending_token(u32 creator, u32 user)
{
	auth_token_create_pending_t *token = (auth_token_create_pending_t *)malloc(sizeof(auth_token_create_pending_t));
	if(token == NULL)
		return -1;
	
	memset(token, 0 , sizeof(auth_token_create_pending_t));
	
	token->creator = creator;
	token->user = user;
	
	token->next = tok_pending;
	if(tok_pending != NULL)
		tok_pending->prev = token;
	tok_pending = token;
	return 0;
}

static void remove_pending_token(auth_token_create_pending_t *token)
{
	if(token->next != NULL) {
		token->next->prev = token->prev;
	}
	if(token->prev != NULL) {
		token->prev->next = token->next;
	} else {
		tok_pending = token->next; /* it was the first */
	}
	free(token);
}
/****************************************************************************/

int use_token(thread_num sender, auth_token_t *token)
{
	/* find the token in the list, use it (priv change, etc. scott's job), remove it from the list */
	if(invalid_purpose(token->purpose))
		return -1;
	
	int ret_val = 0;
	
	auth_internal_token_t *internal_token = validate_token(token);
	if(internal_token == 0) {
		return -1;
	}
	
	switch(token->purpose) {
	case AUTH_TOKEN_GET_PRIVS:
		ret_val = add_pending_token(internal_token->owner_pid, sender.pid);
		break;
	default: /* Shouldn't ever get here, remove the strange token if we do */
		remove_token(internal_token);
		return -1;
	}
	
	remove_token(internal_token);
	return ret_val;
}

u32 check_create_token(u32 process_creator)
{
	// lets see if there is a token that is pending for a process creation
	// if there is it has just been used (and return the token issuers pid , otherwise return creator)
	/* (every process creation asks, so the list is usually empty: svn's walk faulted then) */
	for(auth_token_create_pending_t *walker = tok_pending; walker != NULL; walker = walker->next) {
		if(walker->user == process_creator) {
			u32 ret_val = walker->creator;
			remove_pending_token(walker);
			return ret_val;
		}
	}
	
	return process_creator;
}
