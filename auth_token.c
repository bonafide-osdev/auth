#include "malloc.h"
#include "stdlib.h"
#include "string.h"
#include "stdio.h"
#include "diag.h"
#include "auth.h"

#include "auth_structs.h"

#define ATOK_MAGIC 0x61546F6B
typedef struct auth_internal_token_s {
	u32 tid;	/* Token ID */
	u32 rand;	/* Our random "key" */
	u32 uhash;	/* Hash of the username (oneway) */
	u32 purpose;
	
	int magic;	/* Magic number 0x61546F6B ("aTok") */
	struct auth_internal_token_s *next;
	struct auth_internal_token_s *prev;
} auth_internal_token_t;

/* Temporary function, until scott decides on our hasher */
static u32 short_hash(const char *str)
{
	// (the first hash, adding ((c + 1337) / 42) for each character, was really, really bad)
	u32 hash = 0;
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
	token->uhash = short_hash(sender_process->user->name);
	dprintf("Create_token: hashed \"%s\" to 0x%X\n", sender_process->user->name, (unsigned int)token->uhash);
	
	token->rand = rand();
	token->purpose = purpose;
	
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

int use_token(thread_num sender, auth_token_t *token)
{
	(void)sender; /* (who may use it isn't decided yet) */
	
	/* find the token in the list, use it (priv change, etc. scott's job), remove it from the list */
	if(invalid_purpose(token->purpose))
		return -1;
	
	
	auth_internal_token_t *internal_token = validate_token(token);
	if(internal_token == 0) {
		return -1;
	}
	
	/* USE TOKEN HERE */
	
	remove_token(internal_token);
	return 0;
}
