#include "os.h"
#include "malloc.h"
#include "string.h"
#include "types.h"

#include "auth_structs.h"

extern struct system *auth_system; // all about the system

struct user *add_user(const char *name){
	u32 i;
	// grow the list, keeping the users already in it
	auth_system->users = realloc(auth_system->users, sizeof(struct user *)*(auth_system->user_c+1));
	i = auth_system->user_c;
	auth_system->user_c++;
	auth_system->users[i] = malloc(sizeof(struct user)); // alloc space for them
	auth_system->users[i]->process_c = 0; // no processes for them yet
	auth_system->users[i]->name = malloc(sizeof(char)*(strlen(name)+1)); // name is dynamic
	strcpy(auth_system->users[i]->name,name); // name them what we want
	auth_system->users[i]->ports_c = 0; // no ports yet
	auth_system->users[i]->ports = NULL;
	auth_system->users[i]->mount_c = 0; // no mounts yet
	auth_system->users[i]->mounts = NULL;
	return auth_system->users[i];
}

// search for user with name "name"
struct user *get_user(const char *name){
	u32 i;
	for(i=0;i<auth_system->user_c;i++){
		if(strcmp(auth_system->users[i]->name,name)==0){
			return auth_system->users[i];
		}
	}
	return NULL;
}

struct process *add_process(u32 pid,u32 owner_s){
	u32 i;
	// grow the list, keeping the processes already in it
	auth_system->processes = realloc(auth_system->processes, sizeof(struct process *)*(auth_system->process_c+1));
	i = auth_system->process_c;
	auth_system->process_c++;
	auth_system->processes[i] = malloc(sizeof(struct process)); // alloc some space
	auth_system->processes[i]->pid = pid; // set the pid so we can find them again
	auth_system->processes[i]->owner_s = owner_s; // set who the process should be
	auth_system->processes[i]->owner = 0; // not yet claimed
	auth_system->processes[i]->user = get_user("anonymous"); // no user yet either
	return auth_system->processes[i];
}

struct process *get_process(u32 pid){
	u32 i;
	for(i=0;i<auth_system->process_c;i++){
		if(auth_system->processes[i]->pid==pid){
			return auth_system->processes[i];
		}
	}
	return NULL;
}

bool claim_process(u32 pid, u32 owner){
	struct process *proc = get_process(pid);
	struct process *proco = get_process(owner);
	if(proc != NULL && proco != NULL){
		if(proc->owner_s == owner){
			proc->owner = owner;
			proc->user = proco->user;
			proc->user->process_c++;
			return true;
		}
	}
	return false;
}

bool delete_process(u32 pid){
	struct process *d_proc = get_process(pid);
	u32 i=0;

	if(d_proc == NULL){
		return false;
	}
	if(d_proc->user != NULL){
		d_proc->user->process_c--;
	}
	while(i < auth_system->process_c && auth_system->processes[i] != d_proc) i++;

	// move the last process into the gap (if it wasn't the last)
	auth_system->process_c--;
	auth_system->processes[i] = auth_system->processes[auth_system->process_c];
	auth_system->processes = realloc(auth_system->processes,sizeof(struct process *)*auth_system->process_c);
	free(d_proc);
	return true;
}	

bool add_MP(const char *user, const struct mount *MP){
	struct user *owner = get_user(user);
	if(owner == NULL){
		return false;
	}

	// keep a copy, with its path
	size_t size = sizeof(struct mount) + strlen(MP->path) + 1;
	struct mount *MP_t = malloc(size);
	memcpy(MP_t, MP, size);
	
	owner->mount_c++;
	owner->mounts = realloc(owner->mounts, sizeof(struct mount *) * owner->mount_c);
	owner->mounts[owner->mount_c-1] = MP_t;
	
	return true;
}
