#include "os.h"
#include "malloc.h"
#include "string.h"
#include "types.h"
#include "diag.h"
#include "console.h"

#include "auth_structs.h"

extern struct a_system *a_system; // all about the system

struct user *add_user(const char *name){
	u32 i;
	// grow the list, keeping the users already in it
	a_system->users = realloc(a_system->users, sizeof(struct user *)*(a_system->user_c+1));
	i = a_system->user_c;
	a_system->user_c++;
	a_system->users[i] = malloc(sizeof(struct user)); // alloc space for them
	a_system->users[i]->process_c = 0; // no processes for them yet
	a_system->users[i]->name = malloc(sizeof(char)*(strlen(name)+1)); // name is dynamic
	strcpy(a_system->users[i]->name,name); // name them what we want
	a_system->users[i]->ports_c = 0; // no ports yet
	a_system->users[i]->ports = NULL;
	a_system->users[i]->mount_c = 0; // no mounts yet
	a_system->users[i]->mounts = NULL;
	return a_system->users[i];
}

// search for user with name "name"
struct user *get_user(const char *name){
	u32 i;
	for(i=0;i<a_system->user_c;i++){
		if(strcmp(a_system->users[i]->name,name)==0){
			return a_system->users[i];
		}
	}
	return NULL;
}

struct process *add_process(u32 pid,u32 owner_s){
	u32 i;
	// grow the list, keeping the processes already in it
	a_system->processes = realloc(a_system->processes, sizeof(struct process *)*(a_system->process_c+1));
	i = a_system->process_c;
	a_system->process_c++;
	a_system->processes[i] = malloc(sizeof(struct process)); // alloc some space
	a_system->processes[i]->pid = pid; // set the pid so we can find them again
	a_system->processes[i]->owner_s = owner_s; // set who the process should be
	a_system->processes[i]->owner = 0; // not yet claimed
	a_system->processes[i]->user = get_user("anonymous"); // no user yet either
	return a_system->processes[i];
}

struct process *get_process(u32 pid){
	u32 i;
	for(i=0;i<a_system->process_c;i++){
		if(a_system->processes[i]->pid==pid){
			return a_system->processes[i];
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
	while(i < a_system->process_c && a_system->processes[i] != d_proc) i++;

	// move the last process into the gap (if it wasn't the last)
	a_system->process_c--;
	a_system->processes[i] = a_system->processes[a_system->process_c];
	a_system->processes = realloc(a_system->processes,sizeof(struct process *)*a_system->process_c);
	free(d_proc);
	return true;
}	

bool add_MP(const char *user, const struct mount *MP){
	struct user *owner = get_user(user);
	if(owner == NULL){
		return false;
	}

	// keep a copy
	struct mount *MP_t = malloc(sizeof(struct mount));
	if(MP_t == NULL){
		return false;
	}
	memcpy(MP_t, MP, sizeof(struct mount));
	
	owner->mount_c++;
	owner->mounts = realloc(owner->mounts, (sizeof(struct mount *)) * owner->mount_c);
	owner->mounts[owner->mount_c-1] = MP_t;
	return true;
}

struct mount *get_MP(u32 pid,const char *mount){
	struct process *proc = get_process(pid);
	int i;
	if(proc == NULL || proc->user == NULL){
		return NULL; // no such process (or it has no user, so no mounts)
	}
	for(i=0;i<proc->user->mount_c;i++){
		if(strcmp(proc->user->mounts[i]->name,mount)==0){
			break;
		}
	}
	if(!(i < proc->user->mount_c)){
		return NULL;
	}
	return proc->user->mounts[i];
}
