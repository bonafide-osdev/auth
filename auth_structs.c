#include "os.h"
#include "malloc.h"
#include "string.h"
#include "types.h"

#include "auth_structs.h"

extern struct system *system; // all about the system

struct user *add_user(const char *name){
	u32 i;
	// grow the list, keeping the users already in it
	system->users = realloc(system->users, sizeof(struct user *)*(system->user_c+1));
	i = system->user_c;
	system->user_c++;
	system->users[i] = malloc(sizeof(struct user)); // alloc space for them
	system->users[i]->process_c = 0; // no processes for them yet
	system->users[i]->name = malloc(sizeof(char)*(strlen(name)+1)); // name is dynamic
	strcpy(system->users[i]->name,name); // name them what we want
	system->users[i]->ports_c = 0; // no ports yet
	system->users[i]->ports = NULL;
	system->users[i]->mount_c = 0; // no mounts yet
	system->users[i]->mounts = NULL;
	return system->users[i];
}

// search for user with name "name"
struct user *get_user(const char *name){
	u32 i;
	for(i=0;i<system->user_c;i++){
		if(strcmp(system->users[i]->name,name)==0){
			return system->users[i];
		}
	}
	return NULL;
}

struct process *add_process(u32 pid,u32 owner_s){
	u32 i;
	// grow the list, keeping the processes already in it
	system->processes = realloc(system->processes, sizeof(struct process *)*(system->process_c+1));
	i = system->process_c;
	system->process_c++;
	system->processes[i] = malloc(sizeof(struct process)); // alloc some space
	system->processes[i]->pid = pid; // set the pid so we can find them again
	system->processes[i]->owner_s = owner_s; // set who the process should be
	system->processes[i]->owner = 0; // not yet claimed
	system->processes[i]->user = get_user("anonymous"); // no user yet either
	return system->processes[i];
}

struct process *get_process(u32 pid){
	u32 i;
	for(i=0;i<system->process_c;i++){
		if(system->processes[i]->pid==pid){
			return system->processes[i];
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
	while(i < system->process_c && system->processes[i] != d_proc) i++;

	// move the last process into the gap (if it wasn't the last)
	system->process_c--;
	system->processes[i] = system->processes[system->process_c];
	system->processes = realloc(system->processes,sizeof(struct process *)*system->process_c);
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
