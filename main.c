#include "os.h"
#include "malloc.h"
#include "string.h"

#include "auth_structs.h"

// Nick you need to tell me what you think of this cause i think its doing what i want but i need the input (espically on exploits,oversights,possible un-implementable things)

// starting all processes as anonymous, could provide exploits (espically cpu sucking ones, shouldnt be able to access disk/network tho)
// maybe processes they dont get claimed can be terminated after a time out

// this code will need the IPC fixed to one queue per process
// also the IPC needs to support special interfacing just with auth

struct system *system; // all about the system

void entry(void) {
	set_ipc_name("AUTH"); // will trigger kernel to acknowledge us as the master controller

	// setup all the authentication data (also provide fake auth for VFS so that we can get access to all the files)
	
	system = malloc(sizeof(struct system));
	system->process_c = 0;
	system->user_c = 1;
	system->cpu_c = 1; // how_many_cpus();
	system->users = malloc(sizeof(struct user *));
	
	// probably should make this a function
	system->users[0] = malloc(sizeof(struct user)); // create the default user for all processes
	system->users[0]->process_c = 0; // no processes for them yet
	system->users[0]->name = malloc(sizeof(char)*10);
	strcpy(system->users[0]->name,"anonymous"); 
	system->users[0]->ports_c = 0; // anonymous cant access the system
	system->users[0]->mount_c = 0; // anonymous cant access the system
	
	// function this too
	system->processes = malloc(sizeof(struct process *));
	
	i_give_up(); // others can start now

	// do some other stuff (not sure yet)
	// start a timed thread (to wake up regulary to check if users are still allowed on, maintain pinged connections to other systems)

	do{
		// wait for IPC (need IPC bug fixed)
		i_give_up();
	}while(1);
}
