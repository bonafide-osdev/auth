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
	system->user_c = 0; // add_user counts them
	system->cpu_c = 1; // how_many_cpus();
	system->users = NULL;
	system->processes = NULL;
	
	// create the default user (all programs start as anonymous)
	add_user("anonymous");

	i_give_up(); // others can start now

	// do some other stuff (not sure yet)
	// start a timed thread (to wake up regulary to check if users are still allowed on, maintain pinged connections to other systems)

	do{
		// wait for IPC (need IPC bug fixed)
		// deal with user request (or VFS or NET or kernel)
		i_give_up(); // delete when IPC ready
	}while(1);
}
