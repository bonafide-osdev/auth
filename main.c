#include "os.h"
#include "malloc.h"
#include "string.h"
#include "diag.h"
#include "console.h"

#include "auth_structs.h"

#define BUFFER_SIZE 1024

// Nick you need to tell me what you think of this cause i think its doing what i want but i need the input (espically on exploits,oversights,possible un-implementable things)

// starting all processes as anonymous, could provide exploits (espically cpu sucking ones, shouldnt be able to access disk/network tho)
// maybe processes they dont get claimed can be terminated after a time out

// this code will need the IPC fixed to one queue per process
// also the IPC needs to support special interfacing just with auth

struct system *system; // all about the system

void entry(void) {
	char * buffer = (char *) malloc(BUFFER_SIZE);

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
		thread_num sender;
		u32 code;
		struct process *process_ipc;
		receive_ipc(&sender, &code, buffer, BUFFER_SIZE, NULL, 0); // wait for IPC (need IPC bug fixed)
		grab_console();
		switch(code){
			case 0: print("error cant do nothing\n");
				break;
			case 1: print("Process add\n"); // probably should be checking the sender here (might not match kernel or the dynamic linker (if we take that route) then were in trouble)
				process_ipc = (struct process *)buffer;
				add_process(process_ipc->pid,(u32)sender.pid);
				break;
			case 2: print("Process claim...");
				process_ipc = (struct process *)buffer;
				if(!claim_process(process_ipc->pid,(u32)sender.pid)){
					print("Failed\n");
					// kill the faking process
				}else{
					print("Succeeded\n");
				}
				break;
			case 3: print("Login check...");
				print("can't check login atm\n");
				break;
			default: break;
		}
		release_console();
		// deal with user request (or VFS or NET or kernel)
		i_give_up(); // delete when IPC ready
	}while(1);
}
