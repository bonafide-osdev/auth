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
static thread_num kauth = { INVALID_PID, INVALID_TID };

void entry(void) {
	// Find out who kauth is
	while(kauth.pid == INVALID_PID) { kauth = find_ipc_name(KAUTH); i_give_up(); }
	char * buffer = (char *) malloc(BUFFER_SIZE);

	set_ipc_name(AUTH); // will trigger kernel to acknowledge us as the master controller

	// setup all the authentication data (also provide fake auth for VFS so that we can get access to all the files)
	
	system = malloc(sizeof(struct system));
	system->process_c = 0;
	system->user_c = 0; // add_user counts them
	system->cpu_c = 1; // how_many_cpus();
	system->users = NULL;
	system->processes = NULL;
	
	// create the default user (all programs start as anonymous)
	add_user("anonymous");

	//i_give_up(); // others can start now

	// do some other stuff (not sure yet)
	// start a timed thread (to wake up regulary to check if users are still allowed on, maintain pinged connections to other systems)

	// Kill lock - just to test
	kernel_process p;
	do { p.kill.num = find_ipc_name("lock"); i_give_up(); }while(p.kill.num.pid == INVALID_PID);
	send_ipc(kauth, KILL, &p, sizeof(p), NULL, 0);
			
	do{
		thread_num sender;
		u32 code;
		kernel_process *process_ipc;
		char process_name[16];
		
		receive_ipc(&sender, &code, buffer, BUFFER_SIZE, NULL, 0); // wait for IPC (need IPC bug fixed)
		switch(code){
			case 0: printf("error cant do nothing\n");
				break;
			case CREATE: //printf("Process add\n"); // probably should be checking the sender here (might not match kernel or the dynamic linker (if we take that route) then were in trouble)
				if (sender.pid == 0) {
					process_ipc = (kernel_process *)buffer;
					add_process(process_ipc->create.pid,(u32)sender.pid);
					printf("Added process %s\n", process_ipc->create.name);
				} else printf("Bad sender\n");
				break;
			case CLAIM: printf("Process claim...");
				process_ipc = (kernel_process *)buffer;
				if(!claim_process(process_ipc->claim.pid,(u32)sender.pid)){
					printf("Failed\n");
					// kill the faking process
				}else{
					printf("Succeeded\n");
				}
				break;
			case LOGON: printf("Login check...");
				printf("can't check login atm\n");
				break;
			case DESTROY: 
				process_ipc = (kernel_process *)buffer;
				printf("Destroy %s... ", process_ipc->destroy.name);
				if(sender.pid == 0){
					thread_num thr = { process_ipc->destroy.pid, 1 };
					get_thread_name(thr, process_name, 16);
					if(!delete_process(process_ipc->destroy.pid)){
// By the way, we might get failed.
// If the kernel doesn't know who auth is, or auth's message queue is full,
// it will let the process run anyway and try to send the message again next
// time it schedules the process.
// If the process exits quickly before the kernel knows who auth is, it will
// try to send the destroy message instead and will forget about the create
// message (could be made to not send any messages in that case, perhaps)
						printf("Failed\n");
					}else{
						printf("Succeeded\n");
					}
				}
				break;
			default: break;
		}
		// deal with user request (or VFS or NET or kernel)
		i_give_up(); // delete when IPC ready
	}while(1);
}
