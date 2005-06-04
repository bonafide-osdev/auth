#include "os.h"
#include "malloc.h"
#include "string.h"
#include "diag.h"
#include "console/console.h"
#include "auth.h"

#include "auth_structs.h"

#define BUFFER_SIZE 1024

// Nick you need to tell me what you think of this cause i think its doing what i want but i need the input (espically on exploits,oversights,possible un-implementable things)

// starting all processes as anonymous, could provide exploits (espically cpu sucking ones, shouldnt be able to access disk/network tho)
// maybe processes they dont get claimed can be terminated after a time out

// this code will need the IPC fixed to one queue per process
// also the IPC needs to support special interfacing just with auth

struct a_system *a_system; // all about the system
static thread_num kauth = { INVALID_PID, INVALID_TID };

void entry(void) {
	// Find out who kauth is
	while(kauth.pid == INVALID_PID) { kauth = find_ipc_name(KAUTH); yield(); }
	char * buffer = (char *) malloc(BUFFER_SIZE);
	struct mount *test_MP = malloc(sizeof(struct mount));

	set_ipc_name(AUTH); // will trigger kernel to acknowledge us as the master controller

	// setup all the authentication data (also provide fake auth for VFS so that we can get access to all the files)
	
	a_system = malloc(sizeof(struct a_system));
	a_system->process_c = 0;
	a_system->user_c = 0; // add_user counts them
	a_system->cpu_c = 1; // how_many_cpus();
	a_system->users = NULL;
	a_system->processes = NULL;
	
	// create the default user (kernel started drivers/engines run as anonymous)
	add_user("anonymous");

	test_MP->device = 0; // 4 bits for partition ignored
	strcpy(test_MP->dname,"DISK-FLOPPY"); // floppy driver
	strcpy(test_MP->name,"sys"); // :sys:
	strcpy(test_MP->path,"/"); // the floppy's root
	test_MP->permissions = 3; // read and write
	dprintf("add_MP returned %s \n",add_MP("anonymous",test_MP) ? "true" : "false");
	// :memfs:, the root of memfs's own device (svn r577)
	test_MP->device = 0; // only device
	strcpy(test_MP->dname,"memfs");
	strcpy(test_MP->name,"memfs");
	strcpy(test_MP->path,"/");
	dprintf("add_MP returned %s \n",add_MP("anonymous",test_MP) ? "true" : "false");
	free(test_MP); // add_MP keeps its own copy

	//yield(); // others can start now

	// do some other stuff (not sure yet)
	// start a timed thread (to wake up regulary to check if users are still allowed on, maintain pinged connections to other systems)

	do{
		thread_num sender;
		u32 code;
		kernel_process *process_ipc;
		char process_name[16];
		
		receive_ipc(&sender, &code, buffer, BUFFER_SIZE, NULL, 0); // wait for IPC (need IPC bug fixed)
		switch(code){
			case 0: dprintf("error cant do nothing\n");
				break;
			case CREATE: //printf("Process add\n"); // probably should be checking the sender here (might not match kernel or the dynamic linker (if we take that route) then were in trouble)
				if (sender.pid == 0) {
					process_ipc = (kernel_process *)buffer;
					add_process(process_ipc->create.pid,process_ipc->create.owner);
				}
				break;
			case LOGON: dprintf("Login check...");
				dprintf("can't check login atm\n");
				break;
			case DESTROY:
				process_ipc = (kernel_process *)buffer;

				if(sender.pid == 0){
					thread_num thr = { process_ipc->destroy.pid, 1 };
					get_thread_name(thr, process_name, 16);
					delete_process(process_ipc->destroy.pid);
				}
				break;
			case AUTH_MP_get:;
				auth_mp_request_t* mp_req = (auth_mp_request_t*)buffer;
				mp_req->mount[sizeof(mp_req->mount) - 1] = '\0'; // (the name must end in the buffer)
				struct mount* MP = get_MP(mp_req->process.pid,mp_req->mount);
				user_mp_t* u_MP = NULL;
				size_t size = sizeof(user_mp_t);
				if(MP != NULL){
					u_MP = (user_mp_t*)malloc(size);
				}
				if(u_MP != NULL){
					u_MP->device = MP->device;
					u_MP->permissions = MP->permissions;
					u_MP->valid = true;
					memcpy(u_MP->dname,MP->dname,sizeof(u_MP->dname));
					memcpy(u_MP->path,MP->path,sizeof(u_MP->path));
					u_MP->dname[sizeof(u_MP->dname) - 1] = '\0';
					u_MP->path[sizeof(u_MP->path) - 1] = '\0';
					send_ipc(sender,AUTH_MP_get,u_MP,size,NULL,0);
					free(u_MP);
				}else{ // no such MP (or no memory to answer with it)
					static user_mp_t none; // (3 KiB: not on the stack)
					memset(&none,0,sizeof(none));
					none.valid = false;
					send_ipc(sender,AUTH_MP_get,&none,sizeof(none),NULL,0);
				}
				break;
			case AUTH_TOKEN_create:;
				auth_token_t *new_token = create_token(sender, *((int *)buffer));
				if(new_token == NULL) {
					send_ipc(sender, (u32)-1, NULL, 0, NULL, 0);
				} else {
					send_ipc(sender, AUTH_TOKEN_create, new_token, sizeof(auth_token_t), NULL, 0);
					free(new_token);
				}
				break;
			case AUTH_TOKEN_use:;
				int tmp = use_token(sender, (auth_token_t *)buffer);
				send_ipc(sender, AUTH_TOKEN_use, &tmp, sizeof(tmp), NULL, 0);
				break;
			case AUTH_GET_owner:;
				// the name of the user a process runs as (nothing when there is none)
				thread_num *proc_tn = (thread_num *)buffer;
				struct process *proc = get_process(proc_tn->pid);
				if(proc != NULL && proc->user != NULL){
					send_ipc(sender, AUTH_RET_owner, proc->user->name, strlen(proc->user->name) + 1, NULL , 0);
				}else{
					send_ipc(sender, AUTH_RET_owner, NULL, 0, NULL, 0);
				}
				break;
			default: break;
		}
		// deal with user request (or VFS or NET or kernel)
	}while(1);
}
