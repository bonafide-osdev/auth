#ifndef auth_structs_h
#define auth_structs_h

#include "types.h"
#include "auth.h" // lib's, for auth_token_t
#include "kernel/auth.h" // the kernel's, for the messages it sends us

// for allocating access to specific ports (on a protocol)
// probably needs some other stuff but can be easily passed to NET
// maybe i could work with ucosty on this
struct ports { 
	u16 start; // first port
	u16 length; // how many
	u8 protocol; // what protocol
	u8 perms; // OVERRIDE | LISTEN | OPEN
};

// where mount points actually connect to
// each user has thier own independant mount point mapping
// will need more details
// need to make it easily passable to VFS on request
// work with Gali on this
struct mount { 
	u32 device; // device | partition
	u32 path_length; // length of the path
	u32 permissions; // CHANGE | WRITE | READ
	char dname[16]; // IPC name of the driver
	char name[64]; // :name: (assuming 64chars in more than suffice)
	char path[]; // rest of the path on the device/partition
};

// details of users
// still needs details of how to authenticate them
// need access time
// also no info about Graphics engine control
// what do i do about system control rights (stuff like user add/delete/suspend/resume/rights, as well as software install [probably access rights to software:// could control that, rights to sys:// for system upgrading too])
// and we dont know what else they are/arent allowed to do
struct user { 
	u32 process_c; // how many processes do they own
	u16 ports_c; // how many port ranges are there
	u16 mount_c; // how many mounts are there
	char *name; // user name
	struct ports **ports; // port access
	struct mount **mounts; // mount access
};

// each process has one of these
// stores lots of details (what user its running as, what process created it)
struct process { 
	u32 pid; // matching pid
	u32 owner_s; // who the owner should be (0 if none/kernel)
	u32 owner; // what pid claimed it (0 is unclaimed)
	struct user *user; // which user it belongs to (possible to be anonymous)
	// maybe char *name; so if it dies we can pass over its rights on restart (not all processes have names tho)
};

// all about the system
// more details needed not sure what for yet
struct a_system { 
	u32 process_c; // process count
	u32 user_c; // how many users
	struct user **users; // every user
	struct process **processes; // every process
	u8 cpu_c; // how many cpu's
};

struct user *add_user(const char *name); // adds a user into the system (not enough stuff yet will add more later)
struct user *get_user(const char *name); // find a user in the system (name == name)
struct process *add_process(u32 pid,u32 owner_s); // adds a process into the system (probably needs some more work)
struct process *get_process(u32 pid); // find a process in the system (pid == pid)
bool claim_process(u32 pid, u32 owner); // check and set if claiment is actualy the claimer
bool delete_process(u32 pid); // delete the process (returns true if successful)
bool add_MP(const char *user, const struct mount *MP); // adds a mount to user
struct mount *get_MP(u32 pid,const char *mount); // find an MP given the process id
auth_token_t *create_token(thread_num sender, int purpose);
int use_token(thread_num sender, auth_token_t *token);

#endif
