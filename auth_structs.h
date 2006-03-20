//              ---- auth_structs.h ----
// this source code (making up part the NPM kernel)
// is copyright 2006 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#ifndef auth_structs_h
#define auth_structs_h

#include "types.h"
#include "cap.h"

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
	u32 permissions; // CHANGE | WRITE | READ
	char *dname; // global-devmgr name of the driver
	char *name; // :name: MP-access name
	char *path; // rest of the path on the device/partition
};

// details of users
// still needs details of how to authenticate them
// need access time
// also no info about Graphics engine control
// what do i do about a_system control rights (stuff like user add/delete/suspend/resume/rights, as well as software install [probably access rights to software:// could control that, rights to sys:// for a_system upgrading too])
// and we dont know what else they are/arent allowed to do
struct user { 
	u32 process_c; // how many processes do they own
	u16 ports_c; // how many port ranges are there
	u16 mount_c; // how many mounts are there
	char *name; // user name
	struct ports **ports; // port access
	struct mount **mounts; // mount access
	cap_id sub; // the ipc cap for talking to this users sub-auth
};

// all about the a_system
// more details needed not sure what for yet
struct a_system { 
	u32 process_c; // process count
	u32 user_c; // how many users
	struct user **users; // every user
};

extern struct a_system *a_system;

#endif
