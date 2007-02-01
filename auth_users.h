//              ---- auth_users.h ----
// this source code (making up part of the auth engine)
// is copyright 2006 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

#ifndef auth_users_h
#define auth_users_h

#include "sys/types.h"
#include "sys/cap.h"

typedef enum { ua_disable // this userauth method doesnt work: the account is suspended/disabled
	, ua_pass // password required
	, ua_device // a device is required (matching vend/dev id)
	, ua_sdevice // a specific device is required (matching vend/dev id, and serial/similar match)
	, ua_month // the month is in the given range (January is 0)
	, ua_dayofyear // same, for day of year (1st of January is 0)
	, ua_dayofmonth // same, for day of month (1st is 1)
	, ua_dayofweek // same, for day of week (Sunday is 0)
	, ua_hourmin // same, for number of minutes since midnight
	, ua_not // the authentication succeeds if the constraint is not satisfied
	, ua_and // the user needs to satisfy all of the constraints to log in
	, ua_or // the user only needs to satisfy one constraint to log in
} userauth_type;

// authentication method(s) info: a tree
struct userauth {
	userauth_type t; // type of authentication
	union {
		const char *pass; // password (ua_pass)
		u32 did[4]; // vend , dev , serial (ua_device , ua_sdevice)
		u16 time[2]; // time period start and end
		struct userauth *child; // for ua_not
		struct { struct userauth *array; size_t count; } children; // for ua_and and ua_or
	} v;
};

// details of users
// need access time
// also no info about Graphics engine control
// what do i do about a_system control rights (stuff like user add/delete/suspend/resume/rights, as well as software install [probably access rights to software:// could control that, rights to sys:// for system upgrading too])
// and we dont know what else they are/arent allowed to do
struct user { 
	size_t ports_c; // how many port ranges are there
	size_t mount_c; // how many mounts are there
	char *name; // user name
	struct ports **ports; // port access
	struct mount **mounts; // mount access
	cap_id sub; // the ipc cap for talking to this users sub-auth
	struct userauth *ua; // the way this user can be authenticated (NULL: they can't be)
};

// Make a user, or get the one with that name. NULL if there's no memory
struct user *add_user(const char *name);
struct user *find_user(const char *name); // NULL: there isn't one
// Can they log in now, with this password (or NULL) ?
bool authenticate_user(const char *name, const char *pass);

#endif
