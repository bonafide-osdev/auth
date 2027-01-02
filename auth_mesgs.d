//              ---- auth_mesgs.d ----
// this source code (making up part of the auth engine)
// is copyright 2006-2007 Scott Parlane, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// What auth is sent, and sends: the same as libc's auth/auth.h, which says what
// each is for
module auth_mesgs;

enum AUTH_AUTH_USER = 0xAA0;
enum AUTH_ADD_SERV = 0xAA5;
enum AUTH_ADD_PROGRAM = 0xAA6;
enum AUTH_GET_SERVICE = 0xA65;
enum AUTH_SERVICE_CAP = 0xA5C;
enum AUTH_BECOME_USER = 0xAB0;
enum AUTH_GET_MOUNT = 0xAB5;
enum AUTH_OFFER_SERVICE = 0xAA7;
enum AUTH_USER_NAME = 0xAA9;
enum AUTH_LOCK_TIME = 0xAB7;
enum AUTH_LOCK_LEAST = 5;

enum AUTH_RIGHT_NETWORK = 1;
enum AUTH_RIGHT_DRIVERS = 2;

import os.cap;

extern (C):

struct auth_packet
{
	uint type;
	uint data_length; // (without this header)
}

struct auth_service_cap
{
	auth_packet header;
	cap_id cap; // the service's end of it
	uint user;
	uint rights; // AUTH_RIGHT_*
}

struct auth_offered
{
	auth_packet header;
	uint ok;
}

struct auth_add_program
{
	uint user;
}

struct user_auth
{
	char[32] name; // (these are ended by a 0)
	char[64] secret;
	uint uid;
	bool success;
	uint wait; // (seconds)
}

struct auth_user_name
{
	uint uid;
	char[32] name; // (and so is this)
}

struct auth_lock_time
{
	uint user;
	uint seconds;
	uint set;
}

struct auth_get_mount
{
	uint user;
	uint index;
	uint permissions;
	char[16] name; // (and so are these)
	char[16] disk;
	char[128] path;
}

// (as C has them)
static assert(auth_packet.sizeof == 8 && auth_service_cap.sizeof == 20 && user_auth.sizeof == 108
		&& auth_user_name.sizeof == 36 && auth_lock_time.sizeof == 12 && auth_get_mount.sizeof == 172);
