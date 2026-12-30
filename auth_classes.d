//              ---- auth_classes.d ----
// this source code (making up part of the auth engine)
// is copyright 2007 Scott Parlane, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

module auth_classes;

// (each has a file of its own)
public import service : service;
public import user : user;

/// A service that a user's program is, for their other programs
struct user_service
{
	uint uid;
	service s;
}

/// Everything that we know about, by name
struct auth_system_c
{
	service[string] services;
	user[string] users;
	user_service[] offered;
	uint[uint] programs; // the users (their uids) that programs have become, by the caps they talk to us with
}

__gshared auth_system_c auth_system;
