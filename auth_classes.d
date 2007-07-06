//              ---- auth_classes.d ----
// this source code (making up part of the auth engine)
// is copyright 2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

module auth_classes;

// (each has a file of its own)
public import service : service;
public import user : user;

/// Everything that we know about, by name
struct auth_system_c
{
	service[string] services;
	user[string] users;
}

__gshared auth_system_c auth_system;
