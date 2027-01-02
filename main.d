//              ---- main.d ----
// this source code (making up part of the auth engine)
// is copyright 2006-2007 Scott Parlane, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

// we have serveral jobs but mostly
// we know all the engines
// we know all the sub-auths (one per user)

// this means we:
//	authenticate users (primary job)
//	give engines access to each other (as required)
//	give sub-auths access to engines as required

module main;

import core.stdc.stdio : printf;
import core.sys.bfos.os : set_description;
import auth_classes;
import auth_mesgs;
import guesses : toWait, wasRight, wasWrong;
import os.cap : cap_destroy;
import os.ipc;
import userfile : readUsers;

/// The text of a field that's ended by a 0 (null if it isn't)
const(char)[] textIn(return const char[] field)
{
	foreach (i, c; field)
		if (c == 0)
			return field[0 .. i];
	return null;
}

/// Who can add services: the first to do it (which is loader)
__gshared cap_id parent;

/// Has this service ? We mightn't have been told yet, if loader has already started it again
bool hasEnded(service s)
{
	auto hello = auth_packet(AUTH_ADD_SERV, 0);
	return !s.ipcTo.send((&hello)[0 .. 1]); // (it's had one of these, and it means nothing now)
}

/// loader has told us about a program, with a cap for it
void addService(cap_id from, void[] message, const char[] name, cap_id cap)
{
	if (parent.id == 0)
	{
		parent = from;
		// Programs can ask it to start others
		auth_system.services["loader"] = new service("loader", new IPC(from));
	}
	const length = cast(int)name.length;
	if (from != parent || cap.id == 0 || length == 0)
	{
		printf("Auth: bad service\n");
		return;
	}
	if (auto old = name in auth_system.services)
	{
		if (old.ipcTo !is null && !hasEnded(*old))
		{
			printf("Auth: double up on services (%.*s)\n", length, name.ptr);
			return;
		}
	}
	auto s = new service(name.idup, new IPC(cap));
	auth_system.services[s.name] = s;
	printf("Auth: new service is '%.*s'\n", length, name.ptr);
	// It can talk to us from now on
	if (!s.ipcTo.send(message))
		printf("Auth: Couldn't talk to it\n");
}

/// loader is starting a program for a user, with a cap for it
void addProgram(cap_id from, uint uid, cap_id cap)
{
	bool known;
	foreach (u; auth_system.users)
		known = known || u.uid == uid;
	if (from != parent || cap.id == 0 || !known)
	{
		printf("Auth: bad program\n");
		return;
	}
	auth_system.programs[cap.id] = uid;
	// It can talk to us from now on
	auto hello = auth_packet(AUTH_ADD_SERV, 0);
	if (!(new IPC(cap)).send((&hello)[0 .. 1]))
		printf("Auth: Couldn't talk to it\n");
}

/// Is this one of the programs that loader started as part of the system, for no user ?
bool isSystem(cap_id from)
{
	if (from.id in auth_system.programs)
		return false;
	if (from == parent)
		return true;
	foreach (s; auth_system.services)
		if (s.ipcTo !is null && s.ipcTo.cap == from)
			return true;
	return false;
}

/// Can they use this service ? devmgr is for the hardware, which users only have through the others
bool isAllowed(cap_id from, const char[] name, uint rights)
{
	if (isSystem(from))
		return true;
	return from.id in auth_system.programs && (name != "devmgr" || (rights & AUTH_RIGHT_DRIVERS) != 0);
}

/// This user's service with this name (null: they haven't got one)
service offeredTo(uint uid, const char[] name)
{
	foreach (o; auth_system.offered)
		if (o.uid == uid && o.s.name == name)
			return o.s;
	return null;
}

/// This program isn't any user's service now
void dropOffered(cap_id from)
{
	user_service[] left;
	foreach (o; auth_system.offered)
		if (o.s.ipcTo.cap != from)
			left ~= o;
	if (left.length != auth_system.offered.length)
		auth_system.offered = left;
}

/// A user's program is a service for their others. It can't take the place of one of the system's, or be more than a few
void offerService(cap_id from, const char[] name)
{
	enum most = 8;
	const uid = auth_system.programs.get(from.id, 0);
	uint has = 0;
	foreach (o; auth_system.offered)
		has += o.s.ipcTo.cap == from ? 1 : 0;
	const ok = uid != 0 && name.length > 0 && has < most && name !in auth_system.services && offeredTo(uid, name) is null;
	if (ok)
		auth_system.offered ~= user_service(uid, new service(name.idup, new IPC(from)));
	printf("Auth: user %u's '%.*s' %s\n", uid, cast(int)name.length, name.ptr, ok ? "is a service".ptr : "can't be a service".ptr);
	auto answer = auth_offered(auth_packet(AUTH_OFFER_SERVICE, auth_offered.sizeof - auth_packet.sizeof), ok);
	if (!(new IPC(from)).send((&answer)[0 .. 1]))
		printf("Auth: Couldn't answer\n");
}

/// Someone wants to talk to a service. The answer has a cap for it, if there's one that they can use
void getService(cap_id from, ref auth_packet header, const char[] name)
{
	const length = cast(int)name.length;
	const uid = auth_system.programs.get(from.id, 0);
	auto systems = name in auth_system.services;
	auto s = systems !is null ? *systems : uid != 0 ? offeredTo(uid, name) : null;
	uint rights = 0;
	foreach (u; auth_system.users)
		if (u.uid == uid)
			rights = u.rights;
	const allowed = isAllowed(from, name, rights);
	const cap = s is null || !allowed ? cap_id(0) : s.cap_clone(uid, rights);
	if (!allowed)
		printf("Auth: user %u can't have '%.*s'\n", uid, length, name.ptr);
	else if (cap.id == 0)
		printf("Auth: cant find '%.*s'\n", length, name.ptr);
	else
		printf("Auth: found %.*s\n", length, name.ptr);
	header.data_length = 0;
	if (!(new IPC(from)).send((&header)[0 .. 1], cap.id == 0 ? null : (&cap)[0 .. 1]))
		printf("Auth: Couldn't answer\n");
}

/// Is this really that user ? If so, and the program wants to, it becomes them
void authUser(cap_id from, void[] message, ref user_auth ua, bool become)
{
	const name = textIn(ua.name);
	const secret = textIn(ua.secret);
	if (name is null || secret is null)
	{
		printf("Auth: bad user\n");
		return;
	}
	const asker = auth_system.programs.get(from.id, 0);
	auto u = name in auth_system.users;
	ua.wait = toWait(asker, name);
	const looks = ua.wait == 0;
	ua.success = looks && u !is null && u.authenticate(secret);
	if (ua.success)
		wasRight(asker, name);
	else if (looks)
	{
		wasWrong(asker, name); // (and if there's nobody called that, so it doesn't say so)
		ua.wait = toWait(asker, name);
	}
	ua.uid = ua.success ? u.uid : 0;
	if (ua.success && become)
	{
		dropOffered(from); // (those were the other user's)
		auth_system.programs[from.id] = ua.uid;
	}
	ua.secret[] = 0;
	printf("Auth: trying to identify '%s' was %s\n", ua.name.ptr, ua.success ? "successful".ptr : looks ? "a failure".ptr : "too soon".ptr);
	if (!(new IPC(from)).send(message))
		printf("Auth: Couldn't answer\n");
}

/// Who's called this, or what's this one called ?
void userName(cap_id from, void[] message, ref auth_user_name aun)
{
	const name = textIn(aun.name);
	const uid = aun.uid;
	aun.uid = 0;
	foreach (u; auth_system.users)
		if (uid != 0 ? u.uid == uid : name !is null && u.name == name)
		{
			aun.uid = u.uid;
			aun.name[] = 0;
			aun.name[0 .. u.name.length] = u.name[]; // (it fits: see userfile.d)
		}
	if (!(new IPC(from)).send(message))
		printf("Auth: Couldn't answer\n");
}

/// How long until a screen that they've left is locked ? Users can say so for themselves, and only the system can ask about others
void lockTime(cap_id from, void[] message, ref auth_lock_time alt)
{
	const self = auth_system.programs.get(from.id, 0);
	const uid = self != 0 ? self : isSystem(from) ? alt.user : 0;
	alt.user = 0;
	foreach (u; auth_system.users)
		if (uid != 0 && u.uid == uid)
		{
			if (alt.set && self != 0)
				u.lockAfter = alt.seconds == 0 || alt.seconds > AUTH_LOCK_LEAST ? alt.seconds : AUTH_LOCK_LEAST;
			alt.user = uid;
			alt.seconds = u.lockAfter;
		}
	if (!(new IPC(from)).send(message))
		printf("Auth: Couldn't answer\n");
}

/// VFS wants to know about one of a user's mount points
void getMount(cap_id from, void[] message, ref auth_get_mount agm)
{
	void set(char[] field, string text)
	{
		field[] = 0;
		field[0 .. text.length] = text[]; // (they fit: see userfile.d)
	}

	const index = agm.index;
	agm.permissions = 0;
	auto vfs = "vfs" in auth_system.services;
	if (vfs !is null && vfs.ipcTo !is null && vfs.ipcTo.cap == from) // (it isn't for anyone else)
		foreach (u; auth_system.users)
			if (u.uid == agm.user && index < u.mounts.length)
			{
				agm.permissions = u.mounts[index].permissions;
				set(agm.name, u.mounts[index].name);
				set(agm.disk, u.mounts[index].dname);
				set(agm.path, u.mounts[index].path);
			}
	if (!(new IPC(from)).send(message))
		printf("Auth: Couldn't answer\n");
}

/// Deal with a message, who it's from, and the caps that came with it
void doPacket(cap_id from, void[] message, const cap_id[] caps)
{
	auto header = cast(auth_packet*)message.ptr;
	if (message.length < auth_packet.sizeof || message.length - auth_packet.sizeof != header.data_length)
	{
		printf("Auth: bad packet (%u)\n", cast(uint)message.length);
		return;
	}
	void[] data = message[auth_packet.sizeof .. $];
	switch (header.type)
	{
		case AUTH_ADD_SERV:
			addService(from, message, cast(char[])data, caps[0]);
			break;
		case AUTH_ADD_PROGRAM:
			if (data.length == auth_add_program.sizeof)
				addProgram(from, (cast(auth_add_program*)data.ptr).user, caps[0]);
			else
				printf("Auth: bad program\n");
			break;
		case AUTH_AUTH_USER:
		case AUTH_BECOME_USER:
			if (data.length == user_auth.sizeof)
				authUser(from, message, *cast(user_auth*)data.ptr, header.type == AUTH_BECOME_USER);
			else
				printf("Auth: bad user\n");
			break;
		case AUTH_GET_SERVICE:
			getService(from, *header, cast(char[])data);
			break;
		case AUTH_OFFER_SERVICE:
			offerService(from, cast(char[])data);
			break;
		case AUTH_USER_NAME:
			if (data.length == auth_user_name.sizeof)
				userName(from, message, *cast(auth_user_name*)data.ptr);
			else
				printf("Auth: bad name\n");
			break;
		case AUTH_LOCK_TIME:
			if (data.length == auth_lock_time.sizeof)
				lockTime(from, message, *cast(auth_lock_time*)data.ptr);
			else
				printf("Auth: bad lock\n");
			break;
		case AUTH_GET_MOUNT:
			if (data.length == auth_get_mount.sizeof)
				getMount(from, message, *cast(auth_get_mount*)data.ptr);
			else
				printf("Auth: bad mount\n");
			break;
		default:
			printf("Auth: Cant handle %u (from %x, %u bytes)\n", header.type, from.id, header.data_length);
			break;
	}
}

int main()
{
	set_description("Auth");
	printf("This is Auth, I will be authenticate for you today\n");
	auth_system.users = readUsers();
	auto listener = new IPCListener;
	align(8) ubyte[4096] data;
	while (true)
	{
		cap_id from;
		cap_id[10] caps;
		size_t s = listener.recv(from, data, caps);
		if (s > 0) // (it doesn't wait yet)
			doPacket(from, data[0 .. s], caps);
		else if (from.id != 0) // (it's gone, but the cap is ours to free)
		{
			auth_system.programs.remove(from.id);
			dropOffered(from);
			foreach (known; auth_system.services)
				if (known.ipcTo !is null && known.ipcTo.cap == from)
				{
					printf("Auth: '%.*s' has ended\n", cast(int)known.name.length, known.name.ptr);
					known.ipcTo = null;
				}
			cap_destroy(from);
		}
	}
}
