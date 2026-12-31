//              ---- userfile.d ----
// this source code (making up part of the auth engine)
// is copyright 2026 Scott Parlane
// SPDX-License-Identifier: GPL-3.0-only

/// The users are in a file that the boot loader has loaded: users.txt, which says how
/// it's written. (Every disk needs auth before anyone can read it)
module userfile;

import core.stdc.stdio : printf;
import auth_mesgs : AUTH_RIGHT_DRIVERS, AUTH_RIGHT_NETWORK;
import user : mount, MOUNT_READ, MOUNT_WRITE, TYPE, user, userauth;

private extern (C) nothrow @nogc
{
	// (these are libc's: see sys/os.h)
	bool get_module_name(uint index, char* name, size_t name_length, size_t* module_size);
	bool map_module(uint index, void* address, size_t size);
	void* balloc(size_t size);
	bool bunalloc(size_t address, size_t size);
}

/// All of what's in a module (null: there isn't one with this name)
private string moduleText(string wanted)
{
	char[24] name;
	size_t size;
	for (uint i = 0; get_module_name(i, name.ptr, name.length, &size); i++)
	{
		size_t length = 0;
		while (length < name.length && name[length] != 0)
			length++;
		if (name[0 .. length] != wanted || size == 0)
			continue;
		auto data = cast(char*)balloc(size);
		if (data is null)
			return null;
		string text = map_module(i, data, size) ? data[0 .. size].idup : null;
		bunalloc(cast(size_t)data, size);
		return text;
	}
	return null;
}

/// Take the next word out of a line. ("": there are no more)
private string word(ref string line)
{
	bool space(char c)
	{
		return c == ' ' || c == '\t' || c == '\r';
	}

	size_t start = 0;
	while (start < line.length && space(line[start]))
		start++;
	size_t end = start;
	while (end < line.length && !space(line[end]))
		end++;
	string found = line[start .. end];
	line = line[end .. $];
	return found;
}

/// A number from 1 (0: it isn't one)
private uint number(string text)
{
	uint value = 0;
	foreach (c; text)
	{
		if (c < '0' || c > '9' || value > 100_000_000)
			return 0;
		value = value * 10 + (c - '0');
	}
	return value;
}

/// "mount NAME DISK[:/DIRECTORY] [read-only]", or "mount *". false: that's not what it is
private bool addMount(user u, string name, string where, string how)
{
	mount m = { name: name, permissions: MOUNT_READ | MOUNT_WRITE };
	if (name == "*")
	{
		u.mounts ~= m;
		return where == "";
	}
	size_t colon = 0;
	while (colon < where.length && where[colon] != ':')
		colon++;
	m.dname = where[0 .. colon];
	m.path = (colon < where.length) ? where[colon + 1 .. $] : "/";
	if (how == "read-only")
		m.permissions = MOUNT_READ;
	else if (how != "")
		return false;
	// (auth_get_mount has to have room for them, with a 0)
	if (name == "" || name.length > 15 || m.dname == "" || m.dname.length > 15 || m.path == "" || m.path[0] != '/'
			|| m.path.length > 127)
		return false;
	u.mounts ~= m;
	return true;
}

/// Get all of the users, by their names
user[string] readUsers()
{
	user[string] users;
	user current;
	string text = moduleText("users.txt");
	if (text is null)
		printf("Auth: there's no users.txt, so nobody can log in\n");
	uint lineNumber = 0;
	while (text.length > 0)
	{
		size_t end = 0;
		while (end < text.length && text[end] != '\n')
			end++;
		string line = text[0 .. end];
		text = text[(end < text.length) ? end + 1 : end .. $];
		lineNumber++;

		const what = word(line);
		if (what == "" || what[0] == '#')
			continue;
		const first = word(line), second = word(line), third = word(line);
		bool ok = (word(line) == "");
		if (what == "user")
		{
			const uid = number(second);
			ok = ok && first != "" && first.length < 32 && uid != 0 && third == "" && (first in users) is null;
			foreach (u; users)
				ok = ok && u.uid != uid;
			// (what's after a bad one isn't for whoever was before it)
			current = ok ? new user(first, uid) : null;
			if (ok)
				users[first] = current;
		}
		else if (what == "password" && current !is null)
		{
			ok = ok && first != "" && first.length < 64 && second == "";
			userauth ua = { t: TYPE.ua_pass, pass: first };
			if (ok)
				current.require_auth_or(ua);
		}
		else if (what == "mount" && current !is null)
			ok = ok && addMount(current, first, second, third);
		else if (what == "allow" && current !is null)
		{
			const right = first == "network" ? AUTH_RIGHT_NETWORK : first == "drivers" ? AUTH_RIGHT_DRIVERS : 0;
			ok = ok && right != 0 && second == "";
			if (ok)
				current.rights |= right;
		}
		else if (what == "lock" && current !is null)
		{
			const minutes = number(first); // (0: it isn't one)
			ok = ok && second == "" && (first == "never" || (minutes != 0 && minutes <= 1_000_000));
			if (ok)
				current.lockAfter = minutes * 60;
		}
		else
			ok = false;
		if (!ok)
			printf("Auth: line %u of users.txt is wrong\n", lineNumber);
	}
	return users;
}
