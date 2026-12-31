//              ---- user.d ----
// this source code (making up part of the auth engine)
// is copyright 2007 Scott Parlane, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

module user;

import core.stdc.time;
import os.ipc;

enum TYPE
{
	ua_disable, // this userauth method doesnt work: the account is suspended/disabled
	ua_pass, // password required
	ua_device, // a device is required (matching vend/dev id)
	ua_sdevice, // a specific device is required (matching vend/dev id, and serial/similar match)
	ua_month, // the month is in the given range (January is 0)
	ua_dayofyear, // same, for day of year (1st of January is 0)
	ua_dayofmonth, // same, for day of month (1st is 1)
	ua_dayofweek, // same, for day of week (Sunday is 0)
	ua_hourmin, // same, for number of minutes since midnight
	ua_not, // the authentication succeeds if the constraint is not satisfied
	ua_and, // the user needs to satisfy all of the constraints to log in
	ua_or, // the user only needs to satisfy one constraint to log in
}

/// authentication method(s) info: a tree
struct userauth
{
	TYPE t; // type of authentication
	string pass; // password (ua_pass)
	uint[4] did; // vend , dev , serial (ua_device , ua_sdevice)
	ushort[2] time; // time period start and end
	userauth[] children; // for ua_and and ua_or (and ua_not's one)
}

/// for allocating access to specific ports (on a protocol)
// probably needs some other stuff but can be easily passed to NET
struct port
{
	ushort start; // first port
	ushort length; // how many
	ushort protocol; // what protocol
	ushort perms; // OVERRIDE | LISTEN | OPEN
}

/// where mount points actually connect to
// each user has thier own independant mount point mapping, and can't use any others. VFS
// gets them (see auth/auth.h's auth_get_mount)
struct mount
{
	uint permissions; // WRITE | READ
	string dname; // what the disk is called (or the file system, if it isn't on one)
	string name; // :name: MP-access name ("*": all that there are, by their own names)
	string path; // the directory on it that this is
}

enum MOUNT_READ = 1;
enum MOUNT_WRITE = 2;

/// Check one part of a user's authentication tree
private bool authenticate_userauth(ref const userauth ua, ref const tm now, const char[] pass)
{
	bool within(int value)
	{
		return ua.time[0] <= value && value <= ua.time[1];
	}

	final switch (ua.t)
	{
		case TYPE.ua_disable:
			return false;
		case TYPE.ua_pass:
			return ua.pass == pass;
		case TYPE.ua_device:
		case TYPE.ua_sdevice:
			return false; // cant handle these atm
		case TYPE.ua_month:
			return within(now.tm_mon);
		case TYPE.ua_dayofyear:
			return within(now.tm_yday);
		case TYPE.ua_dayofmonth:
			return within(now.tm_mday);
		case TYPE.ua_dayofweek:
			return within(now.tm_wday);
		case TYPE.ua_hourmin:
			return within(now.tm_hour * 60 + now.tm_min);
		case TYPE.ua_not:
			return !authenticate_userauth(ua.children[0], now, pass);
		case TYPE.ua_and:
			foreach (ref child; ua.children)
				if (!authenticate_userauth(child, now, pass))
					return false;
			return true;
		case TYPE.ua_or:
			foreach (ref child; ua.children)
				if (authenticate_userauth(child, now, pass))
					return true;
			return false;
	}
}

/// Someone who can use the system
class user
{
	string name;
	uint uid; // (nobody else has this one)
	port[] ports; // port access
	mount[] mounts; // mount access
	uint rights; // what else they can do (AUTH_RIGHT_*). Services are told
	uint lockAfter = 10 * 60; // how long a screen that they've left takes to be locked, in seconds (0: it isn't)
	IPC sub; // for talking to this users sub-auth
	private userauth ua; // the way this user can be authenticated (at first, they can't be)

	this(string name, uint uid)
	{
		this.name = name;
		this.uid = uid;
	}

	/// This is another way for them to log in
	void require_auth_or(userauth newua)
	{
		require(TYPE.ua_or, newua);
	}

	/// They need this to log in too
	void require_auth_and(userauth newua)
	{
		require(TYPE.ua_and, newua);
	}

	private void require(TYPE how, userauth newua)
	{
		if (ua.t == TYPE.ua_disable)
			ua = newua;
		else if (ua.t == how)
			ua.children ~= newua;
		else
		{
			userauth both = { t: how, children: [ua, newua] };
			ua = both;
		}
	}

	/// Can they log in now, with this password ?
	bool authenticate(const char[] secret) const
	{
		// Check the whole authentication tree.
		const time_t current_time = time(null);
		const tm* now = localtime(&current_time);
		return now !is null && authenticate_userauth(ua, *now, secret);
	}
}
