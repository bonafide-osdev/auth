//              ---- service.d ----
// this source code (making up part of the auth engine)
// is copyright 2007 Scott Parlane, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

module service;

import auth_mesgs;
import os.cap;
import os.ipc;

/// A program that others can use (vfs, devmgr, ...)
class service
{
	string name;
	IPC ipcTo; // how to contact it (null: it has ended. Nothing else can have its name: loader could start it again)

	this(string name, IPC to)
	{
		this.name = name;
		this.ipcTo = to;
	}

	/// A new cap for it, to give to someone (0: there isn't one). It's told about
	/// it, so it knows that someone's coming, and which user's they are
	/// and what they're allowed to do
	cap_id cap_clone(uint user, uint rights)
	{
		cap_id[2] caps; // (the other's the service's)
		if (ipcTo is null || !create_cap(ipcTo.cap, caps.ptr))
			return cap_id(0);
		auto asc = auth_service_cap(auth_packet(AUTH_SERVICE_CAP, auth_service_cap.sizeof - auth_packet.sizeof), caps[1], user, rights);
		if (!ipcTo.send((&asc)[0 .. 1]))
		{
			cap_destroy(caps[0]);
			return cap_id(0);
		}
		return caps[0];
	}
}
