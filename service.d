//              ---- service.d ----
// this source code (making up part of the auth engine)
// is copyright 2007 ScottNZ LTD, ALL RIGHTS RESERVED
// this code is covered by the BGL (BFOS Global License)

module service;

import os.cap;
import os.ipc;

/// A program that others can use (vfs, devmgr, ...)
class service
{
	string name;
	IPC ipcTo; // how to contact it

	this(string name, IPC to)
	{
		this.name = name;
		this.ipcTo = to;
	}

	/// A new cap for it, to give to someone (0: there isn't one)
	cap_id cap_clone()
	{
		cap_id[2] caps; // (the other's the service's)
		return create_cap(ipcTo.cap, caps.ptr) ? caps[0] : cap_id(0);
	}
}
