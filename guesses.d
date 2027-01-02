//              ---- guesses.d ----
// this source code (making up part of the auth engine)
// is copyright 2027 Scott Parlane
// SPDX-License-Identifier: GPL-3.0-only

// Any program can ask if a password's right, so trying them all has to take too long. After a few wrong ones about a name,
// whoever's asking has to wait, and for longer each time. It's counted for each user who asks (with all of the system's
// programs as one), or a program could keep someone else out just by being wrong about them all the time
module guesses;

import core.sys.bfos.os : get_time;

private enum free = 3; // the first that's followed by waiting
private enum ulong second = 100; // (what get_time counts)
private enum ulong most = 30 * second;
private enum names = 16; // that each can be wrong about. The rest count as one, so that there's no end to that
private enum ulong forgetAfter = 600 * second;

private struct guess
{
	uint asker; // (a uid, and 0 is the system)
	bool rest; // it's for all that there wasn't room for
	string name;
	uint wrong; // how many there have been
	ulong until; // when it's looked at again
}

private __gshared guess[] all;

private ulong now()
{
	ulong time;
	get_time(&time);
	return time;
}

/// Which one counts for this ? (null: none yet)
private guess* find(uint asker, const char[] name)
{
	guess* rest = null;
	foreach (ref g; all)
	{
		if (g.asker == asker && g.rest)
			rest = &g;
		else if (g.asker == asker && g.name == name)
			return &g;
	}
	return rest;
}

/// How many seconds do they have to wait, before a password for this name is looked at ?
uint toWait(uint asker, const char[] name)
{
	const g = find(asker, name);
	const time = now();
	return g is null || g.until <= time ? 0 : cast(uint)((g.until - time + second - 1) / second);
}

/// Forget those that this is false for
private void keepOnly(scope bool delegate(ref const guess) wanted)
{
	guess[] left;
	foreach (ref g; all)
		if (wanted(g))
			left ~= g;
	all = left;
}

/// It was wrong
void wasWrong(uint asker, const char[] name)
{
	const time = now();
	uint has = 0;
	keepOnly((ref const guess g) => g.until + forgetAfter > time);
	foreach (ref g; all)
		has += g.asker == asker && !g.rest ? 1 : 0;
	auto g = find(asker, name);
	if (g is null)
	{
		all ~= has < names ? guess(asker, false, name.idup) : guess(asker, true);
		g = &all[$ - 1];
	}
	g.wrong++;
	ulong wait = g.wrong < free ? 0 : second;
	for (uint i = free; i < g.wrong && wait < most; i++)
		wait *= 2;
	g.until = time + (wait < most ? wait : most);
}

/// It was right, so the next wrong one is the first
void wasRight(uint asker, const char[] name)
{
	keepOnly((ref const guess g) => g.asker != asker || g.rest || g.name != name);
}
