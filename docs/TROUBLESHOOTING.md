# Troubleshooting Sysible Connect

Keyed on what you saw.

See also: [SECURITY_REVIEW.md](SECURITY_REVIEW.md) ·
[platform-wide troubleshooting](https://github.com/sysiblesoftware/sysible-linux-operations-platform/blob/main/docs/TROUBLESHOOTING.md)

---

## Triage

```bash
sysiblectl status connect
sysiblectl logs connect 400
```

---

## Talking to the Controller

### "The Controller sync failed."

That must never be the whole answer, and on a current build it is not — the
message names which step failed. If it is all you get, you are on an older
build; `sysiblectl logs connect 400` carries the detail.

### The sync reported success and imported nothing

A sync that imports nothing says **why** rather than reporting success. Usual
causes: the Controller has no hosts matching the filter, or the API key is
scoped to an identity that cannot see them.

### The Hosts list is empty

An empty Hosts list offers the Controller sync rather than being a dead end. A
connected Controller's fleet is mirrored on load however it was attached, so an
empty list after a successful sync means the Controller returned nothing.

### A machine that is gone is still in the Hosts list

Connect mirrors the Controller's fleet, and the sync now removes hosts the
Controller no longer has — so a machine disenrolled by a SLEP destroy, by a
Decom step, or deleted on the Controller by hand, leaves this list too. The
console syncs on load and about once a minute, so it goes on its own.

A revoked agent is removed as well: Connect will not import one, so it does not
keep one either.

Hosts **you** added to Connect by hand are never touched. They carry their own
credentials and the Controller has no opinion about them.

If a dead host persists, read the sync note at the top of the Hosts list. When
Connect cannot read the Controller's whole fleet — most often the agent list
being refused — it removes **nothing** and says so, rather than emptying your
host list because one call failed. Fix the Controller credential (disconnect and
reconnect the Controller) and the next sync tidies up.

### "The Controller is presenting a different identity than the one this connection trusts"

Connect pins the Controller's identity on first contact and checks it on every
later call. This message means the served certificate is not linked to the
pinned one by any signature — neither the same certificate, nor a leaf the
pinned CA signed, nor a CA that signed the pin.

Legitimate causes: the Controller's certificate was reissued under a **new** CA,
or you are pointing at a different Controller.

```bash
sysiblectl certs            # on the Controller host — is the served cert what you expect?
```

If the change was deliberate, reconnect to the Controller so the new identity is
trusted on purpose. The message prints the fingerprint actually being served so
you can compare it before you do.

Not legitimate: anything you did not change. A different identity on a
connection that should be stable is what pinning exists to catch.

---

## Terminals

### A terminal session stays open after the tab is closed

An abandoned terminal used to hold a **root shell** open for the life of the
container. Fixed — sessions are reaped. On an older build, restart Connect to
clear them.

### The terminal runs as the wrong user

Connect forwards the signed-in operator. If shells are running as someone else,
check the Controller's terminal API contract — that is where the identity comes
from.

### A browser terminal could see Connect's environment

A browser terminal was once handed this container's whole environment, which
includes credentials. Fixed; if you are on a build from before that, treat any
secret in Connect's environment as exposed to anyone who had a terminal.

---

## Signing in

### Login throttling appears not to work

Connect's login throttle could once be dodged with a single header. If you are
testing rate limiting on an older build, that is why it did not hold.

### A generated bootstrap password appeared in the output

It must not be printed. If you see one in a log, rotate it.

---

## Exposure

### Connect's console is reachable from the network

The console port must be restrictable, and behind SLOP only the gateway should
be published. If Connect answers directly from another machine, its compose is
publishing on every interface.

This matters more for Connect than for most: it runs with `pid: host`,
`SYS_ADMIN` and `SYS_PTRACE` so it can reach into the host, and it holds the
Controller API key.

---

## What to attach

```bash
sysiblectl status connect  > status.txt 2>&1
sysiblectl logs connect 500 > logs.txt 2>&1
```

Say whether the Controller was attached by sync or by hand, and whether its
certificate has been reissued since.
