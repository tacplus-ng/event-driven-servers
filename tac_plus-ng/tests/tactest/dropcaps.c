// LD_PRELOAD for the tests: the id change of a worker drops all capabilities, as setuid() from root to a user does.
// For a spawnd that runs as a non-root user with ambient capabilities in a user namespace
// (unshare --user --map-current-user --keep-caps): two sets of credentials with one uid.
#define _GNU_SOURCE
#include <grp.h>
#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

int setgroups(size_t n __attribute__((unused)), const gid_t *g __attribute__((unused)))
{
    return 0;
}

int setresuid(uid_t r, uid_t e, uid_t s)
{
    struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct d[2] = { { 0, 0, 0 }, { 0, 0, 0 } };
    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
    if (syscall(SYS_capset, &h, d))
	return -1;
    return (int) syscall(SYS_setresuid, r, e, s);
}
