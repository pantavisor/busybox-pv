/* vi: set sw=4 ts=4: */
/*
 * Mini nsenter implementation for busybox.
 *
 * Copyright (C) 2016 by Bartosz Golaszewski <bartekgola@gmail.com>
 *
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */
//config:config NSENTER
//config:	bool "nsenter (6.8 kb)"
//config:	default y
//config:	help
//config:	Run program with namespaces of other processes.

//applet:IF_NSENTER(APPLET(nsenter, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_NSENTER) += nsenter.o

//usage:#define nsenter_trivial_usage
//usage:       "[OPTIONS] [PROG ARGS]"
//usage:#define nsenter_full_usage "\n"
//usage:     "\n	-t PID		Target process to get namespaces from"
//usage:     "\n	-m[FILE]	Enter mount namespace"
//usage:     "\n	-u[FILE]	Enter UTS namespace (hostname etc)"
//usage:     "\n	-i[FILE]	Enter System V IPC namespace"
//usage:     "\n	-n[FILE]	Enter network namespace"
//usage:     "\n	-p[FILE]	Enter pid namespace"
//usage:     "\n	-U[FILE]	Enter user namespace"
//usage:     "\n	-C[FILE]	Enter cgroup namespace"
//usage:     "\n	-S UID		Set uid in entered namespace"
//usage:     "\n	-G GID		Set gid in entered namespace"
//usage:	IF_LONG_OPTS(
//usage:     "\n	--preserve-credentials	Don't touch uids or gids"
//usage:	)
//usage:     "\n	-r[DIR]		Set root directory"
//usage:     "\n	-w[DIR]		Set working directory"
//usage:     "\n	-F		Don't fork before exec'ing PROG"
//usage:     "\n	-c		Take uid, gid, groups and caps of the target (-t)"

#include <sched.h>
#ifndef CLONE_NEWUTS
# define CLONE_NEWUTS  0x04000000
#endif
#ifndef CLONE_NEWCGROUP
# define CLONE_NEWCGROUP 0x02000000
#endif
#ifndef CLONE_NEWIPC
# define CLONE_NEWIPC  0x08000000
#endif
#ifndef CLONE_NEWUSER
# define CLONE_NEWUSER 0x10000000
#endif
#ifndef CLONE_NEWPID
# define CLONE_NEWPID  0x20000000
#endif
#ifndef CLONE_NEWNET
# define CLONE_NEWNET  0x40000000
#endif

#include "libbb.h"


#include <linux/capability.h>
#include <linux/securebits.h>
#include <sys/prctl.h>


DEFINE_STRUCT_CAPS;

// #include <sys/capability.h>
// This header is in libcap, but the functions are in libc.
// Comment in the header says this above capset/capget:
/* system calls - look to libc for function to system call mapping */
extern int capset(cap_user_header_t header, cap_user_data_t data);
extern int capget(cap_user_header_t header, const cap_user_data_t data);


#ifndef PR_CAP_AMBIENT
# define PR_CAP_AMBIENT 47
# define PR_CAP_AMBIENT_RAISE 2
# define PR_CAP_AMBIENT_CLEAR_ALL 4
#endif
#ifndef PR_SET_NO_NEW_PRIVS
# define PR_SET_NO_NEW_PRIVS 38
#endif

/* Credentials of the --target process, read before entering its namespaces. */
struct target_creds {
	uid_t ruid, euid, suid;
	gid_t rgid, egid, sgid;
	int ngroups;
	gid_t *groups;
	uint64_t ambient;
	uint64_t bounding;
	int have_bounding;
	int no_new_privs;
};

/*
 * Read uid, gid, supplementary groups, ambient caps and no_new_privs of a
 * process from /proc/PID/status. Dies if the uid, gid or groups are missing,
 * so that we never end up entering with our own credentials by mistake.
 */
static void read_target_creds(struct target_creds *tc, pid_t pid)
{
	char path[sizeof("/proc/%u/status") + sizeof(int)*3];
	char *line;
	FILE *fp;
	unsigned have = 0;

	memset(tc, 0, sizeof(*tc));
	snprintf(path, sizeof(path), "/proc/%u/status", (unsigned)pid);
	fp = xfopen_for_read(path);
	while ((line = xmalloc_fgets(fp)) != NULL) {
		unsigned long a, b, c;
		unsigned long long amb;
		int n;

		if (sscanf(line, "Uid: %lu %lu %lu", &a, &b, &c) == 3) {
			tc->ruid = a; tc->euid = b; tc->suid = c;
			have |= 1;
		} else if (sscanf(line, "Gid: %lu %lu %lu", &a, &b, &c) == 3) {
			tc->rgid = a; tc->egid = b; tc->sgid = c;
			have |= 2;
		} else if (is_prefixed_with(line, "Groups:")) {
			char *p = line + sizeof("Groups:") - 1;
			char *end;

			free(tc->groups);
			tc->groups = NULL;
			tc->ngroups = 0;
			for (;;) {
				unsigned long g = strtoul(p, &end, 10);
				if (end == p)
					break;
				tc->groups = xrealloc_vector(tc->groups, 4, tc->ngroups);
				tc->groups[tc->ngroups++] = g;
				p = end;
			}
			have |= 4;
		} else if (sscanf(line, "CapAmb: %llx", &amb) == 1) {
			tc->ambient = amb;
		} else if (sscanf(line, "CapBnd: %llx", &amb) == 1) {
			tc->bounding = amb;
			tc->have_bounding = 1;
		} else if (sscanf(line, "NoNewPrivs: %d", &n) == 1) {
			tc->no_new_privs = n;
		}
		free(line);
	}
	fclose(fp);
	if (have != 7)
		bb_error_msg_and_die("can't read uid, gid and groups of pid %u",
				(unsigned)pid);
}

/*
 * Give the current process the credentials of the target, so that the
 * entered shell runs exactly as the target's first process. Any failure is
 * fatal: we must never go on running with more privileges than the target.
 */
static void apply_target_creds(struct target_creds *tc, struct caps *capst,
		int set_uid, int uid, int set_gid, int gid)
{
	int cap;

	/*
	 * Bounding set: drop what the target does not have. Without CapBnd
	 * in the status file, fall back to its effective, permitted and
	 * inheritable caps.
	 */
	for (cap = 0; prctl(PR_CAPBSET_READ, cap) >= 0; cap++) {
		int keep;

		if (prctl(PR_CAPBSET_READ, cap) == 0)
			continue;
		if (tc->have_bounding)
			keep = cap < 64 && (tc->bounding & (1ULL << cap));
		else
			keep = (capst->data[CAP_TO_INDEX(cap)].effective
				| capst->data[CAP_TO_INDEX(cap)].permitted
				| capst->data[CAP_TO_INDEX(cap)].inheritable)
				& CAP_TO_MASK(cap);
		if (keep)
			continue;
		if (prctl(PR_CAPBSET_DROP, cap))
			bb_simple_perror_msg_and_die("droppriv");
	}

	/* Explicit -S/-G win over the target's ids */
	if (set_gid)
		tc->rgid = tc->egid = tc->sgid = gid;
	if (set_uid)
		tc->ruid = tc->euid = tc->suid = uid;

	/* Groups and gids first: they need CAP_SETGID, lost with the uid */
	if (setgroups(tc->ngroups, tc->groups) < 0)
		bb_simple_perror_msg_and_die("setgroups");
	if (setresgid(tc->rgid, tc->egid, tc->sgid) < 0)
		bb_simple_perror_msg_and_die("setresgid");

	/* Keep the permitted set across the switch away from uid 0 */
	if (prctl(PR_SET_KEEPCAPS, 1) < 0)
		bb_simple_perror_msg_and_die("keepcaps");
	if (setresuid(tc->ruid, tc->euid, tc->suid) < 0)
		bb_simple_perror_msg_and_die("setresuid");

	/* Effective, permitted and inheritable sets of the target */
	capst->header.pid = 0;
	if (capset(&capst->header, capst->data))
		bb_simple_perror_msg_and_die("capset");
	if (prctl(PR_SET_KEEPCAPS, 0) < 0)
		bb_simple_perror_msg_and_die("keepcaps");

	/* Ambient set: it was cleared by the uid switch, raise the target's */
	if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) < 0)
		bb_simple_perror_msg_and_die("ambient caps");
	for (cap = 0; cap < 64; cap++) {
		if (!(tc->ambient & (1ULL << cap)))
			continue;
		if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0) < 0)
			bb_simple_perror_msg_and_die("ambient caps");
	}

	if (tc->no_new_privs && prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
		bb_simple_perror_msg_and_die("no_new_privs");
}

struct namespace_descr {
	int flag;		/* value passed to setns() */
	char ns_nsfile8[10];	/* "ns/" + namespace file in process' procfs entry */
};

struct namespace_ctx {
	char *path;		/* optional path to a custom ns file */
	int fd;			/* opened namespace file descriptor */
};

enum {
	OPT_user	= 1 << 0,
	OPT_cgroup	= 1 << 1,
	OPT_ipc		= 1 << 2,
	OPT_uts		= 1 << 3,
	OPT_network	= 1 << 4,
	OPT_pid		= 1 << 5,
	OPT_mount	= 1 << 6,
	OPT_target	= 1 << 7,
	OPT_setuid	= 1 << 8,
	OPT_setgid	= 1 << 9,
	OPT_root	= 1 << 10,
	OPT_wd		= 1 << 11,
	OPT_nofork	= 1 << 12,
	OPT_cap 	= 1 << 13,
	OPT_prescred	= (1 << 14) * ENABLE_LONG_OPTS,
};
enum {
	NS_USR_POS = 0,
	NS_CGROUP_POS,
	NS_IPC_POS,
	NS_UTS_POS,
	NS_NET_POS,
	NS_PID_POS,
	NS_MNT_POS,
	NS_COUNT,
};
/*
 * The order is significant in nsenter.
 * The user namespace comes first, so that it is entered first.
 * This gives an unprivileged user the potential to enter other namespaces.
 */
static const struct namespace_descr ns_list[] ALIGN_INT = {
	{ CLONE_NEWUSER, "ns/user", },
	{ CLONE_NEWCGROUP,   "ns/cgroup",  },
	{ CLONE_NEWIPC,  "ns/ipc",  },
	{ CLONE_NEWUTS,  "ns/uts",  },
	{ CLONE_NEWNET,  "ns/net",  },
	{ CLONE_NEWPID,  "ns/pid",  },
	{ CLONE_NEWNS,   "ns/mnt",  },
};
/*
 * Upstream nsenter doesn't support the short option for --preserve-credentials
 * "+": stop on first non-option
 */
static const char opt_str[] ALIGN1 = "+""U::C::i::u::n::p::m::""t:+S:+G:+r::w::F::c";

#if ENABLE_LONG_OPTS
static const char nsenter_longopts[] ALIGN1 =
	"user\0"			Optional_argument	"U"
	"cgroup\0"			Optional_argument	"C"
	"ipc\0"				Optional_argument	"i"
	"uts\0"				Optional_argument	"u"
	"net\0"				Optional_argument	"n"
	"pid\0"				Optional_argument	"p"
	"mount\0"			Optional_argument	"m"
	"target\0"			Required_argument	"t"
	"setuid\0"			Required_argument	"S"
	"setgid\0"			Required_argument	"G"
	"root\0"			Optional_argument	"r"
	"wd\0"				Optional_argument	"w"
	"no-fork\0"			No_argument		"F"
	"caps\0"			No_argument		"c"
	"preserve-credentials\0"	No_argument		"\xff"
	;
#endif

/*
 * Open a file and return the new descriptor. If a full path is provided in
 * fs_path, then the file to which it points is opened. Otherwise (fd_path is
 * NULL) the routine builds a path to a procfs file using the following
 * template: '/proc/<target_pid>/<target_file>'.
 */
static int open_by_path_or_target(const char *path,
				  pid_t target_pid, const char *target_file)
{
	char proc_path_buf[sizeof("/proc/%u/1234567890") + sizeof(int)*3];

	if (!path) {
		if (target_pid == 0) {
			/* Example:
			 * "nsenter -p PROG" - neither -pFILE nor -tPID given.
			 */
			bb_show_usage();
		}
		snprintf(proc_path_buf, sizeof(proc_path_buf),
			 "/proc/%u/%s", (unsigned)target_pid, target_file);
		path = proc_path_buf;
	}

	return xopen(path, O_RDONLY);
}

int nsenter_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int nsenter_main(int argc UNUSED_PARAM, char **argv)
{
	int i;
	unsigned int opts;
	const char *root_dir_str = NULL;
	const char *wd_str = NULL;
	struct namespace_ctx ns_ctx_list[NS_COUNT];
	int setgroups_failed;
	int root_fd, wd_fd;
	int target_pid = 0;
	int uid = 0;
	int gid = 0;
	struct caps capst;
	struct target_creds tcreds;
	unsigned explicit_ids = 0;

	memset(ns_ctx_list, 0, sizeof(ns_ctx_list));

	opts = getopt32long(argv, opt_str, nsenter_longopts,
			&ns_ctx_list[NS_USR_POS].path,
			&ns_ctx_list[NS_CGROUP_POS].path,
			&ns_ctx_list[NS_IPC_POS].path,
			&ns_ctx_list[NS_UTS_POS].path,
			&ns_ctx_list[NS_NET_POS].path,
			&ns_ctx_list[NS_PID_POS].path,
			&ns_ctx_list[NS_MNT_POS].path,
			&target_pid, &uid, &gid,
			&root_dir_str, &wd_str
	);
	argv += optind;

	root_fd = wd_fd = -1;
	if (opts & OPT_root)
		root_fd = open_by_path_or_target(root_dir_str,
						 target_pid, "root");
	if (opts & OPT_wd)
		wd_fd = open_by_path_or_target(wd_str, target_pid, "cwd");

	for (i = 0; i < NS_COUNT; i++) {
		const struct namespace_descr *ns = &ns_list[i];
		struct namespace_ctx *ns_ctx = &ns_ctx_list[i];

		ns_ctx->fd = -1;
		if (opts & (1 << i))
			ns_ctx->fd = open_by_path_or_target(ns_ctx->path,
					target_pid, ns->ns_nsfile8);
	}

	/*
	 * Lets gather caps and credentials from target pid before switching NS
	 * if --caps is used
	 */
	if ((opts & OPT_cap) && (opts & OPT_target)) {
		getcaps(&capst);

		capst.header.pid = target_pid;
		if (capget(&capst.header, capst.data))
			bb_simple_perror_msg_and_die("capget");
		read_target_creds(&tcreds, target_pid);
		/* Only ids asked for on the command line override the target's */
		explicit_ids = opts & (OPT_setuid | OPT_setgid);
	}


	/*
	 * Entering the user namespace without --preserve-credentials implies
	 * --setuid & --setgid and clearing root's groups.
	 */
	setgroups_failed = 0;
	if ((opts & OPT_user) && !(opts & OPT_prescred)) {
		opts |= (OPT_setuid | OPT_setgid);
		/*
		 * We call setgroups() before and after setns() and only
		 * bail-out if it fails twice.
		 */
		setgroups_failed = (setgroups(0, NULL) < 0);
	}

	for (i = 0; i < NS_COUNT; i++) {
		const struct namespace_descr *ns = &ns_list[i];
		struct namespace_ctx *ns_ctx = &ns_ctx_list[i];

		if (ns_ctx->fd < 0)
			continue;
		if (setns(ns_ctx->fd, ns->flag)) {
			bb_perror_msg_and_die(
				"setns(): can't reassociate to namespace '%s'",
				ns->ns_nsfile8 + 3 /* skip over "ns/" */
			);
		}
		close(ns_ctx->fd); /* should close fds, to not confuse exec'ed PROG */
		/*ns_ctx->fd = -1;*/
	}

	if (root_fd >= 0) {
		if (wd_fd < 0) {
			/*
			 * Save the current working directory if we're not
			 * changing it.
			 */
			wd_fd = xopen(".", O_RDONLY);
		}
		xfchdir(root_fd);
		xchroot(".");
		close(root_fd);
		/*root_fd = -1;*/
	}

	if (wd_fd >= 0) {
		xfchdir(wd_fd);
		close(wd_fd);
		/*wd_fd = -1;*/
	}

	/*
	 * Entering the pid namespace implies forking unless it's been
	 * explicitly requested by the user not to.
	 */
	if (!(opts & OPT_nofork) && (opts & OPT_pid)) {
		pid_t pid = xvfork();
		if (pid > 0) {
			/* Parent */
			int exit_status = wait_for_exitstatus(pid);
			if (WIFSIGNALED(exit_status))
				kill_myself_with_sig(WTERMSIG(exit_status));
			return WEXITSTATUS(exit_status);
		}
		/* Child continues */
	}

	/*
	 * Entering the namespace with the credentials of the target: ids,
	 * groups and caps
	 */
	if ((opts & OPT_cap) && (opts & OPT_target)) {
		apply_target_creds(&tcreds, &capst,
				explicit_ids & OPT_setuid, uid,
				explicit_ids & OPT_setgid, gid);
		/* Done: don't let the generic -S/-G code below touch them */
		opts &= ~(OPT_setuid | OPT_setgid);
	}

	if (opts & OPT_setgid) {
		if (setgroups(0, NULL) < 0 && setgroups_failed)
			bb_simple_perror_msg_and_die("setgroups");
		xsetgid(gid);
	}
	if (opts & OPT_setuid)
		xsetuid(uid);

	exec_prog_or_SHELL(argv);
}
