/*
 * libmavis_tacinfo_cache.c
 * Caches MAVIS-TACACS+ authentication results to disk for later authorizations.
 * (C)2002-2024 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 * 
 * $Id$
 *
 */

#define MAVIS_name "tacinfo_cache"

#include "misc/sysconf.h"

#include <stdio.h>
#include <ctype.h>
#include <stdlib.h>
#include <stdint.h>
#include <sysexits.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <dlfcn.h>
#include <sys/time.h>
#include <unistd.h>

#include "misc/io.h"
#include "debug.h"
#include "log.h"
#include "misc/strops.h"
#include "misc/tohex.h"
#include "misc/mymd5.h"
#include "misc/rb.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

#define MAVIS_CTX_PRIVATE		\
		char *hashdir;		\
		char *hashfile;		\
		char *hashfile_tmp;	\
		off_t hashfile_offset;	\
		rb_tree_t *pending;	\
		struct pending *pending_first;	\
		struct pending *pending_last;	\
		u_int pending_count;	\
		int device_cache_timeout;	\
		int dacl_cache_timeout;	\
		int mab_cache_timeout;	\
		uid_t uid;		\
		gid_t gid;		\
		uid_t euid;		\
		gid_t egid;		\
		uint64_t hashbits;

#include "mavis.h"

// the request of an app_ctx that went down the chain, with its file name; an app_ctx has one request at a time
// the attributes that make an answer the answer of this request; tac_plus-ng refuses an answer that differs in them
static const int identity[] = { AV_A_TYPE, AV_A_USER, AV_A_TACTYPE, AV_A_TIMESTAMP, AV_A_SERIAL };
#define IDENTITY_COUNT (sizeof(identity) / sizeof(identity[0]))

struct pending {
    uintptr_t app_ctx;		// an integer: the app_ctx can be gone
    char *identity[IDENTITY_COUNT];
    char hash[33];
    struct pending *prev;
    struct pending *next;
};

// answers that never reach mavis_recv_out() (NOTFOUND, a timeout, "skip" in "script interim") leave entries
#define PENDING_MAX 16384

static int pending_cmp(const void *a, const void *b)
{
    uintptr_t x = ((struct pending *) a)->app_ctx, y = ((struct pending *) b)->app_ctx;
    return (x > y) - (x < y);
}

static void pending_free(void *payload)
{
    struct pending *p = payload;
    for (size_t i = 0; i < IDENTITY_COUNT; i++)
	free(p->identity[i]);
    free(p);
}

static void pending_remove(mavis_ctx *mcx, struct pending *p)
{
    if (p->prev)
	p->prev->next = p->next;
    else
	mcx->pending_first = p->next;
    if (p->next)
	p->next->prev = p->prev;
    else
	mcx->pending_last = p->prev;
    mcx->pending_count--;
    RB_search_and_delete(mcx->pending, p);
}

static struct pending *pending_lookup(mavis_ctx *mcx, void *app_ctx)
{
    struct pending key = {.app_ctx = (uintptr_t) app_ctx };
    return RB_lookup(mcx->pending, &key);
}

static void pending_add(mavis_ctx *mcx, av_ctx *ac, char *hash)
{
    if (mcx->pending_count >= PENDING_MAX)
	pending_remove(mcx, mcx->pending_first);
    struct pending *p = Xcalloc(1, sizeof(struct pending));
    p->app_ctx = (uintptr_t) ac->app_ctx;
    for (size_t i = 0; i < IDENTITY_COUNT; i++)
	if (av_get(ac, identity[i]))
	    p->identity[i] = Xstrdup(av_get(ac, identity[i]));
    memcpy(p->hash, hash, 32);
    p->prev = mcx->pending_last;
    if (mcx->pending_last)
	mcx->pending_last->next = p;
    else
	mcx->pending_first = p;
    mcx->pending_last = p;
    mcx->pending_count++;
    RB_insert(mcx->pending, p);
}

enum pending_match { PENDING_NONE, PENDING_OTHER, PENDING_SAME };

// the file name of the request of this app_ctx, into hash; PENDING_OTHER if the answer differs in its identity
static enum pending_match pending_take(mavis_ctx *mcx, av_ctx *ac, char *hash)
{
    struct pending *p = pending_lookup(mcx, ac->app_ctx);
    if (!p)
	return PENDING_NONE;
    enum pending_match match = PENDING_SAME;
    for (size_t i = 0; i < IDENTITY_COUNT; i++) {
	char *a = av_get(ac, identity[i]);
	if ((a || p->identity[i]) && (!a || !p->identity[i] || strcmp(a, p->identity[i])))
	    match = PENDING_OTHER;
    }
    memcpy(hash, p->hash, 32);
    pending_remove(mcx, p);
    return match;
}

#define HAVE_mavis_cancel_in
static int mavis_cancel_in(mavis_ctx *mcx, void *app_ctx)
{
    struct pending *p = pending_lookup(mcx, app_ctx);
    if (p)
	pending_remove(mcx, p);
    return MAVIS_DOWN;
}

#define HAVE_mavis_init_in
static int mavis_init_in(mavis_ctx *mcx)
{
    DebugIn(DEBUG_MAVIS);

    mcx->euid = geteuid();
    mcx->egid = getegid();
    if (!mcx->pending)
	mcx->pending = RB_tree_new(pending_cmp, pending_free);
    if (!mcx->pending) {
	logerr("module %s: RB_tree_new", MAVIS_name);
	exit(EX_OSERR);
    }

    if (!mcx->hashdir)
	logmsg("Warning: %s module lacks directory definition", MAVIS_name);
    else {
	int fn;
	pid_t pid;
	struct stat st;
	size_t dirlen = strlen(mcx->hashdir);
	while (dirlen > 1 && mcx->hashdir[dirlen - 1] == '/')
	    dirlen--;
	mcx->hashdir[dirlen] = 0;

	UNUSED_RESULT(setegid(mcx->gid));
	UNUSED_RESULT(seteuid(mcx->uid));

	if (stat(mcx->hashdir, &st))
	    mkdir(mcx->hashdir, 0700);

	if (stat(mcx->hashdir, &st) && (!mkdir(mcx->hashdir, 0700) && errno != EEXIST))
	    UNUSED_RESULT(chown(mcx->hashdir, mcx->uid, mcx->gid));

	if (stat(mcx->hashdir, &st) || !S_ISDIR(st.st_mode))
	    logerr("module %s: directory %s doesn not exist", MAVIS_name, mcx->hashdir);

	mcx->hashfile_tmp = calloc(1, dirlen + 39 + 1 + 2 * sizeof(pid) + 10 /* safety margin in case I've messed up counting characters */ );
	strncpy(mcx->hashfile_tmp, mcx->hashdir, dirlen);
	mcx->hashfile_tmp[dirlen++] = '/';
	pid = getpid();
	mcx->hashfile_tmp[dirlen + 35] = '-';
	tohex((u_char *) & pid, sizeof(pid), mcx->hashfile_tmp + dirlen + 36);
	memcpy(mcx->hashfile_tmp + dirlen, mcx->hashfile_tmp + dirlen + 36, 8);
	fn = open(mcx->hashfile_tmp, O_CREAT | O_WRONLY, 0600);
	if (fn > -1) {
	    close(fn);
	    unlink(mcx->hashfile_tmp);
	} else {
	    logerr("module %s: can't write to directory %s", MAVIS_name, mcx->hashdir);
	    free(mcx->hashdir);
	    mcx->hashdir = NULL;
	    free(mcx->hashfile_tmp);
	    mcx->hashfile_tmp = NULL;
	    DebugOut(DEBUG_MAVIS);
	    return MAVIS_INIT_ERR;
	}

	UNUSED_RESULT(setegid(mcx->egid));
	UNUSED_RESULT(seteuid(mcx->euid));
	mcx->hashfile_tmp[dirlen + 2] = '/';
	mcx->hashfile = calloc(1, dirlen + 39 + 10 /* safety margin, see above */ );
	memcpy(mcx->hashfile, mcx->hashfile_tmp, dirlen + 3);
	mcx->hashfile_offset = dirlen;
    }

    DebugOut(DEBUG_MAVIS);
    return MAVIS_INIT_OK;
}

#define HAVE_mavis_parse_in
static int mavis_parse_in(mavis_ctx *mcx, struct sym *sym)
{
    DebugIn(DEBUG_MAVIS);
    mcx->device_cache_timeout = 60;
    mcx->dacl_cache_timeout = 60;
    mcx->mab_cache_timeout = 60;
    mcx->hashbits =
	(1ULL << AV_A_USER) | (1ULL << AV_A_IPADDR) | (1ULL << AV_A_REALM) | (1ULL << AV_A_SERVERIP) | (1ULL << AV_A_CERTSUBJ) | (1ULL << AV_A_CERTDATA);

    while (1) {
	switch (sym->code) {
	case S_script:
	    mavis_script_parse(mcx, NULL, sym);
	    continue;
	case S_userid:
	    parse_userid(sym, &mcx->uid, &mcx->gid);
	    continue;
	case S_groupid:
	    parse_groupid(sym, &mcx->gid);
	    continue;
	case S_directory:
	    sym_get(sym);
	    parse(sym, S_equal);
	    strset(&mcx->hashdir, sym->buf);
	    sym_get(sym);
	    continue;
	case S_device:
	    sym_get(sym);
	    parse(sym, S_cache);
	    parse(sym, S_timeout);
	    parse(sym, S_equal);
	    mcx->device_cache_timeout = parse_int(sym);
	    continue;
	case S_dacl:
	    sym_get(sym);
	    parse(sym, S_cache);
	    parse(sym, S_timeout);
	    parse(sym, S_equal);
	    mcx->dacl_cache_timeout = parse_int(sym);
	    continue;
	case S_endpoint:
	    sym_get(sym);
	    parse(sym, S_cache);
	    parse(sym, S_timeout);
	    parse(sym, S_equal);
	    mcx->mab_cache_timeout = parse_int(sym);
	    continue;
	case S_hash:
	    sym_get(sym);
	    parse(sym, S_equal);
	    mcx->hashbits = 0;
	    do {
		int i = av_attr_token_to_i(sym);
		if (i < 0)
		    parse_error(sym, "%s is not a recognized MAVIS attribute", sym->buf);
		sym_get(sym);
		mcx->hashbits |= (1ULL << i);
	    } while (parse_comma(sym));
	    continue;
	case S_eof:
	case S_closebra:
	    DebugOut(DEBUG_MAVIS);
	    return MAVIS_CONF_OK;
	case S_action:
	    mavis_module_parse_action(mcx, sym);
	    continue;
	default:
	    parse_error_expect(sym, S_script, S_userid, S_groupid, S_directory, S_action, S_closebra, S_dacl, S_endpoint, S_unknown);
	}
    }
    DebugOut(DEBUG_MAVIS);
}

#define HAVE_mavis_drop_in
static void mavis_drop_in(mavis_ctx *mcx)
{
    Xfree(&mcx->hashdir);
    Xfree(&mcx->hashfile);
    Xfree(&mcx->hashfile_tmp);
    if (mcx->pending)
	RB_tree_delete(mcx->pending);
    mcx->pending = NULL;
    mcx->pending_first = mcx->pending_last = NULL;
    mcx->pending_count = 0;
}

static void get_hash(mavis_ctx *mcx, av_ctx *ac, char *buf)
{
    u_char u[16];
    myMD5_CTX m;
    DebugIn(DEBUG_MAVIS);
    myMD5Init(&m);
    // the NUL is part of the salt; no C string key field of an older version gives this MD5 input
    static const char salt[] = "tacinfo_cache 2";
    myMD5Update(&m, (u_char *) salt, sizeof(salt));
    uint64_t hashbits = mcx->hashbits;
    for (int i = 0; i < AV_A_ARRAYSIZE; i++) {
	char *t;
	if ((hashbits & 1) && (t = av_get(ac, i))) {
	    myMD5Update(&m, (u_char *) t, strlen(t));
	    myMD5Update(&m, (u_char *) " ", 1);
	}
	hashbits >>= 1;
    }
    char *tactype = av_get(ac, AV_A_TACTYPE);
    if (tactype && !strcmp(tactype, AV_V_TACTYPE_MAB))
	myMD5Update(&m, AV_V_TACTYPE_MAB, sizeof(AV_V_TACTYPE_MAB) - 1);
    myMD5Final(u, &m);
    tohex(u, 16, buf);
    DebugOut(DEBUG_MAVIS);
}

static int keep[] = { AV_A_TACPROFILE, AV_A_TACCLIENT, AV_A_TACMEMBER, AV_A_UID, AV_A_GID, AV_A_GIDS,
    AV_A_HOME, AV_A_ROOT, AV_A_SHELL, AV_A_PATH, AV_A_DN, AV_A_MEMBEROF, AV_A_IDENTITY_SOURCE,
    AV_A_SSHKEYHASH, AV_A_SSHKEY, AV_A_SSHKEYID, -1
};

// the attributes of a cache file
static void keep_set(fd_set *set)
{
    FD_ZERO(set);
    for (int i = 0; keep[i] > -1; i++)
	FD_SET(keep[i], set);
}

// the last line of a complete cache file
#define CACHE_END "end\n"

// a cache file is "<attribute> <value>" lines of keep_set() attributes and CACHE_END; anything else is a miss
static av_ctx *read_entry(int fn, off_t size)
{
    size_t end_len = sizeof(CACHE_END) - 1;
    if (size < (off_t) end_len)
	return NULL;
    char *c = Xcalloc(1, (size_t) size + 1);
    if (Read(fn, c, (size_t) size) != size || memchr(c, 0, (size_t) size)
	|| memcmp(c + size - end_len, CACHE_END, end_len) || (size > (off_t) end_len && c[size - end_len - 1] != '\n')) {
	free(c);
	return NULL;
    }
    c[size - end_len] = 0;
    fd_set set;
    keep_set(&set);
    for (char *l = c; *l; l = strchr(l, '\n') + 1) {
	char *v = l;
	long attr = isdigit((u_char) * l) ? strtol(l, &v, 10) : -1;
	if (attr < 0 || attr >= AV_A_ARRAYSIZE || !FD_ISSET(attr, &set) || *v != ' ') {
	    free(c);
	    return NULL;
	}
    }
    av_ctx *a = av_new(NULL, NULL);
    av_char_to_array(a, c, NULL);
    free(c);
    return a;
}

#define HAVE_mavis_send_in
static int mavis_send_in(mavis_ctx *mcx, av_ctx **ac)
{
    int fn;

    DebugIn(DEBUG_MAVIS);
    // the earlier request of this app_ctx has ended
    struct pending *p = pending_lookup(mcx, (*ac)->app_ctx);
    if (p)
	pending_remove(mcx, p);
    if (!mcx->hashfile)
	return MAVIS_DOWN;
    char *t = av_get(*ac, AV_A_TYPE);
    if (!t || strcmp(t, AV_V_TYPE_TACPLUS))
	return MAVIS_DOWN;
    t = av_get(*ac, AV_A_TACTYPE);
    if (!t || (strcmp(t, AV_V_TACTYPE_AUTH) && strcmp(t, AV_V_TACTYPE_INFO) && strcmp(t, AV_V_TACTYPE_HOST) && strcmp(t, AV_V_TACTYPE_DACL) && strcmp(t, AV_V_TACTYPE_MAB)))
	return MAVIS_DOWN;

    get_hash(mcx, *ac, mcx->hashfile + mcx->hashfile_offset + 3);
    if (!strcmp(t, AV_V_TACTYPE_AUTH)) {
	// AUTH reads no file, but mavis_recv_out() writes its answer
	pending_add(mcx, *ac, mcx->hashfile + mcx->hashfile_offset + 3);
	DebugOut(DEBUG_MAVIS);
	return MAVIS_DOWN;
    }
    mcx->hashfile[mcx->hashfile_offset] = mcx->hashfile[mcx->hashfile_offset + 3];
    mcx->hashfile[mcx->hashfile_offset + 1] = mcx->hashfile[mcx->hashfile_offset + 4];
    UNUSED_RESULT(setegid(mcx->gid));
    UNUSED_RESULT(seteuid(mcx->uid));
    fn = open(mcx->hashfile, O_RDONLY);
    UNUSED_RESULT(seteuid(mcx->euid));
    UNUSED_RESULT(setegid(mcx->egid));
    if (fn > -1) {
	struct stat st = { 0 };
	av_ctx *a = NULL;
	if (!fstat(fn, &st)
	    && !(!strcmp(t, AV_V_TACTYPE_HOST) && (st.st_mtime + mcx->device_cache_timeout < io_now.tv_sec))
	    && !(!strcmp(t, AV_V_TACTYPE_DACL) && (st.st_mtime + mcx->dacl_cache_timeout < io_now.tv_sec))
	    && !(!strcmp(t, AV_V_TACTYPE_MAB) && (st.st_mtime + mcx->mab_cache_timeout < io_now.tv_sec)))
	    a = read_entry(fn, st.st_size);
	close(fn);
	if (!a) {
	    pending_add(mcx, *ac, mcx->hashfile + mcx->hashfile_offset + 3);
	    DebugOut(DEBUG_MAVIS);
	    return MAVIS_DOWN;
	}
	for (int i = 0; keep[i] > -1; i++)
	    av_set(*ac, keep[i], av_get(a, keep[i]));
	av_free(a);
	av_set(*ac, AV_A_RESULT, AV_V_RESULT_OK);
	// a hit has no entry: mavis_recv_out() does not write it again
	DebugOut(DEBUG_MAVIS);
	return MAVIS_FINAL;
    }

    pending_add(mcx, *ac, mcx->hashfile + mcx->hashfile_offset + 3);
    DebugOut(DEBUG_MAVIS);
    return MAVIS_DOWN;
}

#define HAVE_mavis_recv_out
static int mavis_recv_out(mavis_ctx *mcx, av_ctx **ac)
{
    if (!mcx->hashdir)
	return MAVIS_DOWN;

    DebugIn(DEBUG_MAVIS);

    // the file name comes from the request: the answer can lack or change a hash attribute, but not its app_ctx
    // after NOTFOUND or ERROR the request can go on to the next module: keep its entry for that answer
    char *t = av_get(*ac, AV_A_RESULT);
    if (!t || strcmp(t, AV_V_RESULT_OK))
	return MAVIS_DOWN;
    // the entry stands for a TACPLUS request of a type that the module caches
    enum pending_match match = pending_take(mcx, *ac, mcx->hashfile + mcx->hashfile_offset + 3);
    if (match == PENDING_NONE)
	return MAVIS_DOWN;

    mcx->hashfile[mcx->hashfile_offset] = mcx->hashfile[mcx->hashfile_offset + 3];
    mcx->hashfile[mcx->hashfile_offset + 1] = mcx->hashfile[mcx->hashfile_offset + 4];
    mcx->hashfile_tmp[mcx->hashfile_offset] = mcx->hashfile[mcx->hashfile_offset + 3];
    mcx->hashfile_tmp[mcx->hashfile_offset + 1] = mcx->hashfile[mcx->hashfile_offset + 4];
    memcpy(mcx->hashfile_tmp + mcx->hashfile_offset + 3, mcx->hashfile + mcx->hashfile_offset + 3, 32);
    mcx->hashfile_tmp[mcx->hashfile_offset + 3] = 0;

    UNUSED_RESULT(setegid(mcx->gid));
    UNUSED_RESULT(seteuid(mcx->uid));

    // a removal only costs a backend request, so it does not need the identity of the request
    if (av_get(*ac, AV_A_PASSWORD_MUSTCHANGE) || match == PENDING_OTHER) {
	// the next INFO asks the backend
	if (unlink(mcx->hashfile) && errno != ENOENT)
	    logerr("module %s: can't remove %s", MAVIS_name, mcx->hashfile);
    } else if (match == PENDING_SAME) {
	mkdir(mcx->hashfile_tmp, 0700);
	mcx->hashfile_tmp[mcx->hashfile_offset + 3] = '/';

	int fn = open(mcx->hashfile_tmp, O_CREAT | O_WRONLY | O_TRUNC, 0600);
	if (fn > -1) {
	    // av_array_to_char() writes a LF of a value as CR, av_char_to_array() reads it back as LF
	    fd_set set;
	    keep_set(&set);
	    size_t len = av_array_to_char_len(*ac) + sizeof(CACHE_END);
	    char *buf = Xcalloc(1, len);
	    int l = av_array_to_char(*ac, buf, len, &set);
	    int res = (l < 0);
	    if (!res) {
		memcpy(buf + l, CACHE_END, sizeof(CACHE_END) - 1);
		l += sizeof(CACHE_END) - 1;
		res = (l != Write(fn, buf, (size_t) l));
	    }
	    free(buf);
	    res |= (-1 == close(fn));
	    if (res)
		unlink(mcx->hashfile_tmp);
	    else
		rename(mcx->hashfile_tmp, mcx->hashfile);
	}
    }

    UNUSED_RESULT(seteuid(mcx->euid));
    UNUSED_RESULT(setegid(mcx->egid));

    DebugOut(DEBUG_MAVIS);
    return MAVIS_DOWN;
}

#include "mavis_glue.c"
