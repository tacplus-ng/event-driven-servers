/*
 * libmavis_external-mt.c
 *
 * Backend module for multi-threaded backend scripts.
 * (C)2001-2023 by Marc Huber <Marc.Huber@web.de>
 * All rights reserved.
 * 
 * $Id$
 */

#define MAVIS_name "external-mt"

#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <dlfcn.h>
#include <sys/time.h>
#include <unistd.h>
#include <pwd.h>
#include <grp.h>

#include "misc/memops.h"
#include "debug.h"
#include "log.h"
#include "misc/strops.h"
#include "misc/crc32.h"
#include "misc/rb.h"
#include "misc/io.h"
#include "misc/io_sched.h"
#include "misc/io_child.h"
#include "misc/sig_segv.h"
#include "misc/ostype.h"

static const char rcsid[] __attribute__((used)) = "$Id$";

#define REAPMAX 30		/* terminated ctx history table size */
#define REAPINT 30		/* terminated ctx interval (seconds) */

#define MAVIS_CTX_PRIVATE			\
  struct io_context *io_context_local;		\
  struct io_context *io_context_parent;		\
  char *path;					\
  char **argv;					\
  int argc;					\
  int timeout;					\
  struct context *ctx;				\
  struct mavis_stderr *errpipes;		\
  struct mavis_retired *retired;		\
  rb_tree_t *by_serial;				\
  rb_tree_t *by_app_ctx;			\
  int envcount;					\
  char **env;					\
  struct mavis_setenv *setenv;			\
  int reapcur;					\
  time_t reaphist[REAPMAX];

#include "mavis.h"

// b_out holds the bytes of a request and a copy of its serial: no pointer to the query, which can end first
struct iobuf {
    char *buf;
    size_t len;
    size_t off;
    struct iobuf *next;
    char *serial;
    uint32_t serial_crc;
};

struct context {
    mavis_ctx *mcx;
    pid_t pid;
    size_t hdr_len;
    struct mavis_ext_hdr_v1 hdr;
    size_t b_in_want;
    size_t b_in_got;
    struct iobuf *b_in;
    struct iobuf *b_out;
    struct iobuf *b_out_last;
    int fd_in;
    int fd_out;
    struct io_child_struct *child;
    int result;
    unsigned long long counter;
};

static int fork_ctx(mavis_ctx *);

// QUEUED: no child got a byte of the request; SENT: a child got a byte (also before a restart); READY: the result waits for deliver()
enum phase { QUEUED = 0, SENT, READY };

struct query {
    mavis_ctx *mcx;
    av_ctx *ac;
    void *app_ctx;		// the key of by_app_ctx, also when q->ac is the answer
    char *serial;
    uint32_t serial_crc;
    enum phase phase;
    u_int once:1;		// a new child does not get the request again
    int result;
};

static int compare_serial(const void *v1, const void *v2)
{
    if (((struct query *) v1)->serial_crc < ((struct query *) v2)->serial_crc)
	return -1;
    if (((struct query *) v1)->serial_crc > ((struct query *) v2)->serial_crc)
	return +1;
    return strcmp(((struct query *) v1)->serial, ((struct query *) v2)->serial);
}

static int compare_app_ctx(const void *v1, const void *v2)
{
    if (((struct query *) v1)->app_ctx < ((struct query *) v2)->app_ctx)
	return -1;
    if (((struct query *) v1)->app_ctx > ((struct query *) v2)->app_ctx)
	return +1;
    return 0;
}

static void write_to_child(struct context *, int);

#define HAVE_mavis_init_in
static int mavis_init_in(mavis_ctx *mcx)
{
    DebugIn(DEBUG_MAVIS);

    if (!mcx->path)
	logmsg("Warning: %s: module lacks path definition", MAVIS_name);
    else if (!mcx->argv[0]) {
	mcx->argv[0] = Xstrdup(basename(mcx->path));
	mcx->argv[1] = NULL;
    }

    mavis_setenv_init(&mcx->env, mcx->setenv, mcx->envcount);

    if (!mcx->io_context_parent)
	mcx->io_context_local = mcx->io = io_init();
    mcx->by_serial = RB_tree_new(compare_serial, NULL);
    mcx->by_app_ctx = RB_tree_new(compare_app_ctx, NULL);
    fork_ctx(mcx);
    DebugOut(DEBUG_MAVIS);
    return MAVIS_INIT_OK;
}

/*
exec = path argv0 argv1 argv2...
setenv a = b
timeout = n
*/
#define HAVE_mavis_parse_in
static int mavis_parse_in(mavis_ctx *mcx, struct sym *sym)
{
    struct stat st;

    while (1) {
	switch (sym->code) {
	case S_script:
	    mavis_script_parse(mcx, NULL, sym);
	    continue;
	case S_timeout:{
		sym_get(sym);
		parse(sym, S_equal);
		unsigned int line = sym->line;
		mcx->timeout = parse_int(sym);
		if (mcx->timeout < 1) {
		    sym->line = line;
		    parse_error(sym, "timeout must be at least 1 second");
		}
		continue;
	    }
	case S_setenv:
	    mavis_setenv_parse(sym, &mcx->setenv, &mcx->envcount);
	    continue;
	case S_exec:{
		char buf[MAX_INPUT_LINE_LEN];
		sym_get(sym);
		parse(sym, S_equal);
		mcx->argv = calloc(1, sizeof(char *));
		ostypef(sym->buf, buf, sizeof(buf));
#define S "$CONFDIR/"
		if (!strncmp(buf, S, sizeof(S) - 1)) {
		    char *slash = buf + sizeof(S) - 2;
		    size_t confdir_len = strlen(common_data.confdir);
		    size_t slash_len = strlen(slash);
		    size_t total_len = confdir_len + slash_len + 1;
		    if (sizeof(buf) < total_len)
			parse_error(sym, "Path too long.");
		    char buf_tmp[total_len];
		    memcpy(buf_tmp, common_data.confdir, confdir_len);
		    memcpy(buf_tmp + confdir_len, slash, slash_len);
		    buf_tmp[confdir_len + slash_len] = 0;
		    memcpy(buf, buf_tmp, total_len);
		}
#undef S
		if (stat(buf, &st))
		    parse_error(sym, "%s: %s", buf, strerror(errno));
		strset(&mcx->path, buf);
		sym_get(sym);
		while (sym->code == S_string) {
		    mcx->argv = realloc(mcx->argv, (mcx->argc + 2) * sizeof(char *));
		    mcx->argv[mcx->argc] = strdup(sym->buf);
		    mcx->argc++;
		    mcx->argv[mcx->argc] = NULL;
		    sym_get(sym);
		}
		if (!mcx->argv[0]) {
		    mcx->argv = realloc(mcx->argv, 2 * sizeof(char *));
		    mcx->argv[0] = strdup(mcx->path);
		    mcx->argv[1] = NULL;
		}
		continue;
	    }
	case S_eof:
	case S_closebra:
	    if (!mcx->argv)
		parse_error(sym, "Missing \"exec\" declaration.");
	    return MAVIS_CONF_OK;
	case S_action:
	    mavis_module_parse_action(mcx, sym);
	    continue;
	default:
	    parse_error_expect(sym, S_script, S_timeout, S_setenv, S_exec, S_action, S_closebra, S_unknown);
	}
    }
}

// a request or an answer can hold a password: erase it before the free()
static void free_iobuf(struct iobuf *b)
{
    memwipe(b->buf, b->len);
    free(b->serial);
    free(b->buf);
    free(b);
}

// The partial answer and the unwritten requests of a child; the requests stay in by_serial
static void free_iobufs(struct context *ctx)
{
    if (ctx->b_in) {
	free_iobuf(ctx->b_in);
	ctx->b_in = NULL;
    }
    ctx->hdr_len = 0;
    while (ctx->b_out) {
	struct iobuf *next = ctx->b_out->next;
	free_iobuf(ctx->b_out);
	ctx->b_out = next;
    }
    ctx->b_out_last = NULL;
}

static void query_free(struct query *);

#define HAVE_mavis_drop_in
static void mavis_drop_in(mavis_ctx *mcx)
{
    int i;

    // no event loop reads the stderr pipes any more: log what is in them (an exec error) while argv[0] is set
    mavis_stderr_drain(&mcx->errpipes);

    // each query is in by_app_ctx until query_free(); no app_cb
    for (rb_node_t * next, *rbn = RB_first(mcx->by_app_ctx); rbn; rbn = next) {
	next = RB_next(rbn);
	query_free(RB_payload(rbn, struct query *));
    }
    RB_tree_delete(mcx->by_serial);
    RB_tree_delete(mcx->by_app_ctx);

    free(mcx->path);

    for (i = 0; mcx->argv[i]; i++)
	Xfree(&mcx->argv[i]);
    Xfree(&mcx->argv);

    if (mcx->ctx) {
	if (mcx->ctx->fd_in > -1) {
	    io_close(mcx->io, mcx->ctx->fd_in);
	    io_close(mcx->io, mcx->ctx->fd_out);
	}
	// child NULL: child_died() gave the child to the retired list
	if (mcx->ctx->child)
	    io_child_kill(mcx->ctx->child, SIGTERM);
	io_child_release(mcx->ctx->child);

	free_iobufs(mcx->ctx);
	free(mcx->ctx);
	mcx->ctx = NULL;
    }
    mavis_child_retired_end(&mcx->retired);

    if (mcx->env) {
	for (i = 0; i < mcx->envcount; i++)
	    Xfree(&mcx->env[i]);
	Xfree(&mcx->env);
    }
    mavis_setenv_free(mcx->setenv, mcx->envcount);
    mcx->setenv = NULL;


    io_destroy(mcx->io_context_local, NULL);
}

static void write_to_child(struct context *, int);
static void frame_add(struct context *, struct query *);
static int mavis_send_in(mavis_ctx *, av_ctx **);

// removes each frame of q of which no byte went to the child; a partly written frame stays and finishes without q
static int frame_drop_unwritten(struct context *ctx, struct query *q)
{
    int n = 0;
    if (!ctx || ctx->fd_out < 0)
	return 0;
    struct iobuf **o = &ctx->b_out, *prev = NULL;
    while (*o) {
	struct iobuf *f = *o;
	if (!f->off && f->serial_crc == q->serial_crc && !strcmp(f->serial, q->serial)) {
	    *o = f->next;
	    if (ctx->b_out_last == f)
		ctx->b_out_last = prev;
	    free_iobuf(f);
	    n++;
	} else {
	    prev = f;
	    o = &f->next;
	}
    }
    if (n && !ctx->b_out)
	io_clr_o(ctx->mcx->io, ctx->fd_out);
    return n;
}

// the only caller of app_cb, from the scheduler: the app can end the query in app_cb
static void deliver(struct query *q, int cur __attribute__((unused)))
{
    io_sched_drop(q->mcx->io, q);
    ((void (*)(void *)) q->ac->app_cb) (q->app_ctx);
}

// fixes the result; the app gets it from deliver() (mavistest: from mavis_send_in())
static void finish(struct query *q, int result)
{
    mavis_ctx *mcx = q->mcx;
    frame_drop_unwritten(mcx->ctx, q);
    io_sched_drop(mcx->io, q);
    RB_search_and_delete(mcx->by_serial, q);
    q->result = result;
    q->phase = READY;
    if (mcx->io_context_parent)
	io_sched_add(mcx->io, q, (void *) deliver, 0, 0);
}

// the only free of a query; a READY query has no frame and is not in by_serial
static void query_free(struct query *q)
{
    mavis_ctx *mcx = q->mcx;
    if (q->phase != READY) {
	frame_drop_unwritten(mcx->ctx, q);
	RB_search_and_delete(mcx->by_serial, q);
    }
    io_sched_drop(mcx->io, q);
    RB_search_and_delete(mcx->by_app_ctx, q);
    av_free(q->ac);
    free(q);
}

static void child_died(struct context *ctx, int cur __attribute__((unused)))
{
    if (ctx->fd_in > -1) {
	DebugIn(DEBUG_PROC);

	if (ctx->counter < 2) {
	    logmsg("%s: %lu: terminated before finishing first request", ctx->mcx->argv[0], (u_long) ctx->pid);
	    ctx->mcx->reaphist[ctx->mcx->reapcur] = io_now.tv_sec + REAPINT;
	    ctx->mcx->reapcur++;
	    ctx->mcx->reapcur %= REAPMAX;
	} else {
	    logmsg("%s: %lu: terminated after processing %llu requests", ctx->mcx->argv[0], (u_long) ctx->pid, ctx->counter);
	}

	ctx->counter = 0;

	// the child can still run after the end of stdout: mavis_drop_in() ends it
	mavis_child_retire(ctx->child, &ctx->mcx->retired);
	ctx->child = NULL;

	if (ctx->fd_in > -1) {
	    io_close(ctx->mcx->io, ctx->fd_in);
	    ctx->fd_in = -1;
	}
	if (ctx->fd_out > -1) {
	    io_close(ctx->mcx->io, ctx->fd_out);
	    ctx->fd_out = -1;
	}

	// the new child gets all live requests again, from the start of an empty queue
	free_iobufs(ctx);
	int up = !fork_ctx(ctx->mcx);

	// finish() removes only q from by_serial, and no app_cb runs here: next stays valid
	for (rb_node_t * next, *rbn = RB_first(ctx->mcx->by_serial); rbn; rbn = next) {
	    struct query *q = RB_payload(rbn, struct query *);
	    next = RB_next(rbn);
	    if (up && !q->once)
		frame_add(ctx, q);
	    else {
		// no child to answer it (respawn throttled), or a request that goes to no new child: a backend error
		av_set(q->ac, AV_A_RESULT, AV_V_RESULT_ERROR);
		finish(q, MAVIS_FINAL);
	    }
	}

	DebugOut(DEBUG_PROC);
    }
}


// reads the header and then the body of an answer; each can come in parts
static void read_from_child(struct context *ctx, int cur)
{
    ssize_t len = 0;
    DebugIn(DEBUG_MAVIS);

    if (ctx->hdr_len < sizeof(struct mavis_ext_hdr_v1)) {
	len = Read(ctx->fd_in, (char *) &ctx->hdr + ctx->hdr_len, sizeof(struct mavis_ext_hdr_v1) - ctx->hdr_len);
	if (len <= 0)
	    goto no_bytes;
	ctx->hdr_len += len;
	if (ctx->hdr_len != sizeof(struct mavis_ext_hdr_v1)) {
	    DebugOut(DEBUG_MAVIS);
	    return;
	}
	if (ntohl(ctx->hdr.magic) != MAVIS_EXT_MAGIC_V1)	// Ma<version>
	    goto read_error;
    }

    size_t hbl = ntohl(ctx->hdr.body_len);
    if (!ctx->b_in) {
	ctx->b_in = calloc(1, sizeof(struct iobuf));
	ctx->b_in->buf = calloc(1, hbl + 1);
    }
    if (ctx->b_in->len < hbl) {
	len = Read(ctx->fd_in, ctx->b_in->buf + ctx->b_in->len, hbl - ctx->b_in->len);
	if (len <= 0)
	    goto no_bytes;
	ctx->b_in->len += len;
	if (ctx->b_in->len < hbl) {
	    DebugOut(DEBUG_MAVIS);
	    return;
	}
    }
    av_ctx *ac_in = av_new(NULL, NULL);
    // av_char_to_array() skips what is not a whole attribute line: such an answer is the request, refused
    int bad = av_wire_to_array(ac_in, ctx->b_in->buf, hbl);
    if (bad)
	logmsg("%s: %lu: malformed answer", ctx->mcx->argv[0], (u_long) ctx->pid);
    struct query q_tmp;
    q_tmp.serial = av_get(ac_in, AV_A_SERIAL);
    if (!q_tmp.serial) {
	// no request to answer: the child is out of sync, child_died() starts a new one
	av_free(ac_in);
	goto read_error;
    }
    q_tmp.serial_crc = crc32_update(INITCRC32, (u_char *) q_tmp.serial, strlen(q_tmp.serial));
    rb_node_t *rbn = RB_search(ctx->mcx->by_serial, &q_tmp);
    if (!rbn) {
	fprintf(stderr, "Request not found\n");
	av_free(ac_in);
	goto bye;
    }
    struct query *q = RB_payload(rbn, struct query *);
    int result = (int) ntohl(ctx->hdr.result);
    int bad_code = !bad && !mavis_ext_result_valid(result);
    int invalid = !bad && (bad_code || (ctx->mcx->io_context_parent && !mavis_av_valid(ac_in)));
    if (bad) {
	av_copy(ac_in, q->ac);
	av_list_set_malformed(ac_in, AV_A_MEMBEROF, ctx->mcx->identifier);
	q_tmp.serial = av_get(ac_in, AV_A_SERIAL);
    } else if (invalid) {
	// mavis_send_answer() would refuse the answer, or the application would wait: the request gets a backend error
	if (bad_code)
	    logmsg("%s: %lu: invalid result code %d", ctx->mcx->argv[0], (u_long) ctx->pid, result);
	else
	    logmsg("%s: %lu: invalid answer", ctx->mcx->argv[0], (u_long) ctx->pid);
	av_copy(ac_in, q->ac);
	av_set(ac_in, AV_A_RESULT, AV_V_RESULT_ERROR);
	q_tmp.serial = av_get(ac_in, AV_A_SERIAL);
    }
    ac_in->app_ctx = q->ac->app_ctx;
    ac_in->app_cb = q->ac->app_cb;
    // q->serial points into q->ac: out of by_serial first
    RB_delete(ctx->mcx->by_serial, rbn);
    av_free(q->ac);
    q->ac = ac_in;
    q->serial = q_tmp.serial;
    result = (bad || invalid) ? MAVIS_FINAL : result;

    if (result == MAVIS_FINAL) {
	char *r = av_get(ac_in, AV_A_RESULT);
	if (r && (!strcmp(r, AV_V_RESULT_OK) || !strcmp(r, AV_V_RESULT_FAIL)))
	    av_set(ac_in, AV_A_IDENTITY_SOURCE, ctx->mcx->identity_source_name);
    }

    finish(q, result);

  bye:
    ctx->hdr_len = 0;
    free_iobuf(ctx->b_in);
    ctx->b_in = NULL;
    DebugOut(DEBUG_MAVIS);
    return;

  no_bytes:
    // the rest of the answer comes later
    if (len < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
	DebugOut(DEBUG_MAVIS);
	return;
    }
    // the end of stdout: select(2) gives it as readable again and again, so the child ends here
    if (!len) {
	child_died(ctx, cur);
	DebugOut(DEBUG_MAVIS);
	return;
    }

  read_error:
    logmsg("%s: %lu: read error. Terminating ctx.", ctx->mcx->argv[0], (u_long) ctx->pid);
    io_child_kill(ctx->child, SIGTERM);
    child_died(ctx, ctx->fd_in);
    DebugOut(DEBUG_MAVIS);
}

static void write_to_child(struct context *ctx, int cur)
{
    ssize_t len = -1;

    DebugIn(DEBUG_PROC);

    if (ctx->b_out)
	len = Write(ctx->fd_out, ctx->b_out->buf + ctx->b_out->off, ctx->b_out->len - ctx->b_out->off);

    if (len > 0) {
	if (!ctx->b_out->off) {
	    // the first byte makes the query SENT; without a query (it ended), the bytes go on to keep the stream whole
	    struct query q_tmp = {.serial = ctx->b_out->serial,.serial_crc = ctx->b_out->serial_crc };
	    struct query *q = RB_lookup(ctx->mcx->by_serial, &q_tmp);
	    if (q)
		q->phase = SENT;
	}
	ctx->b_out->off += len;
	if (ctx->b_out->len == ctx->b_out->off) {
	    struct iobuf *next = ctx->b_out->next;
	    free_iobuf(ctx->b_out);
	    ctx->b_out = next;
	    if (!ctx->b_out) {
		ctx->b_out_last = NULL;
		io_clr_o(ctx->mcx->io, ctx->fd_out);
	    }
	}
	DebugOut(DEBUG_PROC);
	return;
    }
    child_died(ctx, cur);

    DebugOut(DEBUG_PROC);
}

static int fork_ctx(mavis_ctx *mcx)
{
    int fi[2], fo[2], fe[2];
    pid_t ctxpid;
    struct io_child_struct *child = NULL;

    if (mcx->reaphist[mcx->reapcur] >= io_now.tv_sec) {
	logmsg("%s: %s respawning too fast; throttling for %ld seconds.", MAVIS_name, mcx->path, (u_long) (mcx->reaphist[mcx->reapcur] - io_now.tv_sec));
	return -1;
    }

    Debug((DEBUG_PROC, "forking ctx\n"));

    signal(SIGPIPE, SIG_IGN);

    if (pipe(fi) < 0) {
	logerr("pipe (%s:%d)", __FILE__, __LINE__);
	return -1;
    }
    if (pipe(fo) < 0) {
	logerr("pipe (%s:%d)", __FILE__, __LINE__);
	close(fi[0]);
	close(fi[1]);
	return -1;
    }
    if (pipe(fe) < 0) {
	logerr("pipe (%s:%d)", __FILE__, __LINE__);
	close(fi[0]);
	close(fi[1]);
	close(fo[0]);
	close(fo[1]);
	return -1;
    }
#ifdef DEBUG
    fflush(stderr);
#endif

    // before fork(): the child does not allocate the environment
    char **env = backend_env(mcx->env, common_data.coredumpdir);
    switch ((ctxpid = io_child_fork(&child))) {
    case 0:
	close(fi[1]);
	close(fo[0]);
	close(fe[0]);
	dup2(fi[0], 0);
	dup2(fo[1], 1);
	dup2(fe[1], 2);
	// the back-end gets only 0, 1 and 2, also fds without close-on-exec that the worker inherited
	io_child_closefrom(3);
	child_exec_backend(mcx->path, mcx->argv, env, common_data.coredumpdir);

	// the worker logs each stderr line of the child; syslog() of the worker is not safe here
	dprintf(2, "exec (%s): %s\n", mcx->path, strerror(errno));
	exit(0);
    case -1:
	free(env);
	logerr("fork (%s:%d)", __FILE__, __LINE__);
	close(fi[0]);
	close(fo[0]);
	close(fe[0]);
	close(fi[1]);
	close(fo[1]);
	close(fe[1]);
	return -1;
    }
    free(env);

    close(fi[0]);
    close(fo[1]);
    close(fe[1]);

#ifdef SO_NOSIGPIPE
    {
	int one = 1;
	setsockopt(fi[1], SOL_SOCKET, SO_NOSIGPIPE, (const char *) &one, sizeof(one));
	setsockopt(fo[0], SOL_SOCKET, SO_NOSIGPIPE, (const char *) &one, sizeof(one));
	setsockopt(fe[0], SOL_SOCKET, SO_NOSIGPIPE, (const char *) &one, sizeof(one));
    }
#endif

    fcntl(fi[1], F_SETFD, FD_CLOEXEC);
    fcntl(fo[0], F_SETFD, FD_CLOEXEC);
    fcntl(fe[0], F_SETFD, FD_CLOEXEC);

    fcntl(fi[1], F_SETFL, O_NONBLOCK);
    fcntl(fo[0], F_SETFL, O_NONBLOCK);
    fcntl(fe[0], F_SETFL, O_NONBLOCK);

    if (!mcx->ctx)
	mcx->ctx = Xcalloc(1, sizeof(struct context));
    mcx->ctx->mcx = mcx;
    mcx->ctx->pid = ctxpid;
    mcx->ctx->child = child;
    mcx->ctx->fd_out = fi[1];
    mcx->ctx->fd_in = fo[0];

    io_register(mcx->io, mcx->ctx->fd_out, mcx->ctx);
    io_set_cb_o(mcx->io, mcx->ctx->fd_out, (void *) write_to_child);
    io_clr_cb_i(mcx->io, mcx->ctx->fd_out);
    io_set_cb_h(mcx->io, mcx->ctx->fd_out, (void *) child_died);
    io_set_cb_e(mcx->io, mcx->ctx->fd_out, (void *) child_died);

    io_register(mcx->io, mcx->ctx->fd_in, mcx->ctx);
    io_clr_cb_o(mcx->io, mcx->ctx->fd_in);
    io_set_cb_i(mcx->io, mcx->ctx->fd_in, (void *) read_from_child);
    io_set_cb_h(mcx->io, mcx->ctx->fd_in, (void *) child_died);
    io_set_cb_e(mcx->io, mcx->ctx->fd_in, (void *) child_died);
    io_set_i(mcx->io, mcx->ctx->fd_in);

    mavis_stderr_start(mcx->io, fe[0], ctxpid, mcx->argv[0], &mcx->errpipes);

    return 0;
}

static void frame_add(struct context *ctx, struct query *q)
{
    av_ctx *ac = q->ac;
    size_t len = av_array_to_char_len(ac);
    struct iobuf *o = calloc(1, sizeof(struct iobuf));
    o->buf = calloc(1, len + sizeof(struct mavis_ext_hdr_v1));
    o->serial = Xstrdup(q->serial);
    o->serial_crc = q->serial_crc;

    Debug((DEBUG_PROC, "starting query (%s)\n", av_get(ac, AV_A_SERIAL)));

    o->len = av_array_to_char(ac, o->buf + sizeof(struct mavis_ext_hdr_v1), len, NULL);
    struct mavis_ext_hdr_v1 *hdr = (struct mavis_ext_hdr_v1 *) o->buf;
    hdr->magic = htonl(MAVIS_EXT_MAGIC_V1);
    hdr->body_len = htonl((uint32_t) o->len);
    o->len += sizeof(struct mavis_ext_hdr_v1);
    if (ctx->b_out) {
	ctx->b_out_last->next = o;
	ctx->b_out_last = o;
    } else {
	ctx->b_out = o;
	ctx->b_out_last = o;
	io_set_o(ctx->mcx->io, ctx->fd_out);
    }
}

// the back-end did not answer in time: the request gets MAVIS_TIMEOUT, no child gets an unwritten copy, read_from_child() drops a late answer
static void query_timeout(struct query *q, int cur __attribute__((unused)))
{
    mavis_ctx *mcx = q->mcx;
    logmsg("%s: no answer in %d seconds for serial %s", mcx->argv[0], mcx->timeout, q->serial);
    av_set(q->ac, AV_A_RESULT, AV_V_RESULT_ERROR);
    av_set(q->ac, AV_A_COMMENT, "timed out");
    finish(q, MAVIS_TIMEOUT);
}

#define HAVE_mavis_send_in
static int mavis_send_in(mavis_ctx *mcx, av_ctx **ac)
{
    int res = MAVIS_DEFERRED;
    struct query key = {.serial = av_get(*ac, AV_A_SERIAL),.app_ctx = (*ac)->app_ctx };
    // a query is found by its serial and by its app_ctx: a second live query with the same key is refused, nothing is kept
    if (!key.serial) {
	av_set(*ac, AV_A_RESULT, AV_V_RESULT_ERROR);
	return MAVIS_FINAL;
    }
    key.serial_crc = crc32_update(INITCRC32, (u_char *) key.serial, strlen(key.serial));
    if (RB_lookup(mcx->by_serial, &key) || RB_lookup(mcx->by_app_ctx, &key)) {
	logmsg("%s: request refused: serial %s or its application context is in use", mcx->argv[0], key.serial);
	av_set(*ac, AV_A_RESULT, AV_V_RESULT_ERROR);
	return MAVIS_FINAL;
    }
    // no child since a throttled respawn: start one, or the request is a backend error
    if (!mcx->ctx || mcx->ctx->fd_out < 0) {
	if (fork_ctx(mcx) < 0) {
	    av_set(*ac, AV_A_RESULT, AV_V_RESULT_ERROR);
	    return MAVIS_FINAL;
	}
    }
    struct query *q = Xcalloc(1, sizeof(struct query));
    *q = key;
    q->ac = *ac;
    q->mcx = mcx;
    q->phase = QUEUED;

    RB_insert(mcx->by_serial, q);
    RB_insert(mcx->by_app_ctx, q);
    io_sched_add(mcx->io, q, (void *) query_timeout, mcx->timeout, 0);
    frame_add(mcx->ctx, q);
    *ac = NULL;

    if (!mcx->io_context_parent) {	// mavistest: no event loop and no callback
	while (q->phase != READY) {
	    int ms = io_sched_exec(mcx->io);	// query_timeout() can end the request
	    if (q->phase != READY)
		io_poll(mcx->io, ms);
	}
	*ac = q->ac;
	res = q->result;
	q->ac = NULL;
	query_free(q);
    }
    return res;
}

int Mavis_unqueue(mavis_ctx *mcx, void *app_ctx)
{
    struct query key = {.app_ctx = app_ctx };
    struct query *q = RB_lookup(mcx->by_app_ctx, &key);
    if (q)
	q->once = 1;
    return MAVIS_DOWN;
}

#define HAVE_mavis_cancel_in
static int mavis_cancel_in(mavis_ctx *mcx, void *app_ctx)
{
    struct query key = {.app_ctx = app_ctx };
    struct query *q = RB_lookup(mcx->by_app_ctx, &key);
    if (!q)
	return MAVIS_DOWN;
    // the caller frees app_ctx right after this: the query ends now, in each phase, and a late answer has no request
    query_free(q);
    return MAVIS_FINAL;
}

#define HAVE_mavis_recv_in
#define MAVIS_ANSWERS_LATER	// mavis_glue.c: the answer comes through mavis_recv_in()
static int mavis_recv_in(mavis_ctx *mcx, av_ctx **ac, void *app_ctx)
{
    struct query key = {.app_ctx = app_ctx };
    int res = MAVIS_DOWN;

    DebugIn(DEBUG_MAVIS);

    struct query *q = RB_lookup(mcx->by_app_ctx, &key);
    if (q && q->phase != READY)
	res = MAVIS_IGNORE;	// only deliver() calls app_cb, so the app cannot get here
    else if (q) {
	mcx->last_result = q->result;
	*ac = q->ac;
	q->ac = NULL;
	query_free(q);
	av_set(*ac, AV_A_CURRENT_MODULE, mcx->identifier);
	res = mavis_send_answer(mcx, ac);
	if (res == MAVIS_FINAL)
	    res = MAVIS_FINAL_DEFERRED;
    }

    DebugOut(DEBUG_MAVIS);
    return res;
}

#define HAVE_mavis_new
static void mavis_new(mavis_ctx *mcx)
{
    mcx->timeout = 60;
    mcx->io_context_parent = mcx->io;
}

#include "mavis_glue.c"
