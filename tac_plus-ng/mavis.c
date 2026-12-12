/*
   Copyright (C) 1999-2022 Marc Huber (Marc.Huber@web.de)
   All rights reserved.

   Redistribution and use in source and binary  forms,  with or without
   modification, are permitted provided  that  the following conditions
   are met:

   1. Redistributions of source code  must  retain  the above copyright
      notice, this list of conditions and the following disclaimer.

   2. Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions  and  the following disclaimer in
      the  documentation  and/or  other  materials  provided  with  the
      distribution.

   3. The end-user documentation  included with the redistribution,  if
      any, must include the following acknowledgment:

          This product includes software developed by Marc Huber
	  (Marc.Huber@web.de).

      Alternately,  this  acknowledgment  may  appear  in  the software
      itself, if and wherever such third-party acknowledgments normally
      appear.

   THIS SOFTWARE IS  PROVIDED  ``AS IS''  AND  ANY EXPRESSED OR IMPLIED
   WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
   MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
   IN NO EVENT SHALL  ITS  AUTHOR  BE  LIABLE FOR ANY DIRECT, INDIRECT,
   INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
   BUT NOT LIMITED  TO,  PROCUREMENT OF  SUBSTITUTE  GOODS OR SERVICES;
   LOSS OF USE,  DATA,  OR PROFITS;  OR  BUSINESS INTERRUPTION) HOWEVER
   CAUSED AND ON ANY THEORY OF LIABILITY,  WHETHER IN CONTRACT,  STRICT
   LIABILITY,  OR TORT  (INCLUDING NEGLIGENCE OR OTHERWISE)  ARISING IN
   ANY WAY OUT OF THE  USE  OF  THIS  SOFTWARE,  EVEN IF ADVISED OF THE
   POSSIBILITY OF SUCH DAMAGE.
 */

#include "headers.h"
#include "misc/md5crypt.h"
#include <utime.h>

static const char rcsid[] __attribute__((used)) = "$Id$";

static void mavis_lookup_final(tac_session *, av_ctx *);
static void dump_av_pairs(tac_session * session, av_ctx * avc, char *what);

static void mavis_parse_error(tac_session *session)
{
    session->mavisauth_res = S_deny;
    session->bad_backend_data = 1;
    static struct log_item *li_mavis_parse_error = NULL;
    if (!li_mavis_parse_error)
	li_mavis_parse_error = parse_log_format_inline(session->ctx->host->user_messages[UM_MAVIS_PARSE_ERROR], __FILE__, __LINE__);
    session->user_msg.txt = eval_log_format(session, session->ctx, NULL, li_mavis_parse_error, io_now.tv_sec, &session->user_msg.len);
}

static int profile_lists[] = { AV_A_TACMEMBER, AV_A_SSHKEY, AV_A_SSHKEYHASH, AV_A_SSHKEYID, -1 };

// An answer with a malformed list is a FAIL: no part of it reaches a user, a script or a log format
static int mavis_lists_malformed(tac_session *session, av_ctx *avc)
{
    int a = av_lists_check(avc);
    // the values that go to the profile parser: all of them fit, before the parser takes the first one
    for (int i = 0; a < 0 && profile_lists[i] > -1; i++)
	if (av_get(avc, profile_lists[i]) && parse_user_profile_list_check(av_get(avc, profile_lists[i])))
	    a = profile_lists[i];
    if (a < 0)
	return 0;
    report(session, LOG_ERR, ~0, "user %s: %s from the backend is malformed", session->username.txt, av_char[a].name);
    av_set(avc, AV_A_RESULT, AV_V_RESULT_FAIL);
    mavis_parse_error(session);
    return -1;
}

// the next login of the user asks the backend; the session keeps the user whose profile it can still use
static void mavis_uncache_user(tac_session *session)
{
    tac_user user = {.name = session->username };
    for (tac_realm * r = session->ctx->realm; r; r = r->parent) {
	rb_tree_t *usertable = session->is_callcheck ? r->endpointtable : r->usertable;
	rb_node_t *rbn = usertable ? RB_search(usertable, &user) : NULL;
	tac_user *u = rbn ? RB_payload(rbn, tac_user *) : NULL;
	if (!u || !u->dynamic)
	    continue;
	// lookup_user() takes a MAVIS user from the session realm only
	if (r == session->ctx->realm && !session->user_is_session_specific) {
	    RB_delete_but_keep_data(usertable, rbn);
	    // in no user table now: the release at the session end frees it
	    u->dropped = 1;
	    session->user = u;
	    hold_session_user(session);
	    session->user_is_session_specific = 1;
	} else
	    u->dynamic = 1;
    }
}

static void mavis_switch(tac_session *session, av_ctx *avc, int result)
{
    if (!session->user_is_session_specific)
	session->user = NULL;	/* may be outdated */

    switch (result) {
    case MAVIS_FINAL:
	session->mavis_pending = 0;
	int malformed = mavis_lists_malformed(session, avc);
	mavis_lookup_final(session, avc);
	if (!session->user_msg.txt) {
	    char *comment = av_get(avc, AV_A_USER_RESPONSE);
	    if (comment) {
		size_t len = strlen(comment);
		session->user_msg.txt = mem_alloc(session->mem, len + 2);
		memcpy(session->user_msg.txt, comment, len);
		if (len && session->user_msg.txt[len - 1] != '\n')
		    session->user_msg.txt[len++] = '\n';
		session->user_msg.len = len;
	    }
	}
	av_free_private(avc);
	// as a cached user, a session-specific user of a realm with a cache period keeps the attributes of its answer
	int keep = session->user && session->user->avc && session->user_is_session_specific && session->user->realm->caching_period;
	if (session->user && !malformed && !keep) {
	    if (session->user->avc)
		av_free(session->user->avc);
	    session->user->avc = avc;
	} else
	    av_free(avc);
	session->mavis_data->mavisfn(session);
	break;
    case MAVIS_TIMEOUT:
	report(session, LOG_INFO_MAVIS, ~0, "auth_mavis: giving up (%s)", session->username.txt);
	io_sched_pop(session->ctx->io, session);
	session->mavis_pending = 0;
	// the backend can have changed the password, but did not confirm the change
	if (!strcmp(session->mavis_data->mavistype, AV_V_TACTYPE_CHPW)) {
	    mavis_uncache_user(session);
	    session->mavisauth_res = S_deny;
	}
	av_free(avc);
	session->mavis_data->mavisfn(session);
	break;
    case MAVIS_DEFERRED:
	session->mavis_pending = 1;
    case MAVIS_IGNORE:
	break;
    default:
	session->mavis_pending = 0;
	av_free(avc);
	session->mavis_data->mavisfn(session);
    }
}

static void mavis_callback(void *ctx)
{
    tac_session *session = ctx;
    av_ctx *avc = NULL;
    int rc = mavis_recv(session->mavis_data->mcx, &avc, session);
    mavis_switch(session, avc, rc);
}

void dump_hex_mschap(u_char *data, size_t data_len, char **buf)
{
    char *hex = "0123456789ABCDEF";
    for (size_t i = 0; i < data_len; i++) {
	*(*buf)++ = hex[data[i] >> 4];
	*(*buf)++ = hex[data[i] & 15];
    }
}

void mavis_lookup(tac_session *session, void (*f)(tac_session *), const char *const type, enum pw_ix pw_ix)
{
    mavis_ctx *mcx = NULL;
    if (session->mavis_data)
	mcx = session->mavis_data->mcx;
    else
	mcx = lookup_mcx(session);

    if (!mcx) {
	f(session);
	return;
    }

    if (session->mavis_pending)
	return;

    tac_realm *r = session->ctx->realm;

    if (session->is_callcheck) {
	for (; r; r = r->parent) {
	    if ((r->mavis_endpointdb != TRISTATE_YES) && !session->user) {
		f(session);
		return;
	    }
	    if (r->mcx == mcx)
		break;
	    }
    } else {
	for (; r; r = r->parent) {
	    if ((r->mavis_userdb != TRISTATE_YES) && !session->user) {
		f(session);
		return;
	    }
	    if (r->mcx == mcx)
		break;
	}
    }

    if (!r) {
	f(session);
	return;
    }

    if (r->mavis_user_acl) {
	enum token token = eval_tac_acl(session, r->mavis_user_acl, S_realm);
	if (token != S_permit) {
	    report(session, LOG_ERR, ~0, "username '%s' looks bogus", session->username.txt);
	    f(session);
	    return;
	}
    }

    report(session, LOG_INFO_MAVIS, ~0, "looking for user %s in MAVIS backend", session->username.txt);

    if (!session->mavis_data) {
	session->mavis_data = mem_alloc(session->mem, sizeof(struct mavis_data));
	session->mavis_data->mcx = mcx;
    }

    session->mavis_data->mavisfn = f;
    session->mavis_data->mavistype = type;
    session->mavis_data->pw_ix = pw_ix;
    session->mavis_data->start = io_now;

    av_ctx *avc = av_new((void *) mavis_callback, (void *) session);
    av_set(avc, AV_A_TYPE, AV_V_TYPE_TACPLUS);
    av_set(avc, AV_A_USER, session->username.txt);
    av_setf(avc, AV_A_TIMESTAMP, "%d", session->session_id);
    av_set(avc, AV_A_TACTYPE, (char *) type);
    av_set(avc, AV_A_SERVERIP, session->ctx->device_addr_ascii.txt);
    if (session->passwd_changeable)
	av_set(avc, AV_A_CALLER_CAP, ":chpw:");
    if (session->nac_addr_valid)
	av_set(avc, AV_A_IPADDR, session->nac_addr_ascii.txt);
    if (r->name.txt)
	av_set(avc, AV_A_REALM, r->name.txt);

    if (strcmp(type, AV_V_TACTYPE_INFO)) {
	if (session->password)
	    av_set(avc, AV_A_PASSWORD, session->password);
	if (session->password_new)
	    av_set(avc, AV_A_PASSWORD_NEW, session->password_new);
    }

    if (!strcmp(type, AV_V_TACTYPE_CHAP)) {
	if (session->chap.challenge_len && session->chap.response_len) {
	    char buf[((session->chap.challenge_len + session->chap.response_len) << 1) + 5];
	    char *b = buf;
	    if (!strcmp(type, AV_V_TACTYPE_CHAP)) {
		dump_hex_mschap(&session->chap.pppid, 1, &b);
		*b++ = ' ';
	    }
	    dump_hex_mschap(session->chap.challenge, session->chap.challenge_len, &b);
	    *b++ = ' ';
	    dump_hex_mschap(session->chap.response, session->chap.response_len, &b);
	    *b = 0;
	    av_set(avc, AV_A_CHALLENGE, buf);
	}
    }

    if (!strcmp(type, AV_V_TACTYPE_MSCHAP)) {
	if (session->mschap.challenge_len && session->mschap.nt_response) {
#ifndef MSCHAP_NT_RESPONSE_LEN
#define MSCHAP_NT_RESPONSE_LEN 24
#endif
	    char buf[((session->mschap.challenge_len + MSCHAP_NT_RESPONSE_LEN) << 1) + 5];
	    char *b = buf;
	    dump_hex_mschap(session->mschap.challenge, session->mschap.challenge_len, &b);
	    *b++ = ' ';
	    dump_hex_mschap(session->mschap.nt_response, MSCHAP_NT_RESPONSE_LEN, &b);
	    *b = 0;
	    av_set(avc, AV_A_CHALLENGE, buf);
	}
    }

    if (!session->ctx->realm->caching_period && !strcmp(type, AV_V_TACTYPE_INFO) && session->author_data) {
	struct author_data *data = session->author_data;
	int len = 0, cnt = data->in_cnt - 1;
	size_t arglen[data->in_cnt + 1];
	for (int i = 0; i < data->in_cnt; i++) {
	    arglen[i] = strlen(data->in_args[i]);
	    len += arglen[i] + 1;
	}
	char args[len + 1];
	char *p = args;
	for (int i = 0; i <= cnt; i++) {
	    memcpy(p, data->in_args[i], arglen[i]);
	    p += arglen[i];
	    *p++ = (i == cnt) ? 0 : '\n';
	}
	av_set(avc, AV_A_ARGS, args);
    }

    int custom_attrs[4] = { AV_A_CUSTOM_0, AV_A_CUSTOM_1, AV_A_CUSTOM_2, AV_A_CUSTOM_3 };

    session->eval_log_raw = 1;
    for (int i = 0; i < 4; i++)
	if (session->mavis_custom_attr[i])
	    av_set(avc, custom_attrs[i], session->mavis_custom_attr[i]);
	else if (session->ctx->realm->mavis_custom_attr[i])
	    av_set(avc, custom_attrs[i], eval_log_format(session, session->ctx, NULL, session->ctx->realm->mavis_custom_attr[i], io_now.tv_sec, NULL));
    session->eval_log_raw = 0;

    dump_av_pairs(session, avc, ">>> sent user");
    int result = mavis_send(mcx, &avc);

    switch (result) {
    case MAVIS_DEFERRED:
	session->mavis_pending = 1;
    case MAVIS_IGNORE:
	break;
    default:
	mavis_switch(session, avc, result);
    }
}

static int parse_user_profile_multi(av_ctx *avc, struct sym *sym, tac_user *u, enum token token, int attribute)
{
    char *a = av_get(avc, attribute);
    return a ? parse_user_profile_list(sym, u, token, a, strlen(a)) : 0;
}

static inline int parse_user_profile_single(av_ctx *avc, struct sym *sym, tac_user *u, char *format, int attribute)
{
    char *a = av_get(avc, attribute);
    if (a)
	return parse_user_profile_fmt(sym, u, format, (int) strlen(a), a);
    return 0;
}

static __inline__ long long timediff(struct timeval *start)
{
    return (io_now.tv_sec - start->tv_sec) * 1000 + (io_now.tv_usec - start->tv_usec) / 1000;
}

static void dump_av_pairs(tac_session *session, av_ctx *avc, char *what)
{
    if (common_data.debug & (DEBUG_MAVIS_FLAG | DEBUG_TACTRACE_FLAG)) {
	int show[] = { AV_A_USER, AV_A_DN, AV_A_TACMEMBER, AV_A_MEMBEROF, AV_A_USER_RESPONSE, AV_A_SERVERIP,
	    AV_A_IPADDR, AV_A_REALM, AV_A_TACPROFILE, AV_A_SSHKEY, AV_A_SSHKEYHASH, AV_A_SSHKEYID, AV_A_PATH,
	    AV_A_UID, AV_A_GID, AV_A_HOME, AV_A_ROOT, AV_A_SHELL, AV_A_GIDS, AV_A_PASSWORD_MUSTCHANGE, AV_A_ARGS,
	    AV_A_RARGS, AV_A_VERDICT, AV_A_IDENTITY_SOURCE, AV_A_CUSTOM_0, AV_A_CUSTOM_1, AV_A_CUSTOM_2, AV_A_CUSTOM_3,
	    AV_A_CERTSUBJ, AV_A_CERTDATA, AV_A_COMMENT, AV_A_CHALLENGE, -1
	};
	report(session, LOG_DEBUG, ~0, "%s av pairs:", what);
	for (int i = 0; show[i] > -1; i++)
	    if (avc->arr[show[i]])
		report_string(session, LOG_DEBUG, DEBUG_MAVIS_FLAG | DEBUG_TACTRACE_FLAG, av_char[show[i]].name, avc->arr[show[i]],
			      strlen(avc->arr[show[i]]));
    }
}

static void mavis_lookup_final(tac_session *session, av_ctx *avc)
{
    char *t, *result = NULL;
    tac_realm *r = session->ctx->realm;
    rb_tree_t **usertable = session->is_callcheck ? &r->endpointtable : &r->usertable;

    session->mavisauth_res = S_unknown;

    dump_av_pairs(session, avc, "<<< received user");
    if ((t = av_get(avc, AV_A_TYPE)) && !strcmp(t, AV_V_TYPE_TACPLUS) &&	//
	(t = av_get(avc, AV_A_TACTYPE)) && !strcmp(t, session->mavis_data->mavistype) &&	//
	(t = av_get(avc, AV_A_USER)) && !strcmp(t, session->username.txt) &&	//
	(t = av_get(avc, AV_A_TIMESTAMP)) && (atoi(t) == session->session_id))
	result = av_get(avc, AV_A_RESULT);

    // the profile of a user who must change the password stays in the session only
    int info_mustchange = !strcmp(session->mavis_data->mavistype, AV_V_TACTYPE_INFO) && av_get(avc, AV_A_PASSWORD_MUSTCHANGE);

    // password changes are supported for ASCII login and CHPASS only
    if (result && !strcmp(result, AV_V_RESULT_OK) && av_get(avc, AV_A_PASSWORD_MUSTCHANGE) && !session->passwd_changeable) {
	if (strcmp(session->mavis_data->mavistype, AV_V_TACTYPE_INFO) && strcmp(session->mavis_data->mavistype, AV_V_TACTYPE_MAB)) {
	    tac_user *u = lookup_user(session);
	    // expire the cached user: its cached password must not log in without the change
	    if (u && u->dynamic)
		u->dynamic = 1;
	    result = AV_V_RESULT_FAIL;
	}
	av_set(avc, AV_A_PASSWORD_MUSTCHANGE, NULL);
    }

    if (result && !strcmp(result, AV_V_RESULT_OK)) {

	if (!strcmp(session->mavis_data->mavistype, AV_V_TACTYPE_MFA) || !strcmp(session->mavis_data->mavistype, AV_V_TACTYPE_MAB))
	    session->mavisauth_res = S_permit;

	// a session-specific user of a realm with a cache period is the cached user of this session only
	tac_user *u;
	if (session->user_is_session_specific && session->user && session->user->realm->caching_period)
	    u = session->user;
	else
	    u = session->is_callcheck ? lookup_endpoint(session) : lookup_user(session);

	if (u)
	    r = u->realm;

	if ((!session->is_callcheck && (r->mavis_userdb == TRISTATE_YES) && (!u || u->dynamic))
	 || (session->is_callcheck && (r->mavis_endpointdb == TRISTATE_YES) && !u)) {
	    char *verdict = av_get(avc, AV_A_VERDICT);
	    if (verdict && !session->ctx->realm->caching_period && !strcmp(verdict, AV_V_BOOL_TRUE))
		session->authorized = 1;

	    if (!u || (u->dynamic && (!strcmp(session->mavis_data->mavistype, AV_V_TACTYPE_AUTH) || !strcmp(session->mavis_data->mavistype, AV_V_TACTYPE_CHPW)
				      || !strcmp(session->mavis_data->mavistype, AV_V_TACTYPE_INFO)
				      || !strcmp(session->mavis_data->mavistype, AV_V_TACTYPE_MAB)))) {
		struct sym sym = {.filename = session->username.txt,.line = 1,.flag_prohibit_include = 1,.flag_prohibit_envvar = 1 };

		// mavis_switch() keeps only a session-specific user, it stays held until the end of the session
		session->user = NULL;

		u = new_user(session->username.txt, S_mavis, r);

		if (*usertable) {
		    rb_node_t *rbn = RB_search(*usertable, u);
		    if (rbn) {
			tac_user *uf = RB_payload(rbn, tac_user *);
			if (uf->fallback_only) {
			    free_user(u);
			    report(session, LOG_DEBUG, DEBUG_AUTHEN_FLAG, "Not in emergency mode, ignoring user %s", uf->name.txt);
			    return;
			} else {
			    RB_delete(*usertable, rbn);
			}
		    }
		}

		u->dynamic = io_now.tv_sec + r->caching_period;

		u->is_endpoint = session->is_callcheck;

		// the groups last: an answer that fails in another attribute adds no group to the realm
		if (parse_user_profile_multi(avc, &sym, u, S_ssh_key, AV_A_SSHKEY) ||
		    parse_user_profile_multi(avc, &sym, u, S_ssh_key_hash, AV_A_SSHKEYHASH) ||
		    parse_user_profile_multi(avc, &sym, u, S_ssh_key_id, AV_A_SSHKEYID) ||
		    parse_user_profile_multi(avc, &sym, u, S_member, AV_A_TACMEMBER) ||
		    parse_user_profile_single(avc, &sym, u, "%.*s", AV_A_TACPROFILE)
		    ) {

		    free_user(u);
		    session->user = NULL;
		    mavis_parse_error(session);
		    return;
		}

		session->user = u;
		hold_session_user(session);

		if ((!strcmp(session->mavis_data->mavistype, AV_V_TACTYPE_AUTH) || !strcmp(session->mavis_data->mavistype, AV_V_TACTYPE_CHPW))
		    && u->passwd[session->mavis_data->pw_ix])
		    switch (session->mavis_data->pw_ix) {
		    case PW_PAP:
			if (u->passwd[session->mavis_data->pw_ix]->type == S_login)
			    u->passwd[session->mavis_data->pw_ix]->type = u->passwd[PW_LOGIN]->type;
		    case PW_LOGIN:
			if (u->passwd[session->mavis_data->pw_ix]->type != S_mavis) {
			    /* Authenticated via backend, but the profile tells otherwise */
			    report(session, LOG_ERR, ~0, "profile for user %s conflicts with MAVIS authentication", session->username.txt);
			    report(session, LOG_ERR, ~0,
				   "('%s backend = mavis' at realm or global level or "
				   "'password %s = mavis' in the user profile may be required)",
				   session->mavis_data->pw_ix == PW_PAP ? "pap" : "login", session->mavis_data->pw_ix == PW_PAP ? "pap" : "login");
			    // as for a parse error: no user, so the next attempt cannot check the password of the profile
			    free_user(u);
			    session->user = NULL;
			    session->mavisauth_res = S_deny;
			    return;
			}
		    default:;
		    }

		if (r->caching_period && !info_mustchange) {
		    if (!*usertable)
			*usertable = RB_tree_new(compare_name, (void (*)(void *)) free_user);
		    RB_insert(*usertable, u);
		    u->dropped = 0;
		    session->user_is_session_specific = 0;
		} else
		    session->user_is_session_specific = 1;
	    }
	}

	if (u->dynamic) {
	    static uint32_t serial = 1;
	    u->dynamic = io_now.tv_sec + r->caching_period;
	    u->serial = serial;
	    serial += 2;
	}

	if (!strcmp(session->mavis_data->mavistype, AV_V_TACTYPE_CHAP)) {
	    session->mavisauth_res = S_permit;
	} else if (!strcmp(session->mavis_data->mavistype, AV_V_TACTYPE_MSCHAP)) {
	    session->mavisauth_res = S_permit;
	    char *s = av_get(avc, AV_A_PASSWORD);
	    if (s)
	        session->mschap.nt_key = mem_strdup(session->mem, s);
	}

	session->passwd_mustchange = av_get(avc, AV_A_PASSWORD_MUSTCHANGE) ? 1 : 0;

	t = av_get(avc, AV_A_PASSWORD_EXPIRY);
	if (t)
	    session->password_expiry = (time_t) strtol(t, NULL, 10);

	u->passwd_oneshot = ((r->mavis_noauthcache == TRISTATE_YES) || av_get(avc, AV_A_PASSWORD_ONESHOT) || session->passwd_mustchange) ? 1 : 0;

	if (!strcmp(session->mavis_data->mavistype, AV_V_TACTYPE_CHAL)) {
	    char *chal = av_get(avc, AV_A_CHALLENGE);
	    if (chal) {
		u->chalresp = TRISTATE_YES;
		session->challenge = mem_strdup(session->mem, chal);
	    } else
		u->chalresp = TRISTATE_NO;
	    return;
	}

	if (!strcmp(session->mavis_data->mavistype, AV_V_TACTYPE_AUTH) || !strcmp(session->mavis_data->mavistype, AV_V_TACTYPE_CHPW)) {
	    session->mavisauth_res = S_permit;
	    if (u->dynamic && (TRISTATE_YES != u->chalresp) && session->password && !u->passwd_oneshot) {
		char *pass = session->password_new ? session->password_new : session->password;

		// try to hash the password with SHA-512 ...
		char *hash;
	        char salt[21];
		salt[0] = '$';
		salt[1] = '6';
		salt[2] = '$';
		for (int i = 3; i < 19; i++)
		     salt[i] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"[arc4random_uniform(64)];
		salt[19] = '$';
		salt[20] = 0;
		hash = crypt(pass, salt);

		if (!hash || strncmp(hash, "$6$", 3)) {
		    // ... but fall back to MD5 if that doesn't work (libxcrypt gives a failure token, other systems a DES hash).
		    salt[1] = '1';
		    salt[11] = '$';
		    salt[12] = 0;
		    hash = md5crypt(pass, salt);
		}

		size_t hash_len = strlen(hash);
		u->passwd[PW_MAVIS] = mem_alloc(u->mem, sizeof(struct pwdat) + hash_len);
		memcpy(u->passwd[PW_MAVIS]->value, hash, hash_len);
		u->passwd[PW_MAVIS]->value[hash_len] = 0;
		u->passwd[PW_MAVIS]->type = S_crypt;
		u->passwd[session->mavis_data->pw_ix] = u->passwd[PW_MAVIS];
	    }
	}
    } else if (result && !strcmp(result, AV_V_RESULT_ERROR)) {
	session->mavisauth_res = S_error;
	if (session->ctx->realm->backend_failure_file) {
	    if (utime(session->ctx->realm->backend_failure_file, NULL)) {
		int fd = open(session->ctx->realm->backend_failure_file, O_WRONLY | O_CREAT | O_EXCL, 0644);
		if (fd > -1)
		    close(fd);
	    }
	}
	r->last_backend_failure = io_now.tv_sec;
	if (!session->is_callcheck) {
	    for (; r && session->mavisauth_res; r = r->parent)
		if (r->usertable) {
		    tac_user u = {.name = session->username };
		    rb_node_t *rbn = RB_search(r->usertable, &u);
		if (rbn) {
		    tac_user *uf = RB_payload(rbn, tac_user *);
		    if (uf->fallback_only) {
			report(session, LOG_DEBUG, DEBUG_AUTHEN_FLAG, "Entering emergency mode");
			session->mavisauth_res = S_unknown;
			av_set(avc, AV_A_USER_RESPONSE, NULL);
		    }
		}
	    }
	}
    } else if (result && !strcmp(result, AV_V_RESULT_FAIL)) {
	session->mavisauth_res = S_deny;
    }
    if (result) {
	session->mavis_latency = timediff(&session->mavis_data->start);
	report(session, LOG_INFO_MAVIS, ~0, "result for user %s is %s [%lu ms]", session->username.txt, result, session->mavis_latency);
    }
}

static void mavis_ctx_lookup_final(struct context *, av_ctx *);

static void mavis_ctx_switch(struct context *ctx, av_ctx *avc, int result)
{
    switch (result) {
    case MAVIS_FINAL:
	ctx->mavis_pending = 0;
	if (av_lists_check(avc) > -1) {
	    report_cfg_error(LOG_ERR, ~0, "host %s: malformed list from the backend", ctx->device_addr_ascii.txt);
	    av_set(avc, AV_A_RESULT, AV_V_RESULT_FAIL);
	}
	mavis_ctx_lookup_final(ctx, avc);
	av_free(avc);
	ctx->mavis_data->mavisfn(ctx);
	break;
    case MAVIS_TIMEOUT:
	// report(session, LOG_INFO_MAVIS, ~0, "auth_mavis: giving up (%s)", session->username);
	io_sched_pop(ctx->io, ctx);
	ctx->mavis_pending = 0;
	av_free(avc);
	ctx->mavis_data->mavisfn(ctx);
	break;
    case MAVIS_DEFERRED:
	ctx->mavis_pending = 1;
    case MAVIS_IGNORE:
	break;
    default:
	ctx->mavis_pending = 0;
	av_free(avc);
	ctx->mavis_data->mavisfn(ctx);
    }
}

static void mavis_ctx_callback(struct context *ctx)
{
    av_ctx *avc = NULL;
    int rc = mavis_recv(ctx->mavis_data->mcx, &avc, ctx);
    mavis_ctx_switch(ctx, avc, rc);
}

void dump_hex(u_char *data, size_t data_len, char **buf)
{
    char hex[16] = "0123456789abcdef";
    for (size_t i = 0; i < data_len; i++) {
	if (i)
	    *(*buf)++ = ':';

	*(*buf)++ = hex[data[i] >> 4];
	*(*buf)++ = hex[data[i] & 15];
    }
}

void mavis_ctx_lookup(struct context *ctx, void (*f)(struct context *), const char *const type)
{
    tac_session session = {.ctx = ctx };
    mavis_ctx *mcx = NULL;
    if (ctx->mavis_data)
	mcx = ctx->mavis_data->mcx;
    else
	mcx = lookup_mcx(&session);

    if (!mcx) {
	f(ctx);
	return;
    }
    if (ctx->mavis_pending)
	return;

    report(&session, LOG_INFO_MAVIS, ~0, "looking for host %s in MAVIS backend", ctx->device_addr_ascii.txt);

    if (!ctx->mavis_data) {
	ctx->mavis_data = mem_alloc(ctx->mem, sizeof(struct mavis_data));
	ctx->mavis_data->mcx = mcx;
    }

    ctx->mavis_data->mavisfn = f;
    ctx->mavis_data->mavistype = type;
    ctx->mavis_data->start = io_now;

    av_ctx *avc = av_new((void *) mavis_ctx_callback, (void *) ctx);
    av_set(avc, AV_A_TYPE, AV_V_TYPE_TACPLUS);
    av_set(avc, AV_A_USER, ctx->device_addr_ascii.txt);
    av_set(avc, AV_A_TACTYPE, (char *) type);	// "HOST"
    av_set(avc, AV_A_REALM, ctx->realm->name.txt);

#if defined(WITH_SSL)
    if (ctx->tls) {
	if (ctx->tls_psk_identity.len) {
	    char t[40 + ctx->tls_psk_identity.len];
	    snprintf(t, 40 + ctx->tls_psk_identity.len, "pskid=\"%s\"", ctx->tls_psk_identity.txt);
	    av_set(avc, AV_A_CERTDATA, t);
	} else {
	    if (ctx->tls_peer_cert_subject.txt)
		av_set(avc, AV_A_CERTSUBJ, (char *) ctx->tls_peer_cert_subject.txt);

#define SAN_PREFIX "san=\""
#define SHA1_PREFIX "sha1=\""
#define SHA256_PREFIX "sha256=\""
#define RPK_PREFIX "rpk=\""
#define ISSUER_PREFIX "issuer=\""
#define SERIAL_PREFIX "serial=\""
#define ISSUERAKI_PREFIX "issueraki=\""
#define SEQ_SUFFIX "\","
	    size_t len = 0;

	    if (ctx->tls_peer_cert_issuer.txt)
		len += sizeof(ISSUER_PREFIX) + sizeof(SEQ_SUFFIX) + ctx->tls_peer_cert_issuer.len;
	    if (ctx->tls_peer_cert_aki.txt)
		len += sizeof(ISSUERAKI_PREFIX) + sizeof(SEQ_SUFFIX) + ctx->tls_peer_cert_aki.len;
	    if (ctx->tls_peer_serial.txt)
		len += sizeof(SERIAL_PREFIX) + sizeof(SEQ_SUFFIX) + ctx->tls_peer_serial.len;

	    for (struct fingerprint * fp = ctx->fingerprint; fp; fp = fp->next) {
		if (fp->type == S_tls_peer_cert_sha1) {
		    len += sizeof(SHA1_PREFIX) + sizeof(SEQ_SUFFIX) + 3 * SHA_DIGEST_LENGTH;
		    continue;
		}
		if (fp->type == S_tls_peer_cert_sha256) {
		    len += sizeof(SHA256_PREFIX) + sizeof(SEQ_SUFFIX) + 3 * SHA256_DIGEST_LENGTH;
		    continue;
		}
		if (fp->type == S_tls_peer_cert_rpk) {
		    len += sizeof(RPK_PREFIX) + sizeof(SEQ_SUFFIX) + 3 * fp->rpk_len;
		    continue;
		}
	    }

	    char *u = NULL;
	    char *t = NULL;
	    if (ctx->tls_peer_cert_san_count) {
		size_t la[ctx->tls_peer_cert_san_count];
		len += ctx->tls_peer_cert_san_count * (sizeof(SAN_PREFIX) + sizeof(SEQ_SUFFIX));
		for (size_t i = 0; i < ctx->tls_peer_cert_san_count; i++) {
		    la[i] = strlen(ctx->tls_peer_cert_san[i]);
		    len += la[i];
		}
		t = alloca(len);
		u = t;
		for (size_t i = 0; i < ctx->tls_peer_cert_san_count; i++) {
		    memcpy(u, SAN_PREFIX, sizeof(SAN_PREFIX) - 1);
		    u += sizeof(SAN_PREFIX) - 1;
		    memcpy(u, ctx->tls_peer_cert_san[i], la[i]);
		    u += la[i];
		    memcpy(u, SEQ_SUFFIX, sizeof(SEQ_SUFFIX) - 1);
		    u += sizeof(SEQ_SUFFIX) - 1;
		}
	    }

	    if (!t) {
		t = alloca(len);
		u = t;
	    }

	    if (ctx->tls_peer_cert_issuer.txt) {
		memcpy(u, ISSUER_PREFIX, sizeof(ISSUER_PREFIX) - 1);
		u += sizeof(ISSUER_PREFIX) - 1;
		memcpy(u, ctx->tls_peer_cert_issuer.txt, ctx->tls_peer_cert_issuer.len);
		u += ctx->tls_peer_cert_issuer.len;
		memcpy(u, SEQ_SUFFIX, sizeof(SEQ_SUFFIX) - 1);
		u += sizeof(SEQ_SUFFIX) - 1;
	    }

	    if (ctx->tls_peer_cert_aki.txt) {
		memcpy(u, ISSUERAKI_PREFIX, sizeof(ISSUERAKI_PREFIX) - 1);
		u += sizeof(ISSUERAKI_PREFIX) - 1;
		memcpy(u, ctx->tls_peer_cert_aki.txt, ctx->tls_peer_cert_aki.len);
		u += ctx->tls_peer_cert_aki.len;
		memcpy(u, SEQ_SUFFIX, sizeof(SEQ_SUFFIX) - 1);
		u += sizeof(SEQ_SUFFIX) - 1;
	    }

	    if (ctx->tls_peer_serial.txt) {
		memcpy(u, SERIAL_PREFIX, sizeof(SERIAL_PREFIX) - 1);
		u += sizeof(SERIAL_PREFIX) - 1;
		memcpy(u, ctx->tls_peer_serial.txt, ctx->tls_peer_serial.len);
		u += ctx->tls_peer_serial.len;
		memcpy(u, SEQ_SUFFIX, sizeof(SEQ_SUFFIX) - 1);
		u += sizeof(SEQ_SUFFIX) - 1;
	    }

	    for (struct fingerprint * fp = ctx->fingerprint; fp; fp = fp->next) {
		if (fp->type == S_tls_peer_cert_sha1) {
		    memcpy(u, SHA1_PREFIX, sizeof(SHA1_PREFIX) - 1);
		    u += sizeof(SHA1_PREFIX) - 1;
		    dump_hex(fp->hash, SHA_DIGEST_LENGTH, &u);
		    memcpy(u, SEQ_SUFFIX, sizeof(SEQ_SUFFIX) - 1);
		    u += sizeof(SEQ_SUFFIX) - 1;
		    continue;
		}
		if (fp->type == S_tls_peer_cert_sha256) {
		    memcpy(u, SHA256_PREFIX, sizeof(SHA256_PREFIX) - 1);
		    u += sizeof(SHA256_PREFIX) - 1;
		    dump_hex(fp->hash, SHA256_DIGEST_LENGTH, &u);
		    memcpy(u, SEQ_SUFFIX, sizeof(SEQ_SUFFIX) - 1);
		    u += sizeof(SEQ_SUFFIX) - 1;
		    continue;
		}
		if (fp->type == S_tls_peer_cert_rpk) {
		    memcpy(u, RPK_PREFIX, sizeof(RPK_PREFIX) - 1);
		    u += sizeof(RPK_PREFIX) - 1;
		    dump_hex(fp->rpk, fp->rpk_len, &u);
		    memcpy(u, SEQ_SUFFIX, sizeof(SEQ_SUFFIX) - 1);
		    u += sizeof(SEQ_SUFFIX) - 1;
		    continue;
		}
	    }
	    u--;		// trailing comma
	    *u = 0;

	    if (t)
		av_set(avc, AV_A_CERTDATA, t);
	}
    }
#endif

    dump_av_pairs(&session, avc, ">>> sent host");
    int result = mavis_send(mcx, &avc);
    switch (result) {
    case MAVIS_DEFERRED:
	ctx->mavis_pending = 1;
    case MAVIS_IGNORE:
	break;
    default:
	mavis_ctx_switch(ctx, avc, result);
    }
}

static void mavis_ctx_lookup_final(struct context *ctx, av_ctx *avc)
{
    char *t, *result = NULL;
    tac_session session = {.ctx = ctx };
    dump_av_pairs(&session, avc, "<<< received host");
    ctx->mavis_result = S_deny;
    if ((t = av_get(avc, AV_A_TYPE)) && !strcmp(t, AV_V_TYPE_TACPLUS) &&	//
	(t = av_get(avc, AV_A_TACTYPE)) && !strcmp(t, ctx->mavis_data->mavistype) &&	//
	(t = av_get(avc, AV_A_USER)) && !strcmp(t, ctx->device_addr_ascii.txt) &&	//
	(result = av_get(avc, AV_A_RESULT)) && !strcmp(result, AV_V_RESULT_OK)) {

	char *profile = av_get(avc, AV_A_TACPROFILE);
	if (profile) {
	    tac_host *h = mem_alloc(ctx->mem, sizeof(tac_host));
	    h->mem = ctx->mem;
	    init_host(h, ctx->host, ctx->realm, 0);

	    struct sym sym = {.filename = ctx->device_addr_ascii.txt,.line = 1,.flag_prohibit_include = 1,.flag_prohibit_envvar = 1 };
	    sym.in = sym.tin = profile;
	    sym.len = sym.tlen = strlen(profile);
	    if (!parse_host_profile(&sym, ctx->realm, h)) {
		if (!h->name.txt)
		    h->name = ctx->host->name;
		complete_host(h);
		ctx->host = h;
		ctx->mavis_result = S_permit;
	    }
	} else
	    ctx->mavis_result = S_permit;
    }
    if (result) {
	ctx->mavis_latency = timediff(&ctx->mavis_data->start);
	report(&session, LOG_INFO_MAVIS, ~0, "result for host %s is %s [%lu ms]", ctx->device_addr_ascii.txt, result, ctx->mavis_latency);
    }
}

static void mavis_dacl_lookup_final(tac_session *, av_ctx *);

static void mavis_dacl_switch(tac_session *session, av_ctx *avc, int result)
{
    switch (result) {
    case MAVIS_FINAL:
	session->mavis_pending = 0;
	if (mavis_lists_malformed(session, avc)) {
	    av_free(avc);
	    session->mavis_data->mavisfn(session);
	    break;
	}
	mavis_dacl_lookup_final(session, avc);
	av_free_private(avc);
	if (session->user) {
	    if (session->user->avc)
		av_free(session->user->avc);
	    session->user->avc = avc;
	} else
	    av_free(avc);
	session->mavis_data->mavisfn(session);
	break;
    case MAVIS_TIMEOUT:
	report(session, LOG_INFO_MAVIS, ~0, "auth_mavis: giving up (%s)", session->username.txt);
	io_sched_pop(session->ctx->io, session);
	session->mavis_pending = 0;
	av_free(avc);
	session->mavis_data->mavisfn(session);
	break;
    case MAVIS_DEFERRED:
	session->mavis_pending = 1;
    case MAVIS_IGNORE:
	break;
    default:
	session->mavis_pending = 0;
	av_free(avc);
	session->mavis_data->mavisfn(session);
    }
}

static void mavis_dacl_callback(tac_session *session)
{
    av_ctx *avc = NULL;
    int rc = mavis_recv(session->mavis_data->mcx, &avc, session);
    mavis_dacl_switch(session, avc, rc);
}

void mavis_dacl_lookup(tac_session *session, void (*f)(tac_session *), const char *const type)
{
    mavis_ctx *mcx = NULL;
    if (session->mavis_data)
	mcx = session->mavis_data->mcx;
    else
	mcx = lookup_mcx(session);

    if (!mcx) {
	f(session);
	return;
    }

    if (session->mavis_pending)
	return;

    tac_realm *r = session->ctx->realm;

    for (; r; r = r->parent) {
	if ((r->mavis_userdb == TRISTATE_NO) && !session->user) {
	    f(session);
	    return;
	}
	if (r->mcx == mcx)
	    break;
    }

    if (!r) {
	f(session);
	return;
    }

    report(session, LOG_INFO_MAVIS, ~0, "looking for dacl %s in MAVIS backend", session->username.txt);

    if (!session->mavis_data) {
	session->mavis_data = mem_alloc(session->mem, sizeof(struct mavis_data));
	session->mavis_data->mcx = mcx;
    }

    session->mavis_data->mavisfn = f;
    session->mavis_data->mavistype = type;
    session->mavis_data->start = io_now;

    av_ctx *avc = av_new((void *) mavis_dacl_callback, (void *) session);
    av_set(avc, AV_A_TYPE, AV_V_TYPE_TACPLUS);
    av_set(avc, AV_A_USER, session->username.txt);
    av_setf(avc, AV_A_TIMESTAMP, "%d", session->session_id);
    av_set(avc, AV_A_TACTYPE, (char *) type);
    if (r->name.txt)
	av_set(avc, AV_A_REALM, r->name.txt);

    dump_av_pairs(session, avc, ">>> sent dacl");
    int result = mavis_send(mcx, &avc);

    switch (result) {
    case MAVIS_DEFERRED:
	session->mavis_pending = 1;
    case MAVIS_IGNORE:
	break;
    default:
	mavis_dacl_switch(session, avc, result);
    }
}

static void mavis_dacl_lookup_final(tac_session *session, av_ctx *avc)
{
    char *t, *result = NULL;
    tac_realm *r = session->ctx->realm;

    session->mavisauth_res = S_deny;

    dump_av_pairs(session, avc, "<<< received dacl");
    if ((t = av_get(avc, AV_A_TYPE)) && !strcmp(t, AV_V_TYPE_TACPLUS) &&	//
	(t = av_get(avc, AV_A_TACTYPE)) && !strcmp(t, AV_V_TACTYPE_DACL) &&	//
	(t = av_get(avc, AV_A_USER)) && !strcmp(t, session->username.txt) &&	//
	(t = av_get(avc, AV_A_TIMESTAMP)) && (atoi(t) == session->session_id) &&	//
	(result = av_get(avc, AV_A_RESULT)) && !strcmp(result, AV_V_RESULT_OK)) {

	struct rad_dacl *dacl = lookup_dacl(session->username.txt, session);
	if (dacl) {
	    r = dacl->realm;
	    RB_search_and_delete(r->dacls, dacl);
	}

	struct sym sym = {.filename = session->username.txt,.line = 1,.flag_prohibit_include = 1,.flag_prohibit_envvar = 1 };
	char *profile = av_get(avc, AV_A_TACPROFILE);
	if (!profile || parse_dacl_fmt(&sym, session, r, profile))
	    session->radius_data->dacl = NULL;
	else
	    session->mavisauth_res = S_permit;
    }
    if (result) {
	session->mavis_latency = timediff(&session->mavis_data->start);
	report(session, LOG_INFO_MAVIS, ~0, "result for dacl %s is %s [%lu ms]", session->username.txt, result, session->mavis_latency);
    }
}
