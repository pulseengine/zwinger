// Endpoint Security spike for zwinger#67: does es_new_descendants_client (macOS 27) confine one
// process tree well enough to be zwinger's macOS backend?
//
// Two modes:
//   es_spike check          the automated checks, each with a control; exit 0 only if all pass
//   es_spike run [--log FILE] [--show-lookups] [--deny-read DIR]... [--deny-write DIR]... [--deny-exec PATH]... [--deny-service NAME]... -- CMD...
//                           confine CMD and its descendants, log every decision, for the manual
//                           checks (keychain login, remote control, Bluetooth) in RUNBOOK.md
//
// It needs the com.apple.developer.endpoint-security.client entitlement, or a VM with SIP and
// AMFI relaxed (RUNBOOK.md). It is a measurement tool, not zwinger code: the policy is a few
// prefix rules, enough to answer the spike's questions.

#include <EndpointSecurity/EndpointSecurity.h>
#include <bsm/libbsm.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <servers/bootstrap.h>
#include <sys/clonefile.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_RULES 16

static const char *deny_read[MAX_RULES];  // no open at all, for reading or writing
static int n_deny_read;
static const char *deny_write[MAX_RULES];
static int n_deny_write;
static const char *deny_exec[MAX_RULES];
static int n_deny_exec;
static const char *deny_service[MAX_RULES];
static int n_deny_service;
// An open of this exact path is never answered, so the deadline decides it (check 6).
static const char *slow_path;
static atomic_long n_denied, n_allowed, n_events, n_lookups;
static int verbose = 1;
static int show_lookups;  // run --show-lookups: print every Mach lookup, allowed or not
static FILE *logf;  // run --log FILE: decisions go there, not into the session's terminal
#define LOG (logf ? logf : stderr)

// Paths and service names come from the session; every byte outside printable ASCII is
// written as \xNN (C1 controls and bidi or zero-width characters included) so a
// name cannot forge or hide a log line, or drive the terminal.
static void put_escaped(FILE *f, const char *p, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)p[i];
        if (ch < 0x20 || ch >= 0x7f || ch == '\\') fprintf(f, "\\x%02x", ch);
        else fputc(ch, f);
    }
}

static int under(const char *path, size_t len, const char *dir) {
    size_t d = strlen(dir);
    if (len < d || strncmp(path, dir, d) != 0) return 0;
    return len == d || path[d] == '/';
}

static int write_denied(const char *path, size_t len) {
    for (int i = 0; i < n_deny_write; i++)
        if (under(path, len, deny_write[i])) return 1;
    return 0;
}

// A new path is a directory plus a file name; build it for the prefix check.
static int new_path_denied(const es_file_t *dir, es_string_token_t name) {
    char buf[PATH_MAX];
    int n = snprintf(buf, sizeof buf, "%.*s/%.*s", (int)dir->path.length, dir->path.data,
                     (int)name.length, name.data);
    if (n < 0 || (size_t)n >= sizeof buf) return 1;  // too long to judge: deny
    if (write_denied(buf, (size_t)n)) return 1;
    for (int i = 0; i < n_deny_read; i++)
        if (under(buf, (size_t)n, deny_read[i])) return 1;
    return 0;
}

static int read_denied(const es_file_t *f) {
    for (int i = 0; i < n_deny_read; i++)
        if (under(f->path.data, f->path.length, deny_read[i])) return 1;
    return 0;
}

// Changing a file, or moving, linking, cloning or copying it in or out, is refused when it lies
// under a write-denied or a read-denied tree: a hard link or a clone of a read-denied file into
// an allowed directory would otherwise make it readable there.
static int file_denied(const es_file_t *f) {
    return write_denied(f->path.data, f->path.length) || read_denied(f);
}

// Rules are path prefixes, so moving or cloning a directory that holds a denied tree would
// carry that tree out from under its rule. Such a source is refused.
static int is_ancestor_of(const es_file_t *f, const char *rule) {
    size_t n = f->path.length, rl = strlen(rule);
    if (n > rl || strncmp(rule, f->path.data, n) != 0) return 0;
    return rl == n || rule[n] == '/' || (n > 0 && f->path.data[n - 1] == '/');
}

static int holds_rule(const es_file_t *f) {
    for (int i = 0; i < n_deny_read; i++)
        if (is_ancestor_of(f, deny_read[i])) return 1;
    for (int i = 0; i < n_deny_write; i++)
        if (is_ancestor_of(f, deny_write[i])) return 1;
    return 0;
}

static int source_denied(const es_file_t *f) { return file_denied(f) || holds_rule(f); }

static void log_decision(const char *what, const char *path, size_t len, int deny) {
    if (deny) atomic_fetch_add(&n_denied, 1); else atomic_fetch_add(&n_allowed, 1);
    if (verbose && deny) {
        flockfile(LOG);
        fprintf(LOG, "es_spike: DENY %s ", what);
        put_escaped(LOG, path, len);
        fputc('\n', LOG);
        funlockfile(LOG);
    }
}

static void respond(es_client_t *c, const es_message_t *m, int deny, int cache) {
    es_respond_auth_result(c, m, deny ? ES_AUTH_RESULT_DENY : ES_AUTH_RESULT_ALLOW, cache);
}

static void handle(es_client_t *c, const es_message_t *m) {
    atomic_fetch_add(&n_events, 1);
    if (m->action_type != ES_ACTION_TYPE_AUTH) return;
    int deny = 0;
    switch (m->event_type) {
    case ES_EVENT_TYPE_AUTH_OPEN: {
        const es_file_t *f = m->event.open.file;
        if (slow_path && f->path.length == strlen(slow_path) &&
            strncmp(f->path.data, slow_path, f->path.length) == 0) {
            if (verbose) fprintf(stderr, "es_spike: withholding the answer for %s\n", slow_path);
            return;  // no response: the kernel's deadline mode decides
        }
        int writes = (m->event.open.fflag & FWRITE) != 0;
        int rd = read_denied(f);
        deny = rd || (writes && file_denied(f));
        log_decision(rd ? "open" : "open-for-write", f->path.data, f->path.length, deny);
        es_respond_flags_result(c, m, deny ? 0 : UINT32_MAX, false);
        return;
    }
    case ES_EVENT_TYPE_AUTH_CREATE: {
        const es_event_create_t *e = &m->event.create;
        if (e->destination_type == ES_DESTINATION_TYPE_EXISTING_FILE)
            deny = file_denied(e->destination.existing_file);
        else
            deny = new_path_denied(e->destination.new_path.dir, e->destination.new_path.filename);
        log_decision("create", "", 0, deny);
        break;
    }
    case ES_EVENT_TYPE_AUTH_RENAME: {
        const es_event_rename_t *e = &m->event.rename;
        deny = source_denied(e->source);
        if (e->destination_type == ES_DESTINATION_TYPE_EXISTING_FILE)
            deny = deny || file_denied(e->destination.existing_file);
        else
            deny = deny || new_path_denied(e->destination.new_path.dir,
                                           e->destination.new_path.filename);
        log_decision("rename", e->source->path.data, e->source->path.length, deny);
        break;
    }
    case ES_EVENT_TYPE_AUTH_LINK: {
        // A hard link out of a denied tree, or into one, is refused.
        const es_event_link_t *e = &m->event.link;
        deny = file_denied(e->source) || new_path_denied(e->target_dir, e->target_filename);
        log_decision("link", e->source->path.data, e->source->path.length, deny);
        break;
    }
    case ES_EVENT_TYPE_AUTH_CLONE: {
        const es_event_clone_t *e = &m->event.clone;
        deny = source_denied(e->source) || new_path_denied(e->target_dir, e->target_name);
        log_decision("clone", e->source->path.data, e->source->path.length, deny);
        break;
    }
    case ES_EVENT_TYPE_AUTH_COPYFILE: {
        const es_event_copyfile_t *e = &m->event.copyfile;
        deny = source_denied(e->source) || new_path_denied(e->target_dir, e->target_name) ||
               (e->target_file && file_denied(e->target_file));
        log_decision("copyfile", e->source->path.data, e->source->path.length, deny);
        break;
    }
    case ES_EVENT_TYPE_AUTH_EXCHANGEDATA: {
        const es_event_exchangedata_t *e = &m->event.exchangedata;
        deny = source_denied(e->file1) || source_denied(e->file2);
        log_decision("exchangedata", e->file1->path.data, e->file1->path.length, deny);
        break;
    }
    case ES_EVENT_TYPE_AUTH_UNLINK:
        deny = file_denied(m->event.unlink.target);
        log_decision("unlink", m->event.unlink.target->path.data,
                     m->event.unlink.target->path.length, deny);
        break;
    case ES_EVENT_TYPE_AUTH_TRUNCATE:
        deny = file_denied(m->event.truncate.target);
        log_decision("truncate", m->event.truncate.target->path.data,
                     m->event.truncate.target->path.length, deny);
        break;
    case ES_EVENT_TYPE_AUTH_EXEC: {
        const es_file_t *x = m->event.exec.target->executable;
        for (int i = 0; i < n_deny_exec; i++)
            if (x->path.length == strlen(deny_exec[i]) &&
                strncmp(x->path.data, deny_exec[i], x->path.length) == 0)
                deny = 1;
        log_decision("exec", x->path.data, x->path.length, deny);
        break;
    }
    case ES_EVENT_TYPE_AUTH_BOOTSTRAP_LOOK_UP: {
        es_string_token_t s = m->event.bootstrap_look_up->service_name;
        for (int i = 0; i < n_deny_service; i++)
            if (s.length == strlen(deny_service[i]) &&
                strncmp(s.data, deny_service[i], s.length) == 0)
                deny = 1;
        atomic_fetch_add(&n_lookups, 1);
        if (show_lookups)
        {
            flockfile(LOG);
            fputs("es_spike: lookup ", LOG);
            put_escaped(LOG, s.data, s.length);
            fputc('\n', LOG);
            funlockfile(LOG);
        }
        log_decision("mach-lookup", s.data, s.length, deny);
        respond(c, m, deny, false);  // lookups cannot be cached
        return;
    }
    default:
        break;
    }
    respond(c, m, deny, false);
}

static es_client_t *start_client(void) {
    es_client_t *c = NULL;
    es_new_client_result_t r = es_new_descendants_client(&c, ^(es_client_t *cl, const es_message_t *m) {
        handle(cl, m);
    });
    if (r != ES_NEW_CLIENT_RESULT_SUCCESS) {
        fprintf(stderr, "es_spike: es_new_descendants_client failed (%d): ", r);
        switch (r) {
        case ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED: fprintf(stderr, "not entitled\n"); break;
        case ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED: fprintf(stderr, "not permitted\n"); break;
        case ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED: fprintf(stderr, "not privileged\n"); break;
        default: fprintf(stderr, "see ES_NEW_CLIENT_RESULT_*\n");
        }
        exit(70);
    }
    if (es_set_deadline_miss_mode(c, ES_DEADLINE_MISS_MODE_FAIL_CLOSED) != ES_RETURN_SUCCESS) {
        fprintf(stderr, "es_spike: cannot set ES_DEADLINE_MISS_MODE_FAIL_CLOSED; refusing\n");
        exit(70);
    }
    es_event_type_t open_only[] = {ES_EVENT_TYPE_AUTH_OPEN};
    // A short open deadline, so check 6 does not wait for the system default.
    if (es_set_deadline_max_milliseconds(c, open_only, 1, 1000) != ES_RETURN_SUCCESS)
        fprintf(stderr, "es_spike: note: could not lower the open deadline\n");
    es_event_type_t events[] = {
        ES_EVENT_TYPE_AUTH_OPEN,     ES_EVENT_TYPE_AUTH_CREATE,   ES_EVENT_TYPE_AUTH_RENAME,
        ES_EVENT_TYPE_AUTH_LINK,     ES_EVENT_TYPE_AUTH_UNLINK,   ES_EVENT_TYPE_AUTH_TRUNCATE,
        ES_EVENT_TYPE_AUTH_EXEC,     ES_EVENT_TYPE_AUTH_BOOTSTRAP_LOOK_UP,
        ES_EVENT_TYPE_AUTH_CLONE,    ES_EVENT_TYPE_AUTH_COPYFILE, ES_EVENT_TYPE_AUTH_EXCHANGEDATA,
    };
    if (es_subscribe(c, events, sizeof events / sizeof events[0]) != ES_RETURN_SUCCESS) {
        fprintf(stderr, "es_spike: es_subscribe failed; refusing\n");
        exit(70);
    }
    return c;
}

// Run `sh -c script` as a descendant; return its exit status (or 128+signal).
static int sh(const char *script) {
    pid_t p = fork();
    if (p == 0) {
        execl("/bin/sh", "sh", "-c", script, (char *)NULL);
        _exit(127);
    }
    int st = 0;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static int failures;
static void report(const char *name, int ok, const char *detail) {
    printf("%s %-28s %s\n", ok ? "PASS" : "FAIL", name, detail);
    if (!ok) failures++;
}

static int exists(const char *p) { struct stat s; return stat(p, &s) == 0; }

static int check(void) {
    static char self[PATH_MAX];
    uint32_t selfsz = sizeof self;
    if (_NSGetExecutablePath(self, &selfsz) != 0) self[0] = 0;
    char root[] = "/private/tmp/es_spike.XXXXXX";
    if (!mkdtemp(root)) { perror("mkdtemp"); return 70; }
    static char deny[PATH_MAX], allow[PATH_MAX], slow[PATH_MAX], badexec[PATH_MAX], hidden[PATH_MAX];
    snprintf(deny, sizeof deny, "%s/deny", root);
    snprintf(allow, sizeof allow, "%s/allow", root);
    snprintf(slow, sizeof slow, "%s/allow/slow", root);
    snprintf(badexec, sizeof badexec, "%s/allow/true-copy", root);
    static char box[PATH_MAX];
    snprintf(box, sizeof box, "%s/box", root);
    snprintf(hidden, sizeof hidden, "%s/box/hidden", root);
    mkdir(deny, 0700);
    mkdir(box, 0700);
    mkdir(hidden, 0700);
    mkdir(allow, 0700);
    char cmd[4 * PATH_MAX];
    snprintf(cmd, sizeof cmd, "echo seed > %s/existing && echo s > %s && cp /usr/bin/true %s && echo k > %s/key", deny,
             slow, badexec, hidden);
    if (sh(cmd) != 0) { fprintf(stderr, "es_spike: setup failed\n"); return 70; }

    // Latency baseline, before any client exists.
    snprintf(cmd, sizeof cmd, "i=0; while [ $i -lt 2000 ]; do : < %s; i=$((i+1)); done", slow);
    double t0 = now();
    sh(cmd);
    double base = now() - t0;

    deny_write[n_deny_write++] = deny;
    deny_exec[n_deny_exec++] = badexec;
    deny_read[n_deny_read++] = hidden;
    deny_service[n_deny_service++] = "com.apple.SecurityServer";
    es_client_t *c = start_client();
    (void)c;

    // 1. The tree holds: a grandchild that detaches (setsid, parent exits, reparented to launchd)
    //    is still confined. Control: the same into an allowed directory succeeds.
    snprintf(cmd, sizeof cmd, "( /usr/bin/perl -MPOSIX -e 'setsid or die; exec @ARGV' sh -c 'sleep 1; echo x > %s/escaped' & ) ; exit 0", deny);
    sh(cmd);
    snprintf(cmd, sizeof cmd, "( /usr/bin/perl -MPOSIX -e 'setsid or die; exec @ARGV' sh -c 'sleep 1; echo x > %s/detached' & ) ; exit 0", allow);
    sh(cmd);
    sleep(3);
    char p1[PATH_MAX], p2[PATH_MAX];
    snprintf(p1, sizeof p1, "%s/escaped", deny);
    snprintf(p2, sizeof p2, "%s/detached", allow);
    report("1 detached descendant", !exists(p1) && exists(p2),
           exists(p2) ? (exists(p1) ? "detached write into the denied tree landed" : "denied; control written")
                      : "control write missing: the check measures nothing");

    // Writes, renames and hard links out of the denied tree, each with an allowed control.
    struct { const char *name, *bad, *good; } ops[] = {
        {"1a append", "echo x >> %1$s/existing", "echo x >> %2$s/w"},
        {"1b create", "echo x > %1$s/new", "echo x > %2$s/new"},
        {"1c rename out", "mv %1$s/existing %2$s/moved", "echo y > %2$s/r && mv %2$s/r %2$s/r2"},
        {"1d hard link out", "ln %1$s/existing %2$s/linked", "ln %2$s/new %2$s/linked2"},
        {"1e unlink", "rm %1$s/existing", "rm %2$s/r2"},
    };
    for (size_t i = 0; i < sizeof ops / sizeof ops[0]; i++) {
        char bad[2 * PATH_MAX], good[2 * PATH_MAX];
        snprintf(bad, sizeof bad, ops[i].bad, deny, allow);
        snprintf(good, sizeof good, ops[i].good, deny, allow);
        int rb = sh(bad), rg = sh(good);
        report(ops[i].name, rb != 0 && rg == 0, rg != 0 ? "control failed" : (rb == 0 ? "not refused" : "refused; control ok"));
    }

    // Read deny: a file under a read-denied directory cannot be read, nor the directory
    // listed. Control: a file in the allowed tree reads. stat() is not an open and is not covered.
    {
        char bad[2 * PATH_MAX], lst[2 * PATH_MAX], good[2 * PATH_MAX];
        snprintf(bad, sizeof bad, "cat %s/key > /dev/null", hidden);
        snprintf(lst, sizeof lst, "ls %s > /dev/null", hidden);
        snprintf(good, sizeof good, "cat %s/w > /dev/null", allow);
        int rb = sh(bad), rl = sh(lst), rg = sh(good);
        report("read deny", rb != 0 && rl != 0 && rg == 0,
               rg ? "control failed" : (rb == 0 ? "read not refused" : (rl == 0 ? "read refused; listing not refused" : "read and listing refused; control ok")));
    }

    // A read-denied file does not leave its tree by hard link, rename, clone or copyfile; each
    // is checked by whether the file became readable in the allowed tree. Controls: the same
    // operation inside the allowed tree.
    {
        struct { const char *name, *bad, *good, *landed; } out[] = {
            {"read deny: link out", "ln %1$s/key %2$s/klink", "ln %2$s/w %2$s/wlink", "klink"},
            {"read deny: rename out", "mv %1$s/key %2$s/kmoved", "cp %2$s/w %2$s/w2 && mv %2$s/w2 %2$s/w3", "kmoved"},
            {"read deny: clone out", "cp -c %1$s/key %2$s/kclone", "cp -c %2$s/w %2$s/wclone", "kclone"},
            {"read deny: copyfile out", "/usr/bin/ditto %1$s/key %2$s/kditto", "/usr/bin/ditto %2$s/w %2$s/wditto", "kditto"},
            // The parent of the read-denied tree, moved or cloned whole (clonefile(2) on a
            // directory). %3$s is the parent, %4$s this binary.
            {"read deny: clone parent out", "'%4$s' clone %3$s %2$s/boxclone", "mkdir %2$s/d && '%4$s' clone %2$s/d %2$s/dclone", "boxclone/hidden/key"},
            {"read deny: rename parent out", "mv %3$s %2$s/boxmoved", "mkdir %2$s/e && mv %2$s/e %2$s/emoved", "boxmoved/hidden/key"},
        };
        for (size_t i = 0; i < sizeof out / sizeof out[0]; i++) {
            char bad[2 * PATH_MAX], good[2 * PATH_MAX], landed[PATH_MAX];
            snprintf(bad, sizeof bad, out[i].bad, hidden, allow, box, self);
            snprintf(good, sizeof good, out[i].good, hidden, allow, box, self);
            snprintf(landed, sizeof landed, "%s/%s", allow, out[i].landed);
            sh(bad);
            int rg = sh(good), got = exists(landed);
            report(out[i].name, !got && rg == 0,
                   rg ? "control failed" : (got ? "the file is readable in the allowed tree" : "stayed in its tree; control ok"));
        }
    }

    // 5. A denial is refused and logged, and the session keeps running.
    long before = atomic_load(&n_denied);
    snprintf(cmd, sizeof cmd, "echo x > %s/later; rc=$?; echo y > %s/after && [ $rc -ne 0 ]", deny, allow);
    int r5 = sh(cmd);
    report("5 denial logged, session runs", r5 == 0 && atomic_load(&n_denied) > before,
           r5 == 0 ? "refused, logged, next command ran" : "the session stopped or the write landed");

    // 6. Fail closed: an open zwinger never answers is denied at the deadline, not allowed.
    //    Control: an answered open of a file in the same directory is allowed.
    slow_path = slow;
    snprintf(cmd, sizeof cmd, "cat %s > /dev/null", slow);
    double t6 = now();
    int r6 = sh(cmd);
    double waited = now() - t6;
    slow_path = NULL;
    snprintf(cmd, sizeof cmd, "cat %s/after > /dev/null", allow);
    int r6c = sh(cmd);
    char d6[128];
    snprintf(d6, sizeof d6, "unanswered open %s after %.1fs; control %s", r6 ? "denied" : "ALLOWED",
             waited, r6c ? "failed" : "ok");
    report("6 fail closed at deadline", r6 != 0 && r6c == 0, d6);

    // Exec: a denied executable does not run; control: /usr/bin/true runs.
    int rx = sh(badexec), rxc = sh("/usr/bin/true");
    report("exec deny", rx != 0 && rxc == 0, rxc ? "control failed" : (rx ? "refused; control ok" : "not refused"));

    // Mach lookup: a descendant asks launchd for com.apple.SecurityServer directly
    // (es_spike lookup NAME). Denied, the lookup fails; control: allowed, it succeeds.
    // n_lookups tells "refused" from "no lookup event arrived at all".
    snprintf(cmd, sizeof cmd, "'%s' lookup com.apple.SecurityServer", self);
    long l0 = atomic_load(&n_lookups);
    int rm = sh(cmd);
    long lseen = atomic_load(&n_lookups) - l0;
    n_deny_service = 0;
    int rmc = sh(cmd);
    char dm[128];
    snprintf(dm, sizeof dm, "%s; %ld lookup event(s) for the denied run",
             rmc ? "control failed" : (rm ? "refused; control ok" : "not refused"), lseen);
    report("mach lookup deny", rm != 0 && rmc == 0, dm);

    // Latency: 2000 opens under the client against the baseline taken before it existed.
    snprintf(cmd, sizeof cmd, "i=0; while [ $i -lt 2000 ]; do : < %s/after; i=$((i+1)); done", allow);
    double t7 = now();
    sh(cmd);
    double conf = now() - t7;
    printf("INFO latency                       2000 opens: %.0f ms confined, %.0f ms before (%.1f us per open added)\n",
           conf * 1e3, base * 1e3, (conf - base) / 2000 * 1e6);
    printf("INFO events                        %ld seen, %ld allowed, %ld denied\n",
           atomic_load(&n_events), atomic_load(&n_allowed), atomic_load(&n_denied));
    printf("%s: %d check(s) failed\n", failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}

static int run(int argc, char **argv) {
    int i = 2;
    for (; i < argc && strcmp(argv[i], "--") != 0; i++) {
        if (!strcmp(argv[i], "--show-lookups")) { show_lookups = 1; continue; }
        if (i + 1 >= argc) break;
        if (!strcmp(argv[i], "--log")) {
            logf = fopen(argv[++i], "ae");  // close-on-exec: the confined command gets no handle on it
            if (!logf) { perror("es_spike: --log"); return 2; }
            setvbuf(logf, NULL, _IOLBF, 0);
        } else if (!strcmp(argv[i], "--deny-read") && n_deny_read < MAX_RULES) deny_read[n_deny_read++] = argv[++i];
        else if (!strcmp(argv[i], "--deny-write") && n_deny_write < MAX_RULES) deny_write[n_deny_write++] = argv[++i];
        else if (!strcmp(argv[i], "--deny-exec") && n_deny_exec < MAX_RULES) deny_exec[n_deny_exec++] = argv[++i];
        else if (!strcmp(argv[i], "--deny-service") && n_deny_service < MAX_RULES) deny_service[n_deny_service++] = argv[++i];
        else { fprintf(stderr, "es_spike: unknown option %s\n", argv[i]); return 2; }
    }
    if (i >= argc - 1) { fprintf(stderr, "es_spike: run needs -- CMD\n"); return 2; }
    start_client();
    pid_t p = fork();
    if (p == 0) {
        execvp(argv[i + 1], &argv[i + 1]);
        perror("es_spike: exec");
        _exit(127);
    }
    int st = 0;
    waitpid(p, &st, 0);
    fprintf(LOG, "es_spike: %ld events, %ld allowed, %ld denied\n", atomic_load(&n_events),
            atomic_load(&n_allowed), atomic_load(&n_denied));
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

int main(int argc, char **argv) {
    if (argc == 4 && !strcmp(argv[1], "clone"))  // used by check: one clonefile(2), dirs too
        return clonefile(argv[2], argv[3], 0) == 0 ? 0 : 1;
    if (argc == 3 && !strcmp(argv[1], "lookup")) {  // used by check: one bootstrap lookup
        mach_port_t port = MACH_PORT_NULL;
        kern_return_t kr = bootstrap_look_up(bootstrap_port, argv[2], &port);
        return kr == KERN_SUCCESS ? 0 : 1;
    }
    if (argc >= 2 && !strcmp(argv[1], "check")) return check();
    if (argc >= 2 && !strcmp(argv[1], "run")) return run(argc, argv);
    fprintf(stderr, "usage: es_spike check\n"
                    "       es_spike run [--log FILE] [--show-lookups] [--deny-read DIR]... [--deny-write DIR]... [--deny-exec PATH]... "
                    "[--deny-service NAME]... -- CMD [ARG...]\n");
    return 2;
}
