#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <grp.h>
#include <limits.h>
#include <net/if.h>
#include <pwd.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#define NS_SUBNET_CIDR "10.200.1.0/24"
#define NS_HOST_IP "10.200.1.1/24"
#define NS_HOST_GW "10.200.1.1"
#define NS_GUEST_IP "10.200.1.2/24"
#define PING_GROUP_RANGE_PATH "/proc/sys/net/ipv4/ping_group_range"

static volatile sig_atomic_t exiting;
static pid_t child_pid = -1;

struct cidr_key {
    __u32 prefixlen;
    __u32 ip;
};

struct tc_state {
    struct bpf_tc_hook hook_ingress;
    struct bpf_tc_hook hook_egress;
    struct bpf_tc_opts opts_ingress;
    struct bpf_tc_opts opts_egress;
    bool attached;
};

static void on_signal(int signo)
{
    (void)signo;
    exiting = 1;
    if (child_pid > 0)
        kill(child_pid, SIGTERM);
}

static int parse_cidr(const char *cidr, struct cidr_key *key)
{
    char buf[64];
    char *slash;
    int prefix = 32;
    struct in_addr addr;

    if (!cidr || strlen(cidr) >= sizeof(buf))
        return -1;

    strcpy(buf, cidr);
    slash = strchr(buf, '/');
    if (slash) {
        *slash++ = '\0';
        prefix = atoi(slash);
        if (prefix < 0 || prefix > 32)
            return -1;
    }

    if (inet_pton(AF_INET, buf, &addr) != 1)
        return -1;

    key->prefixlen = (__u32)prefix;
    key->ip = addr.s_addr; /* network byte order */
    return 0;
}

static int resolve_run_user(uid_t *uid, gid_t *gid, char *user_buf, size_t user_len)
{
    const char *sudo_uid = getenv("SUDO_UID");
    const char *sudo_gid = getenv("SUDO_GID");
    const char *sudo_user = getenv("SUDO_USER");
    struct passwd *pw;

    if (sudo_uid && sudo_gid) {
        char *end = NULL;
        unsigned long u = strtoul(sudo_uid, &end, 10);
        if (!end || *end != '\0')
            return -1;
        unsigned long g = strtoul(sudo_gid, &end, 10);
        if (!end || *end != '\0')
            return -1;
        *uid = (uid_t)u;
        *gid = (gid_t)g;
    } else {
        *uid = getuid();
        *gid = getgid();
    }

    if (user_buf && user_len) {
        if (sudo_user) {
            strncpy(user_buf, sudo_user, user_len - 1);
            user_buf[user_len - 1] = '\0';
        } else {
            pw = getpwuid(*uid);
            if (pw) {
                strncpy(user_buf, pw->pw_name, user_len - 1);
                user_buf[user_len - 1] = '\0';
            } else {
                user_buf[0] = '\0';
            }
        }
    }

    return 0;
}

static int drop_privileges(uid_t uid, gid_t gid, const char *username)
{
    if (uid == 0 && gid == 0)
        return 0;

    if (username && username[0]) {
        if (initgroups(username, gid) != 0)
            return -1;
    } else {
        if (setgroups(0, NULL) != 0)
            return -1;
    }

    if (setresgid(gid, gid, gid) != 0)
        return -1;
    if (setresuid(uid, uid, uid) != 0)
        return -1;

    return 0;
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [--allow CIDR ...] [--ifname IFACE] [--uplink IFACE] [--allow-ping] -- PROGRAM [ARGS...]\n",
            prog);
}

static int resolve_bpf_obj(char *out, size_t out_len)
{
    char exe[PATH_MAX];
    ssize_t len = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    char *slash;

    if (len < 0)
        return -1;
    exe[len] = '\0';

    slash = strrchr(exe, '/');
    if (!slash)
        return -1;
    *slash = '\0';

    if (snprintf(out, out_len, "%s/block_cidrs.bpf.o", exe) >= (int)out_len)
        return -1;

    return 0;
}

static int run_cmd(char *const argv[], bool quiet)
{
    pid_t pid = fork();
    int status;

    if (pid < 0)
        return -1;

    if (pid == 0) {
        if (quiet) {
            int fd = open("/dev/null", O_WRONLY);
            if (fd >= 0) {
                dup2(fd, STDOUT_FILENO);
                dup2(fd, STDERR_FILENO);
                if (fd > STDERR_FILENO)
                    close(fd);
            }
        }
        execvp(argv[0], argv);
        _exit(127);
    }

    if (waitpid(pid, &status, 0) < 0)
        return -1;

    if (WIFEXITED(status))
        return WEXITSTATUS(status);

    return -1;
}

static int set_ip_forward(int enable, int *prev)
{
    char buf[16];
    int fd = open("/proc/sys/net/ipv4/ip_forward", O_RDONLY);
    ssize_t n;

    if (fd < 0)
        return -1;

    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = '\0';

    if (prev)
        *prev = atoi(buf);

    if (atoi(buf) == enable)
        return 0;

    fd = open("/proc/sys/net/ipv4/ip_forward", O_WRONLY);
    if (fd < 0)
        return -1;

    if (write(fd, enable ? "1\n" : "0\n", 2) < 0) {
        close(fd);
        return -1;
    }

    close(fd);
    return 0;
}

static int read_ping_group_range(char *out, size_t out_len)
{
    int fd = open(PING_GROUP_RANGE_PATH, O_RDONLY);
    ssize_t n;

    if (fd < 0)
        return -1;

    n = read(fd, out, out_len - 1);
    close(fd);
    if (n <= 0)
        return -1;
    out[n] = '\0';
    return 0;
}

static int write_ping_group_range(const char *val)
{
    int fd = open(PING_GROUP_RANGE_PATH, O_WRONLY);
    size_t len;

    if (fd < 0)
        return -1;

    len = strlen(val);
    if (write(fd, val, len) != (ssize_t)len) {
        close(fd);
        return -1;
    }

    close(fd);
    return 0;
}

static int attach_tc(int ifindex, struct bpf_program *ingress_prog,
                     struct bpf_program *egress_prog, struct tc_state *state)
{
    int err;

    memset(state, 0, sizeof(*state));

    state->hook_ingress.sz = sizeof(state->hook_ingress);
    state->hook_ingress.ifindex = ifindex;
    state->hook_ingress.attach_point = BPF_TC_INGRESS;

    err = bpf_tc_hook_create(&state->hook_ingress);
    if (err && err != -EEXIST)
        return err;

    state->opts_ingress.sz = sizeof(state->opts_ingress);
    state->opts_ingress.prog_fd = bpf_program__fd(ingress_prog);
    state->opts_ingress.handle = 1;
    state->opts_ingress.priority = 1;

    err = bpf_tc_attach(&state->hook_ingress, &state->opts_ingress);
    if (err)
        return err;

    state->hook_egress.sz = sizeof(state->hook_egress);
    state->hook_egress.ifindex = ifindex;
    state->hook_egress.attach_point = BPF_TC_EGRESS;

    err = bpf_tc_hook_create(&state->hook_egress);
    if (err && err != -EEXIST) {
        bpf_tc_detach(&state->hook_ingress, &state->opts_ingress);
        bpf_tc_hook_destroy(&state->hook_ingress);
        return err;
    }

    state->opts_egress.sz = sizeof(state->opts_egress);
    state->opts_egress.prog_fd = bpf_program__fd(egress_prog);
    state->opts_egress.handle = 1;
    state->opts_egress.priority = 1;

    err = bpf_tc_attach(&state->hook_egress, &state->opts_egress);
    if (err) {
        bpf_tc_detach(&state->hook_ingress, &state->opts_ingress);
        bpf_tc_hook_destroy(&state->hook_ingress);
        bpf_tc_hook_destroy(&state->hook_egress);
        return err;
    }

    state->attached = true;
    return 0;
}

static void detach_tc(struct tc_state *state)
{
    if (!state->attached)
        return;

    bpf_tc_detach(&state->hook_ingress, &state->opts_ingress);
    bpf_tc_hook_destroy(&state->hook_ingress);

    bpf_tc_detach(&state->hook_egress, &state->opts_egress);
    bpf_tc_hook_destroy(&state->hook_egress);

    state->attached = false;
}

static int add_nat_rules(const char *uplink, const char *host_if,
                         bool *post_added, bool *fwd_out_added, bool *fwd_in_added)
{
    int rc;
    char *post_check[] = {
        "iptables", "-w", "-t", "nat", "-C", "POSTROUTING",
        "-s", NS_SUBNET_CIDR, "-o", (char *)uplink, "-j", "MASQUERADE", NULL,
    };
    char *post_add[] = {
        "iptables", "-w", "-t", "nat", "-A", "POSTROUTING",
        "-s", NS_SUBNET_CIDR, "-o", (char *)uplink, "-j", "MASQUERADE", NULL,
    };
    char *fwd_out_check[] = {
        "iptables", "-w", "-C", "FORWARD",
        "-i", (char *)host_if, "-o", (char *)uplink, "-j", "ACCEPT", NULL,
    };
    char *fwd_out_add[] = {
        "iptables", "-w", "-A", "FORWARD",
        "-i", (char *)host_if, "-o", (char *)uplink, "-j", "ACCEPT", NULL,
    };
    char *fwd_in_check[] = {
        "iptables", "-w", "-C", "FORWARD",
        "-i", (char *)uplink, "-o", (char *)host_if,
        "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT", NULL,
    };
    char *fwd_in_add[] = {
        "iptables", "-w", "-A", "FORWARD",
        "-i", (char *)uplink, "-o", (char *)host_if,
        "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT", NULL,
    };

    rc = run_cmd(post_check, true);
    if (rc != 0) {
        rc = run_cmd(post_add, false);
        if (rc != 0)
            return -1;
        *post_added = true;
    }

    rc = run_cmd(fwd_out_check, true);
    if (rc != 0) {
        rc = run_cmd(fwd_out_add, false);
        if (rc != 0)
            return -1;
        *fwd_out_added = true;
    }

    rc = run_cmd(fwd_in_check, true);
    if (rc != 0) {
        rc = run_cmd(fwd_in_add, false);
        if (rc != 0)
            return -1;
        *fwd_in_added = true;
    }

    return 0;
}

static void del_nat_rules(const char *uplink, const char *host_if,
                          bool post_added, bool fwd_out_added, bool fwd_in_added)
{
    char *post_del[] = {
        "iptables", "-w", "-t", "nat", "-D", "POSTROUTING",
        "-s", NS_SUBNET_CIDR, "-o", (char *)uplink, "-j", "MASQUERADE", NULL,
    };
    char *fwd_out_del[] = {
        "iptables", "-w", "-D", "FORWARD",
        "-i", (char *)host_if, "-o", (char *)uplink, "-j", "ACCEPT", NULL,
    };
    char *fwd_in_del[] = {
        "iptables", "-w", "-D", "FORWARD",
        "-i", (char *)uplink, "-o", (char *)host_if,
        "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT", NULL,
    };

    if (post_added)
        run_cmd(post_del, true);
    if (fwd_out_added)
        run_cmd(fwd_out_del, true);
    if (fwd_in_added)
        run_cmd(fwd_in_del, true);
}

int main(int argc, char **argv)
{
    struct bpf_object *obj = NULL;
    struct bpf_program *ingress_prog = NULL, *egress_prog = NULL;
    struct bpf_map *map = NULL;
    struct tc_state tc = {};
    int map_fd = -1;
    int err;
    bool saw_allow = false;
    char **allow_list = NULL;
    size_t allow_count = 0;
    char bpf_obj_path[PATH_MAX];
    const char *ns_ifname_arg = NULL;
    const char *uplink_ifname = NULL;
    char ns_ifname[IFNAMSIZ];
    char host_ifname[IFNAMSIZ];
    int pipe_ready[2] = {-1, -1};
    int pipe_go[2] = {-1, -1};
    int orig_ns_fd = -1;
    int child_ns_fd = -1;
    bool veth_created = false;
    bool nat_enabled = false;
    bool post_added = false, fwd_out_added = false, fwd_in_added = false;
    int prev_ip_forward = -1;
    char **prog_argv = NULL;
    uid_t run_uid = 0;
    gid_t run_gid = 0;
    char run_user[64] = {0};
    bool allow_ping = false;
    char ping_range_buf[64] = {0};

    while (1) {
        static const struct option long_opts[] = {
            {"allow", required_argument, NULL, 'a'},
            {"ifname", required_argument, NULL, 'i'},
            {"uplink", required_argument, NULL, 'u'},
            {"allow-ping", no_argument, NULL, 'p'},
            {0, 0, NULL, 0},
        };
        int opt = getopt_long(argc, argv, "a:i:u:p", long_opts, NULL);
        if (opt == -1)
            break;

        switch (opt) {
        case 'a':
            allow_list = realloc(allow_list, (allow_count + 1) * sizeof(*allow_list));
            if (!allow_list) {
                fprintf(stderr, "Out of memory\n");
                return 1;
            }
            allow_list[allow_count++] = optarg;
            break;
        case 'i':
            ns_ifname_arg = optarg;
            break;
        case 'u':
            uplink_ifname = optarg;
            break;
        case 'p':
            allow_ping = true;
            break;
        default:
            usage(argv[0]);
            return 1;
        }
    }

    if (optind >= argc) {
        usage(argv[0]);
        return 1;
    }
    prog_argv = &argv[optind];

    if (resolve_run_user(&run_uid, &run_gid, run_user, sizeof(run_user)) != 0) {
        fprintf(stderr, "Failed to resolve run user\n");
        return 1;
    }

    if (allow_ping) {
        if (read_ping_group_range(ping_range_buf, sizeof(ping_range_buf)) != 0) {
            fprintf(stderr, "Failed to read ping_group_range from host\n");
            return 1;
        }
    }

    if (ns_ifname_arg) {
        if (strlen(ns_ifname_arg) >= sizeof(ns_ifname)) {
            fprintf(stderr, "ifname too long (max %zu)\n", sizeof(ns_ifname) - 1);
            return 1;
        }
        strcpy(ns_ifname, ns_ifname_arg);
    } else {
        if (snprintf(ns_ifname, sizeof(ns_ifname), "vn%d", getpid()) >= (int)sizeof(ns_ifname)) {
            fprintf(stderr, "Failed to generate namespace ifname\n");
            return 1;
        }
    }

    if (snprintf(host_ifname, sizeof(host_ifname), "vh%d", getpid()) >= (int)sizeof(host_ifname)) {
        fprintf(stderr, "Failed to generate host ifname\n");
        return 1;
    }

    if (pipe(pipe_ready) != 0 || pipe(pipe_go) != 0) {
        perror("pipe");
        return 1;
    }

    child_pid = fork();
    if (child_pid < 0) {
        perror("fork");
        return 1;
    }

    if (child_pid == 0) {
        char *ip_lo_up[] = {"ip", "link", "set", "lo", "up", NULL};
        char *ip_ns_up[] = {"ip", "link", "set", ns_ifname, "up", NULL};
        char *ip_addr_add[] = {"ip", "addr", "add", NS_GUEST_IP, "dev", ns_ifname, NULL};
        char *ip_route_add[] = {"ip", "route", "add", "default", "via", NS_HOST_GW, NULL};
        char buf;

        close(pipe_ready[0]);
        close(pipe_go[1]);

        if (unshare(CLONE_NEWNET) != 0) {
            perror("unshare");
            _exit(1);
        }

        if (write(pipe_ready[1], "1", 1) != 1) {
            perror("write ready");
            _exit(1);
        }
        close(pipe_ready[1]);

        if (read(pipe_go[0], &buf, 1) != 1) {
            perror("read go");
            _exit(1);
        }
        close(pipe_go[0]);

        if (run_cmd(ip_lo_up, false) != 0 ||
            run_cmd(ip_ns_up, false) != 0 ||
            run_cmd(ip_addr_add, false) != 0 ||
            run_cmd(ip_route_add, false) != 0) {
            fprintf(stderr, "Failed to configure network namespace\n");
            _exit(1);
        }

        if (allow_ping) {
            if (write_ping_group_range(ping_range_buf) != 0) {
                perror("write ping_group_range");
                _exit(1);
            }
        }

        if (drop_privileges(run_uid, run_gid, run_user) != 0) {
            perror("drop_privileges");
            _exit(1);
        }

        execvp(prog_argv[0], prog_argv);
        perror("execvp");
        _exit(127);
    }

    close(pipe_ready[1]);
    close(pipe_go[0]);

    {
        char buf;
        if (read(pipe_ready[0], &buf, 1) != 1) {
            perror("read ready");
            goto cleanup;
        }
    }
    close(pipe_ready[0]);

    {
        char pid_buf[16];
        char *ip_link_add[] = {"ip", "link", "add", host_ifname, "type", "veth", "peer", "name", ns_ifname, NULL};
        char *ip_link_set_ns[] = {"ip", "link", "set", ns_ifname, "netns", pid_buf, NULL};
        char *ip_addr_add[] = {"ip", "addr", "add", NS_HOST_IP, "dev", host_ifname, NULL};
        char *ip_link_up[] = {"ip", "link", "set", host_ifname, "up", NULL};

        snprintf(pid_buf, sizeof(pid_buf), "%d", child_pid);

        if (run_cmd(ip_link_add, false) != 0) {
            fprintf(stderr, "Failed to create veth pair\n");
            goto cleanup;
        }
        veth_created = true;

        if (run_cmd(ip_link_set_ns, false) != 0) {
            fprintf(stderr, "Failed to move veth to namespace\n");
            goto cleanup;
        }

        if (run_cmd(ip_addr_add, false) != 0 || run_cmd(ip_link_up, false) != 0) {
            fprintf(stderr, "Failed to configure host veth\n");
            goto cleanup;
        }
    }

    if (uplink_ifname) {
        if (set_ip_forward(1, &prev_ip_forward) != 0) {
            fprintf(stderr, "Failed to enable ip_forward\n");
            goto cleanup;
        }
        nat_enabled = true;
        if (add_nat_rules(uplink_ifname, host_ifname, &post_added, &fwd_out_added, &fwd_in_added) != 0) {
            fprintf(stderr, "Failed to set up NAT rules\n");
            goto cleanup;
        }
    }

    if (resolve_bpf_obj(bpf_obj_path, sizeof(bpf_obj_path)) != 0) {
        fprintf(stderr, "Failed to resolve BPF object path\n");
        goto cleanup;
    }

    obj = bpf_object__open_file(bpf_obj_path, NULL);
    if (!obj) {
        fprintf(stderr, "Failed to open BPF object\n");
        goto cleanup;
    }

    err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "Failed to load BPF object: %s\n", strerror(-err));
        goto cleanup;
    }

    map = bpf_object__find_map_by_name(obj, "allowed_cidrs");
    if (!map) {
        fprintf(stderr, "Failed to find map allowed_cidrs\n");
        goto cleanup;
    }
    map_fd = bpf_map__fd(map);

    ingress_prog = bpf_object__find_program_by_name(obj, "ingress_filter");
    egress_prog = bpf_object__find_program_by_name(obj, "egress_filter");
    if (!ingress_prog || !egress_prog) {
        fprintf(stderr, "Failed to find BPF programs\n");
        goto cleanup;
    }

    for (size_t i = 0; i < allow_count; i++) {
        struct cidr_key key;
        __u8 value = 1;

        if (parse_cidr(allow_list[i], &key) != 0) {
            fprintf(stderr, "Invalid CIDR: %s\n", allow_list[i]);
            goto cleanup;
        }
        err = bpf_map_update_elem(map_fd, &key, &value, BPF_ANY);
        if (err) {
            fprintf(stderr, "Failed to add CIDR %s: %s\n", allow_list[i], strerror(errno));
            goto cleanup;
        }
        saw_allow = true;
    }
    free(allow_list);
    allow_list = NULL;

    if (!saw_allow)
        fprintf(stderr, "Warning: no CIDRs allowed; all IPv4 will be blocked.\n");

    orig_ns_fd = open("/proc/self/ns/net", O_RDONLY);
    if (orig_ns_fd < 0) {
        perror("open self netns");
        goto cleanup;
    }

    {
        char child_ns_path[64];
        snprintf(child_ns_path, sizeof(child_ns_path), "/proc/%d/ns/net", child_pid);
        child_ns_fd = open(child_ns_path, O_RDONLY);
        if (child_ns_fd < 0) {
            perror("open child netns");
            goto cleanup;
        }
    }

    if (setns(child_ns_fd, CLONE_NEWNET) != 0) {
        perror("setns child");
        goto cleanup;
    }

    {
        int ifindex = if_nametoindex(ns_ifname);
        if (!ifindex) {
            fprintf(stderr, "Unknown namespace interface: %s\n", ns_ifname);
            setns(orig_ns_fd, CLONE_NEWNET);
            goto cleanup;
        }
        err = attach_tc(ifindex, ingress_prog, egress_prog, &tc);
        if (err) {
            fprintf(stderr, "Failed to attach tc: %s\n", strerror(-err));
            setns(orig_ns_fd, CLONE_NEWNET);
            goto cleanup;
        }
    }

    if (setns(orig_ns_fd, CLONE_NEWNET) != 0) {
        perror("setns original");
        goto cleanup;
    }

    if (write(pipe_go[1], "1", 1) != 1) {
        perror("write go");
        goto cleanup;
    }
    close(pipe_go[1]);

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    printf("Namespace ready (%s). Running program...\n", ns_ifname);
    while (!exiting) {
        int status;
        pid_t w = waitpid(child_pid, &status, WNOHANG);
        if (w == child_pid)
            break;
        sleep(1);
    }

cleanup:
    if (child_pid > 0) {
        int status;
        if (!exiting)
            kill(child_pid, SIGTERM);
        waitpid(child_pid, &status, 0);
    }

    if (child_ns_fd >= 0) {
        if (setns(child_ns_fd, CLONE_NEWNET) == 0)
            detach_tc(&tc);
    }

    if (orig_ns_fd >= 0)
        setns(orig_ns_fd, CLONE_NEWNET);

    if (child_ns_fd >= 0)
        close(child_ns_fd);
    if (orig_ns_fd >= 0)
        close(orig_ns_fd);

    if (nat_enabled)
        del_nat_rules(uplink_ifname, host_ifname, post_added, fwd_out_added, fwd_in_added);
    if (nat_enabled && prev_ip_forward >= 0)
        set_ip_forward(prev_ip_forward, NULL);

    if (veth_created) {
        char *ip_link_del[] = {"ip", "link", "del", host_ifname, NULL};
        run_cmd(ip_link_del, true);
    }

    if (allow_list)
        free(allow_list);

    if (obj)
        bpf_object__close(obj);

    return exiting ? 1 : 0;
}
