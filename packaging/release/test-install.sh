#!/bin/sh
# Test the install script install.sh of the tree root against local servers.
#
# Usage: test-install.sh [<test>...]
#
# With no argument, each test runs. With test names, only those tests run.
#
# The test makes a certificate for 127.0.0.1. It serves a folder of test
# releases over HTTPS on 127.0.0.1, on a port that the system picks. A
# second server serves the same folder over plain HTTP, as the target of a
# redirect. A third port accepts each connection and sends nothing. No test
# reaches a public host. The test ends both servers by
# their process ID on each exit path.
#
# Each run of install.sh gets a new home folder and a new TMPDIR. It also
# gets the address variable LPTR_INSTALL_BASE_URL and the test
# certificate in CURL_CA_BUNDLE. Fake uname, ldd, sw_vers, sysctl, and
# getconf programs come first on PATH. A stand-in curl comes first too.
# It stops when -q is not its first argument. Else it records its
# arguments and runs the real curl. Each archive has the layout of a
# release archive. It has one top folder with the name of the archive.
# That folder holds a stand-in program for lptr, the manual page, and
# the license files. It also holds the three completion scripts in the
# folder completions. The test writes each file. The stand-in prints a version
# line and records its arguments. For --version it also records if its
# standard input is closed; it reads /proc, so the test needs Linux. No
# test runs a real lptr.
#
# Each test runs install.sh under dash and under bash. The script comes
# through stdin, as with the install line. The tests
# the_script_runs_under_dash and the_script_runs_under_bash use one shell.
#
# The fake values and their sources:
#   uname    "Linux" and "x86_64" of a Debian 13 host. "Darwin" and "arm64"
#            of a Mac with macOS 26.6.1. "armv7l" of a Raspberry Pi OS host.
#            "riscv64", "FreeBSD", and "i386" are test values.
#   ldd      testdata/ldd-version-glibc-2.41.txt, recorded; the test changes
#            its version number for the other glibc versions.
#            testdata/ldd-version-musl.txt, written by hand.
#   sw_vers  "26.6.1" of the same Mac; the other values are test values.
#   sysctl   the line "hw.optional.arm64: 1", written by hand.
#   getconf  "64" for LONG_BIT of the same Debian 13 host (getconf of glibc
#            2.41). "32" and the other values are test values.
#
# Each test prints one line: "pass <test>" or "FAIL <test>: <cause>". The
# last line gives the counts.
#
# Exit codes:
#   0  no test failed
#   1  one test or more failed
#   2  a usage error, a missing tool, or a start step of the test failed
set -u

all_tests="
a_wrong_checksum_leaves_no_file
an_unknown_platform_stops
an_old_glibc_stops
an_old_macos_stops
a_folder_off_the_path_prints_the_line
no_shell_file_is_edited
a_cut_copy_runs_nothing
the_script_runs_under_dash
the_script_runs_under_bash
each_system_gets_its_archive
the_version_option_selects_the_version
a_bad_argument_stops
a_missing_home_stops
a_failed_download_stops
a_redirect_to_http_is_refused
an_http_address_is_refused
a_checksum_file_without_one_good_line_stops
an_archive_of_another_form_stops
a_missing_member_stops
a_member_that_is_a_link_or_another_kind_stops
a_member_outside_the_folder_stops
a_missing_tool_stops
a_temporary_folder_that_cannot_be_made_stops
a_folder_that_cannot_be_written_stops
a_new_program_that_does_not_run_stops
the_exit_code_of_the_upgrade_step_is_kept
the_folder_variables_are_kept
a_signal_removes_the_temporary_files
a_signal_during_the_copy_leaves_no_temporary_file
a_target_that_is_a_folder_stops
a_path_without_sysctl_uses_the_system_sysctl
a_second_signal_does_not_stop_the_cleanup
a_stalled_server_stops_the_download
a_32_bit_system_on_a_64_bit_kernel_gets_the_armv7_archive
a_word_size_that_cannot_be_read_stops
"

selected=$all_tests
if [ "$#" -gt 0 ]; then
    for name in "$@"; do
        known=0
        for test in $all_tests; do
            if [ "$test" = "$name" ]; then
                known=1
            fi
        done
        if [ "$known" -eq 0 ]; then
            printf 'test-install: no test %s\n' "$name" >&2
            echo "usage: test-install.sh [<test>...]" >&2
            exit 2
        fi
    done
    selected=$*
fi

for tool in dash bash python3 openssl curl tar gzip sha256sum shasum setsid timeout ps; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf 'test-install: the tool %s is missing\n' "$tool" >&2
        exit 2
    fi
done

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
testdata=$here/testdata
if ! work=$(mktemp -d "${TMPDIR:-/tmp}/test-install.XXXXXX"); then
    echo "test-install: cannot make a temporary folder" >&2
    exit 2
fi
served=$work/served
server_log=$work/server.log
server_pid=
group_pid=

# Return 0 when the process $1 runs. A zombie does not run.
alive() {
    state=$(ps -o stat= -p "$1" 2>/dev/null)
    case $state in
        '' | Z*) return 1 ;;
    esac
}

ended() {
    ! alive "$1"
}

# Return 0 when the process $1 runs and this shell is its parent. A process
# ID that the system gave again to another process fails this check.
own_child() {
    alive "$1" && [ "$(ps -o ppid= -p "$1" 2>/dev/null | tr -d ' ')" = "$$" ]
}

# Wait up to $1 tenths of a second for the command after it to pass.
wait_for() {
    tries=$1
    shift
    while [ "$tries" -gt 0 ]; do
        if "$@"; then
            return 0
        fi
        sleep 0.1
        tries=$((tries - 1))
    done
    "$@"
}

# End the process group of a signal test and the servers, then remove the
# work folder. Each step signals only a process ID that this script
# started and recorded.
finish() {
    if [ -n "$group_pid" ]; then
        kill -s KILL -- "-$group_pid" 2>/dev/null
        wait "$group_pid" 2>/dev/null
    fi
    if [ -n "$server_pid" ]; then
        if own_child "$server_pid"; then
            kill -s TERM "$server_pid" 2>/dev/null
            if ! wait_for 50 ended "$server_pid" && own_child "$server_pid"; then
                kill -s KILL "$server_pid" 2>/dev/null
            fi
        fi
        wait "$server_pid" 2>/dev/null
        if alive "$server_pid"; then
            printf 'test-install: the server %s still runs\n' "$server_pid" >&2
        fi
    fi
    chmod -R u+w "$work" 2>/dev/null
    rm -rf "$work"
}
trap finish EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

start_failed() {
    printf 'test-install: %s\n' "$1" >&2
    exit 2
}

# The servers. A path that starts with /to-http/ gets a redirect to the
# plain server. A path that starts with /slow- waits 20 s before the
# answer. The log gets one line at the start of each request. The stalled
# port logs each connection, keeps it open, and sends nothing.
cat >"$work/server.py" <<'EOF'
import functools
import http.server
import os
import socket
import ssl
import sys
import threading
import time

root, cert, key, ports_path, log_path = sys.argv[1:6]
lock = threading.Lock()


class Handler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        with lock, open(log_path, "a") as log:
            log.write("%s GET %s\n" % (self.server.label, self.path))
        if self.path.startswith("/to-http/"):
            rest = self.path[len("/to-http/"):]
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:%d/%s" % (plain.server_port, rest))
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path.startswith("/slow-"):
            time.sleep(20)
        super().do_GET()


handler = functools.partial(Handler, directory=root)
tls = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
tls.label = "https"
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert, key)
tls.socket = context.wrap_socket(tls.socket, server_side=True)
plain = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
plain.label = "http"
for server in (tls, plain):
    threading.Thread(target=server.serve_forever, daemon=True).start()
stall = socket.socket()
stall.bind(("127.0.0.1", 0))
stall.listen(16)
held = []


def hold():
    while True:
        conn, _ = stall.accept()
        with lock, open(log_path, "a") as log:
            log.write("stall CONNECT\n")
        held.append(conn)


threading.Thread(target=hold, daemon=True).start()
with open(ports_path + ".tmp", "w") as ports:
    ports.write("%d %d %d\n" % (tls.server_port, plain.server_port, stall.getsockname()[1]))
os.replace(ports_path + ".tmp", ports_path)
threading.Event().wait()
EOF

mkdir "$served" || start_failed "cannot make $served"
: >"$server_log"
if ! openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$work/key.pem" -out "$work/cert.pem" -days 2 -subj /CN=127.0.0.1 \
    -addext subjectAltName=IP:127.0.0.1 >"$work/openssl.log" 2>&1; then
    start_failed "openssl cannot make the test certificate: $(cat "$work/openssl.log")"
fi
python3 -I "$work/server.py" "$served" "$work/cert.pem" "$work/key.pem" \
    "$work/ports" "$server_log" >"$work/server.out" 2>&1 &
server_pid=$!
if ! wait_for 100 test -s "$work/ports"; then
    start_failed "the servers did not start in 10 s: $(cat "$work/server.out")"
fi
read -r tls_port plain_port stall_port <"$work/ports"

# Mount the file $1 over /usr/sbin/sysctl and run the other arguments. The
# test runs this script in a new user and mount namespace only.
cat >"$work/bind-sysctl.sh" <<'EOF'
mount --bind "$1" /usr/sbin/sysctl || exit 125
shift
exec "$@"
EOF

# The script under test: a copy with the release version 9.8.7, written by
# the release tool.
script=$work/install.sh
if ! sh "$here/render.sh" "$root/install.sh" "$script" 9.8.7 >"$work/render.log" 2>&1; then
    start_failed "render.sh cannot write the test copy: $(cat "$work/render.log")"
fi
rendered=$script

dash_path=$(command -v dash)
bash_path=$(command -v bash)
cp_path=$(command -v cp)
curl_path=$(command -v curl)
rm_path=$(command -v rm)
sleep_path=$(command -v sleep)

# Make a new case folder for the shell $shell. Set the folders, the
# address, and the default fakes: Linux, x86_64, glibc 2.41, 64-bit programs.
new_case() {
    cdir=$dir/$shell
    home=$cdir/home
    tmp=$cdir/tmp
    fakebin=$cdir/fakebin
    args_log=$cdir/args.log
    if ! mkdir -p "$home" "$tmp" "$fakebin"; then
        why="cannot make the case folder $cdir"
        return 1
    fi
    name=${dir##*/}-$shell
    base=https://127.0.0.1:$tls_port/$name
    script=$rendered
    x_home=$home
    x_tmp=$tmp
    x_path=
    x_version=
    x_install_dir=
    x_data_home=
    x_standin_exit=
    x_standin_fail=
    x_sysctl=
    write_fakes &&
        set_uname Linux x86_64 &&
        set_ldd_version 2.41 &&
        set_sw_vers 26.6.1 &&
        set_rosetta no &&
        set_long_bit 64
}

# Write the fake programs. Each one reads its answer from a file beside
# it. Each one uses shell builtins only, so it also runs with a short
# PATH.
write_fakes() {
    cat >"$fakebin/uname" <<'EOF'
#!/bin/sh
here=${0%/*}
case ${1:-} in
    -s) IFS= read -r value <"$here/uname-s" ;;
    -m) IFS= read -r value <"$here/uname-m" ;;
    *) exit 1 ;;
esac
printf '%s\n' "$value"
EOF
    cat >"$fakebin/ldd" <<'EOF'
#!/bin/sh
here=${0%/*}
[ "${1:-}" = --version ] || exit 1
while IFS= read -r line; do
    case $line in
        '#'*) ;;
        *) printf '%s\n' "$line" ;;
    esac
done <"$here/ldd-text"
# The musl loader writes to stderr and exits 1.
if [ -f "$here/ldd-musl" ]; then
    exit 1
fi
EOF
    cat >"$fakebin/sw_vers" <<'EOF'
#!/bin/sh
here=${0%/*}
[ "${1:-}" = -productVersion ] && [ -f "$here/sw-vers" ] || exit 1
IFS= read -r value <"$here/sw-vers"
printf '%s\n' "$value"
EOF
    cat >"$fakebin/sysctl" <<'EOF'
#!/bin/sh
here=${0%/*}
if [ "${1:-}" = hw.optional.arm64 ] && [ -f "$here/rosetta" ]; then
    echo "hw.optional.arm64: 1"
    exit 0
fi
echo "sysctl: unknown oid '${1:-}'" >&2
exit 1
EOF
    cat >"$fakebin/getconf" <<'EOF'
#!/bin/sh
here=${0%/*}
[ "${1:-}" = LONG_BIT ] && [ -f "$here/long-bit" ] || exit 1
IFS= read -r value <"$here/long-bit"
printf '%s\n' "$value"
EOF
    cat >"$fakebin/curl" <<EOF
#!/bin/sh
if [ "\${1:-}" != -q ]; then
    echo "stand-in curl: the first argument is not -q: \$*" >&2
    exit 98
fi
printf '%s\\n' "\$*" >>"\${0%/*}/curl-args"
exec '$curl_path' "\$@"
EOF
    chmod 755 "$fakebin/uname" "$fakebin/ldd" "$fakebin/sw_vers" "$fakebin/sysctl" "$fakebin/getconf" \
        "$fakebin/curl" || { why="cannot make the fakes"; return 1; }
}

set_uname() {
    printf '%s\n' "$1" >"$fakebin/uname-s" && printf '%s\n' "$2" >"$fakebin/uname-m"
}

# The recorded glibc text with another version number.
set_ldd_version() {
    rm -f "$fakebin/ldd-musl"
    sed "s/2\.41/$1/g" "$testdata/ldd-version-glibc-2.41.txt" >"$fakebin/ldd-text"
}

set_ldd_musl() {
    cp "$testdata/ldd-version-musl.txt" "$fakebin/ldd-text" && : >"$fakebin/ldd-musl"
}

set_ldd_text() {
    rm -f "$fakebin/ldd-musl"
    printf '%s\n' "$1" >"$fakebin/ldd-text"
}

set_sw_vers() {
    if [ -z "$1" ]; then
        rm -f "$fakebin/sw-vers"
    else
        printf '%s\n' "$1" >"$fakebin/sw-vers"
    fi
}

# The answer of getconf LONG_BIT. An empty value makes getconf fail.
set_long_bit() {
    if [ -z "$1" ]; then
        rm -f "$fakebin/long-bit"
    else
        printf '%s\n' "$1" >"$fakebin/long-bit"
    fi
}

set_rosetta() {
    if [ "$1" = yes ]; then
        : >"$fakebin/rosetta"
    else
        rm -f "$fakebin/rosetta"
    fi
}

# A folder with links to the tools of install.sh, without the tools that
# the arguments name.
make_toolbin() {
    toolbin=$cdir/toolbin
    rm -rf "$toolbin"
    mkdir "$toolbin" || return 1
    for tool in curl tar gzip mktemp grep sha256sum shasum cp mv rm mkdir chmod; do
        for omit in "$@"; do
            if [ "$tool" = "$omit" ]; then
                continue 2
            fi
        done
        ln -s "$(command -v "$tool")" "$toolbin/$tool" || return 1
    done
}

# Write the release <version> of <target> into the served folder $name.
# The kind gives the form of the archive. The kinds are plain,
# two-folders, dotdot, inner-dotdot, dot-prefix, symlink, no-lptr,
# dash-folder, not-gzip, missing:<member>, link:<member>, and
# fifo:<member>. A member is a path
# below the top folder, such as completions/_lptr. The stand-in records its
# arguments in $args_log. Its exit code for "service" comes from
# STANDIN_EXIT, and STANDIN_FAIL=version makes "--version" fail.
make_release() {
    r_version=$1
    r_target=$2
    r_kind=${3:-plain}
    r_dir=$served/$name/v$r_version
    r_folder=lptr-$r_version-$r_target
    r_archive=$r_folder.tar.gz
    r_stage=$cdir/stage/$r_version-$r_target
    mkdir -p "$r_dir" "$r_stage/$r_folder/completions" || { why="cannot make $r_dir"; return 1; }
    cat >"$r_stage/$r_folder/lptr" <<EOF
#!/bin/sh
# The stand-in lptr of $r_target.
case \${1:-} in
    --version)
        if [ -e /proc/\$\$/fd/0 ]; then input=open; else input=closed; fi
        printf '%s\n' "--version stdin=\$input" >>'$args_log'
        [ "\${STANDIN_FAIL:-}" != version ] || exit 1
        echo 'lptr $r_version+0123456ab'
        exit 0
        ;;
esac
printf '%s\n' "\$*" >>'$args_log'
case \${1:-} in
    service)
        echo "stand-in: service \$2"
        exit "\${STANDIN_EXIT:-0}"
        ;;
    *) exit 2 ;;
esac
EOF
    chmod 755 "$r_stage/$r_folder/lptr" || return 1
    for file in LICENSE-APACHE LICENSE-MIT NOTICE THIRD-PARTY.md; do
        printf 'A test file.\n' >"$r_stage/$r_folder/$file" || return 1
    done
    printf '.TH LPTR 1\n.\\" The manual page of the archive of %s\n' "$r_target" \
        >"$r_stage/$r_folder/lptr.1" &&
        printf '# The bash completion of the archive of %s\n' "$r_target" \
            >"$r_stage/$r_folder/completions/lptr.bash" &&
        printf '# The fish completion of the archive of %s\n' "$r_target" \
            >"$r_stage/$r_folder/completions/lptr.fish" &&
        printf '#compdef lptr\n# The zsh completion of the archive of %s\n' "$r_target" \
            >"$r_stage/$r_folder/completions/_lptr" || return 1
    case $r_kind in
        plain) tar -czf "$r_dir/$r_archive" -C "$r_stage" "$r_folder" ;;
        two-folders)
            mkdir -p "$r_stage/other" && printf 'x\n' >"$r_stage/other/file" &&
                tar -czf "$r_dir/$r_archive" -C "$r_stage" "$r_folder" other
            ;;
        dotdot)
            printf 'x\n' >"$r_stage/outside" &&
                tar --transform='s,^outside$,../outside,' -czf "$r_dir/$r_archive" \
                    -C "$r_stage" "$r_folder" outside 2>/dev/null
            ;;
        symlink)
            rm "$r_stage/$r_folder/lptr" && ln -s /bin/true "$r_stage/$r_folder/lptr" &&
                tar -czf "$r_dir/$r_archive" -C "$r_stage" "$r_folder"
            ;;
        no-lptr)
            rm "$r_stage/$r_folder/lptr" && tar -czf "$r_dir/$r_archive" -C "$r_stage" "$r_folder"
            ;;
        dash-folder)
            tar --transform="s,^$r_folder,-lptr," -czf "$r_dir/$r_archive" -C "$r_stage" "$r_folder"
            ;;
        inner-dotdot)
            printf 'x\n' >"$r_stage/outside" &&
                tar --transform="s,^outside\$,$r_folder/../outside," -czf "$r_dir/$r_archive" \
                    -C "$r_stage" "$r_folder" outside 2>/dev/null
            ;;
        dot-prefix) tar -czf "$r_dir/$r_archive" -C "$r_stage" "./$r_folder" ;;
        not-gzip) printf 'not an archive\n' >"$r_dir/$r_archive" ;;
        missing:*)
            rm "$r_stage/$r_folder/${r_kind#*:}" && tar -czf "$r_dir/$r_archive" -C "$r_stage" "$r_folder"
            ;;
        link:*)
            rm "$r_stage/$r_folder/${r_kind#*:}" &&
                ln -s "$r_stage/$r_folder/LICENSE-MIT" "$r_stage/$r_folder/${r_kind#*:}" &&
                tar -czf "$r_dir/$r_archive" -C "$r_stage" "$r_folder"
            ;;
        fifo:*)
            rm "$r_stage/$r_folder/${r_kind#*:}" && mkfifo "$r_stage/$r_folder/${r_kind#*:}" &&
                tar -czf "$r_dir/$r_archive" -C "$r_stage" "$r_folder"
            ;;
    esac || { why="cannot make the archive $r_archive ($r_kind)"; return 1; }
    sum=$(sha256sum <"$r_dir/$r_archive") || return 1
    printf '%s  %s\n' "${sum%% *}" "$r_archive" >>"$r_dir/SHA256SUMS"
    sum=$(sha256sum <"$rendered") || return 1
    printf '%s  %s\n' "${sum%% *}" install.sh >>"$r_dir/SHA256SUMS"
}

# Run the install script through stdin under $shell, in the case folder.
# Keep the exit code in $status, and the output in $cdir/out and $cdir/err.
# With x_sysctl set, the run gets a new user and mount namespace. The
# file $x_sysctl is mounted over /usr/sbin/sysctl in it only. The run is
# then root of the namespace. GNU tar as root keeps the owner of each file
# of the archive. That owner is not in the namespace. So TAR_OPTIONS
# turns this off for such a run only.
run_install() {
    cd "$cdir" || return 1
    ${x_sysctl:+unshare --user --map-root-user --mount sh "$work/bind-sysctl.sh" "$x_sysctl"} \
        timeout -k 5 60 env -i \
        ${x_home:+"HOME=$x_home"} \
        "TMPDIR=$x_tmp" \
        "PATH=$fakebin:${x_path:-$PATH}" \
        "CURL_CA_BUNDLE=$work/cert.pem" \
        ${base:+"LPTR_INSTALL_BASE_URL=$base"} \
        ${x_version:+"LPTR_VERSION=$x_version"} \
        ${x_install_dir:+"LPTR_INSTALL_DIR=$x_install_dir"} \
        ${x_data_home:+"XDG_DATA_HOME=$x_data_home"} \
        ${x_standin_exit:+"STANDIN_EXIT=$x_standin_exit"} \
        ${x_standin_fail:+"STANDIN_FAIL=$x_standin_fail"} \
        ${x_sysctl:+"TAR_OPTIONS=--no-same-owner"} \
        "$shell_path" -s -- "$@" <"$script" >"$cdir/out" 2>"$cdir/err"
    status=$?
    cd "$work" || return 1
}

# A list of each path below the folder $1, with the checksum of each file.
# With "files" as $2, the list has the files only.
snapshot() {
    (
        cd "$1" || exit 1
        if [ "${2:-}" = files ]; then
            find . ! -type d -print
        else
            find . -print
        fi | LC_ALL=C sort | while IFS= read -r path; do
            if [ -f "$path" ] && [ ! -L "$path" ]; then
                printf '%s %s\n' "$path" "$(cksum <"$path")"
            else
                printf '%s\n' "$path"
            fi
        done
    )
}

# Keep the state of the home before a run. home_same compares it after.
keep_home() {
    snapshot "$home" ${1:+"$1"} >"$cdir/home-before"
    keep_kind=${1:-}
}

home_same() {
    snapshot "$home" ${keep_kind:+"$keep_kind"} >"$cdir/home-after"
    if ! cmp -s "$cdir/home-before" "$cdir/home-after"; then
        why="$1: the home changed: $(diff "$cdir/home-before" "$cdir/home-after" | tr '\n' ' ')"
        return 1
    fi
}

want() {
    if [ "$status" -ne "$1" ]; then
        why="$2: exit $status, expected $1; stderr: $(head -c 400 "$cdir/err" | tr '\n' ' ')"
        return 1
    fi
}

has_err() {
    if ! grep -F -q -e "$1" "$cdir/err"; then
        why="$2: stderr does not hold \"$1\": $(head -c 400 "$cdir/err" | tr '\n' ' ')"
        return 1
    fi
}

has_out() {
    if ! grep -F -q -e "$1" "$cdir/out"; then
        why="$2: stdout does not hold \"$1\": $(head -c 600 "$cdir/out" | tr '\n' ' ')"
        return 1
    fi
}

lacks_out() {
    if grep -F -q -e "$1" "$cdir/out"; then
        why="$2: stdout holds \"$1\""
        return 1
    fi
}

one_err_line() {
    lines=$(grep -c '' "$cdir/err")
    if [ "$lines" -ne 1 ]; then
        why="$1: stderr has $lines lines, not one: $(head -c 400 "$cdir/err" | tr '\n' ' ')"
        return 1
    fi
}

tmp_empty() {
    left=$(find "$x_tmp" -mindepth 1 2>/dev/null)
    if [ -n "$left" ]; then
        why="$1: the temporary folder keeps $(printf '%s' "$left" | tr '\n' ' ')"
        return 1
    fi
}

not_run() {
    if [ -e "$args_log" ]; then
        why="$1: the stand-in ran: $(tr '\n' ' ' <"$args_log")"
        return 1
    fi
}

# The server got no request below the served folder $name.
no_request() {
    if grep -F -q -e " /$name/" -e " /to-http/$name/" "$server_log"; then
        why="$1: the server got a request for $name"
        return 1
    fi
}

# Run the case function $1 under dash and under bash, each in a new case
# folder.
each_shell() {
    for shell in dash bash; do
        if [ "$shell" = dash ]; then
            shell_path=$dash_path
        else
            shell_path=$bash_path
        fi
        if ! new_case || ! "$1"; then
            why="[$shell] $why"
            return 1
        fi
    done
}

# A stop before the install gives exit 1 and the message. It changes
# nothing below the home, leaves no temporary file, and runs no stand-in.
stopped() {
    want 1 "$2" && has_err "$1" "$2" && home_same "$2" && tmp_empty "$2" && not_run "$2"
}

# A stop after the new lptr wrote the completion scripts gives exit 1
# and the message. It leaves no new file below the home and no temporary
# file. It runs no upgrade step.
stopped_late() {
    want 1 "$2" && has_err "$1" "$2" && home_same "$2" && tmp_empty "$2" || return 1
    if grep -F -q -e service "$args_log"; then
        why="$2: the upgrade step ran"
        return 1
    fi
}

# The state of a good install with the default folders.
installed() {
    want 0 "$1" || return 1
    for file in .local/bin/lptr .local/share/bash-completion/completions/lptr \
        .local/share/fish/vendor_completions.d/lptr.fish .local/share/zsh/site-functions/_lptr \
        .local/share/man/man1/lptr.1; do
        if [ ! -f "$home/$file" ]; then
            why="$1: no file $file"
            return 1
        fi
    done
    if [ ! -x "$home/.local/bin/lptr" ]; then
        why="$1: lptr is not executable"
        return 1
    fi
    for file in "bash completion:.local/share/bash-completion/completions/lptr" \
        "fish completion:.local/share/fish/vendor_completions.d/lptr.fish" \
        "zsh completion:.local/share/zsh/site-functions/_lptr" "manual page:.local/share/man/man1/lptr.1"; do
        if ! grep -F -q -e "The ${file%%:*} of the archive of" "$home/${file#*:}"; then
            why="$1: ${file#*:} is not the ${file%%:*} of the archive"
            return 1
        fi
    done
    tmp_empty "$1"
}

wrong_checksum_case() {
    make_release 9.8.7 x86_64-unknown-linux-gnu || return 1
    sums=$served/$name/v9.8.7/SHA256SUMS
    other=$(printf 'another file\n' | sha256sum)
    if ! sed "s/^[0-9a-f]*  lptr-/${other%% *}  lptr-/" "$sums" >"$sums.new" ||
        ! mv "$sums.new" "$sums"; then
        why="cannot change SHA256SUMS"
        return 1
    fi
    keep_home
    run_install
    stopped "differs from SHA256SUMS" "a new home" && one_err_line "a new home" || return 1
    mkdir -p "$home/.local/bin" && printf 'the bytes of an installed lptr\n' >"$home/.local/bin/lptr" ||
        return 1
    keep_home
    run_install
    stopped "differs from SHA256SUMS" "an installed lptr" && one_err_line "an installed lptr"
}

a_wrong_checksum_leaves_no_file() {
    each_shell wrong_checksum_case
}

unknown_platform_case() {
    for pair in Linux:riscv64 FreeBSD:x86_64 Darwin:i386; do
        set_uname "${pair%%:*}" "${pair#*:}" || return 1
        keep_home
        run_install
        stopped "no release archive exists" "$pair" && one_err_line "$pair" &&
            no_request "$pair" || return 1
    done
}

an_unknown_platform_stops() {
    each_shell unknown_platform_case
}

old_glibc_case() {
    make_release 9.8.7 x86_64-unknown-linux-gnu || return 1
    for case in "2.31:has glibc 2.31" "2.34:has glibc 2.34"; do
        set_ldd_version "${case%%:*}" || return 1
        keep_home
        run_install
        stopped "${case#*:}; lptr needs glibc 2.35 or later" "glibc ${case%%:*}" &&
            one_err_line "glibc ${case%%:*}" && no_request "glibc ${case%%:*}" || return 1
    done
    set_ldd_musl || return 1
    keep_home
    run_install
    stopped "has the musl C library" "musl" && one_err_line "musl" && no_request "musl" || return 1
    set_ldd_text "ldd: a text with no version" || return 1
    keep_home
    run_install
    stopped "ldd names no glibc version" "no version" && one_err_line "no version" || return 1
    make_toolbin && x_path=$toolbin && rm "$fakebin/ldd" || return 1
    keep_home
    run_install
    stopped "ldd is missing" "no ldd" && one_err_line "no ldd" || return 1
    # The floor itself passes.
    x_path=
    write_fakes && set_ldd_version 2.35 || return 1
    run_install
    installed "glibc 2.35"
}

an_old_glibc_stops() {
    each_shell old_glibc_case
}

old_macos_case() {
    set_uname Darwin arm64 && make_release 9.8.7 aarch64-apple-darwin || return 1
    for case in "12.7:runs macOS 12.7" ":cannot read the macOS version" "x:cannot read the macOS version" \
        "13.x:cannot read the macOS version"; do
        set_sw_vers "${case%%:*}" || return 1
        keep_home
        run_install
        stopped "${case#*:}" "macOS '${case%%:*}'" && one_err_line "macOS '${case%%:*}'" &&
            no_request "macOS '${case%%:*}'" || return 1
    done
    # The floor itself passes.
    set_sw_vers 13.0 || return 1
    run_install
    installed "macOS 13.0"
}

an_old_macos_stops() {
    each_shell old_macos_case
}

folder_off_the_path_case() {
    make_release 9.8.7 x86_64-unknown-linux-gnu || return 1
    run_install
    installed "off the path" &&
        has_out "The folder $home/.local/bin is not on PATH." "off the path" &&
        has_out "  export PATH=\"$home/.local/bin:\$PATH\"" "off the path" &&
        has_out "  fpath=(\"$home/.local/share/zsh/site-functions\" \$fpath)" "off the path" || return 1
    x_path=$home/.local/bin:$PATH
    run_install
    installed "on the path" &&
        lacks_out "is not on PATH" "on the path" &&
        has_out "  fpath=(\"$home/.local/share/zsh/site-functions\" \$fpath)" "on the path" || return 1
    # A folder whose name starts with the install folder is another folder.
    x_path=$home/.local/bin2:$PATH
    run_install
    installed "a longer folder on the path" &&
        has_out "The folder $home/.local/bin is not on PATH." "a longer folder on the path"
}

a_folder_off_the_path_prints_the_line() {
    each_shell folder_off_the_path_case
}

no_shell_file_case() {
    make_release 9.8.7 x86_64-unknown-linux-gnu || return 1
    mkdir -p "$home/.config/fish" || return 1
    for file in .profile .bashrc .bash_profile .bash_login .zshrc .zprofile .zshenv .config/fish/config.fish; do
        printf '# the text of %s\n' "$file" >"$home/$file" || return 1
    done
    run_install
    installed "shell files" || return 1
    (cd "$home" && find . -type f | LC_ALL=C sort) >"$cdir/files"
    LC_ALL=C sort >"$cdir/expected" <<'EOF'
./.bash_login
./.bash_profile
./.bashrc
./.config/fish/config.fish
./.local/bin/lptr
./.local/share/bash-completion/completions/lptr
./.local/share/fish/vendor_completions.d/lptr.fish
./.local/share/man/man1/lptr.1
./.local/share/zsh/site-functions/_lptr
./.profile
./.zprofile
./.zshenv
./.zshrc
EOF
    if ! cmp -s "$cdir/expected" "$cdir/files"; then
        why="the files below the home differ: $(diff "$cdir/expected" "$cdir/files" | tr '\n' ' ')"
        return 1
    fi
    for file in .profile .bashrc .bash_profile .bash_login .zshrc .zprofile .zshenv .config/fish/config.fish; do
        if [ "$(cat "$home/$file")" != "# the text of $file" ]; then
            why="the shell file $file changed"
            return 1
        fi
    done
}

no_shell_file_is_edited() {
    each_shell no_shell_file_case
}

# Run the cut copy in $cdir/cut.sh with the argument --version 9.8.6. The
# copy must run nothing. It makes no request, no file below the home,
# and no temporary file. It does not start the stand-in. $1 names the copy.
cut_runs_nothing() {
    script=$cdir/cut.sh
    run_install --version 9.8.6
    if [ "$status" -eq 124 ] || [ "$status" -eq 137 ]; then
        why="$1 did not end in 60 s"
        return 1
    fi
    if [ -n "$(ls -A "$home")" ]; then
        why="$1 wrote $(cd "$home" && find . | tr '\n' ' ')"
        return 1
    fi
    tmp_empty "$1" && not_run "$1" && no_request "$1"
}

cut_copy_case() {
    make_release 9.8.7 x86_64-unknown-linux-gnu || return 1
    # A cut at each line end.
    total=$(grep -c '' "$rendered")
    n=1
    while [ "$n" -lt "$total" ]; do
        head -n "$n" "$rendered" >"$cdir/cut.sh" || return 1
        cut_runs_nothing "the copy of $n lines" || return 1
        n=$((n + 1))
    done
    # A cut at each byte of the last 200 bytes. A copy without only the
    # last line end holds each command, so the test starts at 2 bytes.
    size=$(wc -c <"$rendered")
    k=2
    while [ "$k" -le 200 ]; do
        head -c "$((size - k))" "$rendered" >"$cdir/cut.sh" || return 1
        cut_runs_nothing "the copy without its last $k bytes" || return 1
        k=$((k + 1))
    done
    # The whole copy, and the copy without only its last line end, download
    # and install.
    for kind in whole no-last-line-end; do
        rm -rf "$home" && mkdir "$home" || return 1
        if [ "$kind" = whole ]; then
            script=$rendered
        else
            head -c "$((size - 1))" "$rendered" >"$cdir/cut.sh" || return 1
            script=$cdir/cut.sh
        fi
        run_install
        installed "the copy $kind" || return 1
        if ! grep -F -q -e " /$name/v9.8.7/SHA256SUMS" "$server_log"; then
            why="the copy $kind made no request"
            return 1
        fi
    done
}

a_cut_copy_runs_nothing() {
    each_shell cut_copy_case
}

# A good install with each default, in one shell. The curl configuration
# file of the person is not read.
good_install_case() {
    make_release 9.8.7 x86_64-unknown-linux-gnu || return 1
    printf 'write-out = "the curl configuration file was read\\n"\n' >"$home/.curlrc" || return 1
    run_install
    installed "$shell" && lacks_out "the curl configuration file was read" "$shell" &&
        has_out "Installed lptr 9.8.7 at $home/.local/bin/lptr" "$shell" &&
        has_out "stand-in: service upgrade" "$shell" || return 1
    printf '%s\n' "--version stdin=closed" "service upgrade" >"$cdir/args-expected"
    if ! cmp -s "$cdir/args-expected" "$args_log"; then
        why="$shell: the stand-in got other calls: $(tr '\n' ' ' <"$args_log")"
        return 1
    fi
    if [ "$("$home/.local/bin/lptr" --version)" != "lptr 9.8.7+0123456ab" ]; then
        why="$shell: the installed lptr prints another version line"
        return 1
    fi
    if [ "$(grep -c '' "$fakebin/curl-args")" -ne 2 ]; then
        why="$shell: the stand-in curl did not run two times"
        return 1
    fi
    # The time limits of each download, and no limit of the total time. The
    # next option ends the last value, so 600 does not match 60.
    if [ "$(grep -c -F -e '--connect-timeout 30 --speed-limit 1024 --speed-time 60 --output ' \
        "$fakebin/curl-args")" -ne 2 ] || grep -q -e '--max-time' -e ' -m ' "$fakebin/curl-args"; then
        why="$shell: the curl calls have other time limits: $(tr '\n' ' ' <"$fakebin/curl-args")"
        return 1
    fi
}

the_script_runs_under_dash() {
    shell=dash
    shell_path=$dash_path
    new_case && good_install_case
}

the_script_runs_under_bash() {
    shell=bash
    shell_path=$bash_path
    new_case && good_install_case
}

each_system_case() {
    for target in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu armv7-unknown-linux-gnueabihf \
        aarch64-apple-darwin x86_64-apple-darwin; do
        make_release 9.8.7 "$target" || return 1
    done
    for case in Linux:x86_64:no:x86_64-unknown-linux-gnu Linux:aarch64:no:aarch64-unknown-linux-gnu \
        Linux:armv7l:no:armv7-unknown-linux-gnueabihf Darwin:arm64:no:aarch64-apple-darwin \
        Darwin:x86_64:no:x86_64-apple-darwin Darwin:x86_64:yes:aarch64-apple-darwin; do
        system=${case%%:*}
        rest=${case#*:}
        cpu=${rest%%:*}
        rest=${rest#*:}
        rosetta=${rest%%:*}
        target=${rest#*:}
        rm -rf "$home" && mkdir "$home" || return 1
        set_uname "$system" "$cpu" && set_rosetta "$rosetta" || return 1
        run_install
        installed "$case" || return 1
        if ! grep -F -q -e "# The stand-in lptr of $target." "$home/.local/bin/lptr"; then
            why="$case: the installed lptr is not the file of $target"
            return 1
        fi
        if ! grep -F -q -e "of the archive of $target" "$home/.local/share/zsh/site-functions/_lptr"; then
            why="$case: the zsh completion is not the file of $target"
            return 1
        fi
    done
}

each_system_gets_its_archive() {
    each_shell each_system_case
}

version_option_case() {
    make_release 9.8.7 x86_64-unknown-linux-gnu && make_release 9.8.6-rc.1 x86_64-unknown-linux-gnu ||
        return 1
    # Each case: LPTR_VERSION, the value of --version, the installed version.
    for case in "|9.8.6-rc.1|9.8.6-rc.1" "9.8.6-rc.1||9.8.6-rc.1" \
        "9.8.7|9.8.6-rc.1|9.8.6-rc.1" "||9.8.7"; do
        x_version=${case%%|*}
        rest=${case#*|}
        option=${rest%|*}
        expected=${rest#*|}
        if [ -n "$option" ]; then
            run_install --version "$option"
        else
            run_install
        fi
        installed "'$case'" || return 1
        if [ "$("$home/.local/bin/lptr" --version)" != "lptr $expected+0123456ab" ]; then
            why="'$case': the installed lptr is not version $expected"
            return 1
        fi
    done
}

the_version_option_selects_the_version() {
    each_shell version_option_case
}

bad_argument_case() {
    make_release 9.8.7 x86_64-unknown-linux-gnu || return 1
    keep_home
    run_install --version
    stopped "the option --version needs a version" "--version alone" && one_err_line "--version alone" ||
        return 1
    for value in 1.2 v9.8.7 9.8.7-beta.1 "9.8.7;true" "9.8.7 9.8.7" "../9.8.7"; do
        run_install --version "$value"
        stopped "does not have the form" "--version '$value'" &&
            one_err_line "--version '$value'" && no_request "--version '$value'" || return 1
    done
    x_version="9.8.7
9.8.7"
    run_install
    stopped "must have the form" "a version with a new line" && no_request "a version with a new line" ||
        return 1
    x_version=
    run_install --bogus
    stopped "unknown argument --bogus" "--bogus" && one_err_line "--bogus" || return 1
    # The source copy holds the placeholder, not a version.
    script=$root/install.sh
    run_install
    stopped "holds no release version" "the source copy" && no_request "the source copy"
}

a_bad_argument_stops() {
    each_shell bad_argument_case
}

missing_home_case() {
    x_home=
    run_install
    want 1 "no HOME" && has_err "HOME is not set" "no HOME" && tmp_empty "no HOME" &&
        no_request "no HOME" && not_run "no HOME"
}

a_missing_home_stops() {
    each_shell missing_home_case
}

failed_download_case() {
    make_release 9.8.7 x86_64-unknown-linux-gnu || return 1
    keep_home
    x_version=9.9.9
    run_install
    stopped "cannot download $base/v9.9.9/lptr-9.9.9-x86_64-unknown-linux-gnu.tar.gz" "no release" ||
        return 1
    x_version=
    rm "$served/$name/v9.8.7/SHA256SUMS" || return 1
    run_install
    stopped "cannot download $base/v9.8.7/SHA256SUMS" "no SHA256SUMS"
}

a_failed_download_stops() {
    each_shell failed_download_case
}

redirect_case() {
    make_release 9.8.7 x86_64-unknown-linux-gnu || return 1
    base=https://127.0.0.1:$tls_port/to-http/$name
    keep_home
    run_install
    stopped "cannot download" "a redirect to http" || return 1
    if ! grep -F -q -e "https GET /to-http/$name/" "$server_log"; then
        why="the redirect test made no request"
        return 1
    fi
    if grep -F -q -e "http GET /$name/" "$server_log"; then
        why="curl followed the redirect to http"
        return 1
    fi
}

a_redirect_to_http_is_refused() {
    each_shell redirect_case
}

http_address_case() {
    make_release 9.8.7 x86_64-unknown-linux-gnu || return 1
    base=http://127.0.0.1:$plain_port/$name
    keep_home
    run_install
    stopped "LPTR_INSTALL_BASE_URL must start with https://" "an http address" &&
        one_err_line "an http address" && no_request "an http address"
}

an_http_address_is_refused() {
    each_shell http_address_case
}

# Replace SHA256SUMS of the release 9.8.7 with the lines in $1. The text
# @SUM@ stands for the SHA-256 value of the archive, and @NAME@ for its name.
write_sums() {
    sums=$served/$name/v9.8.7/SHA256SUMS
    archive=lptr-9.8.7-x86_64-unknown-linux-gnu.tar.gz
    sum=$(sha256sum <"$served/$name/v9.8.7/$archive") || return 1
    printf '%s\n' "$1" | sed -e "s/@SUM@/${sum%% *}/g" -e "s/@NAME@/$archive/g" >"$sums"
}

sums_case() {
    make_release 9.8.7 x86_64-unknown-linux-gnu || return 1
    upper=$(sha256sum <"$served/$name/v9.8.7/lptr-9.8.7-x86_64-unknown-linux-gnu.tar.gz" | tr 'a-f' 'A-F')
    for case in \
        "0 lines:@SUM@  install.sh" \
        "2 lines:@SUM@  @NAME@
@SUM@  @NAME@" \
        "no SHA-256 value:${upper%% *}  @NAME@" \
        "no SHA-256 value:0@SUM@  @NAME@" \
        "0 lines:\$(touch \"\$HOME/ran\")  @NAME@" \
        "no SHA-256 value:\$(touch\$IFS\$HOME/ran)  @NAME@" \
        "0 lines:@SUM@  @NAME@;\$(touch \"\$HOME/ran\")" \
        "0 lines:@SUM@  ./@NAME@"; do
        write_sums "${case#*:}" || return 1
        keep_home
        run_install
        stopped "${case%%:*}" "SHA256SUMS '${case#*:}'" && one_err_line "SHA256SUMS '${case#*:}'" || return 1
    done
    # The binary form of sha256sum with "*" passes.
    write_sums "@SUM@ *@NAME@" || return 1
    run_install
    installed "the binary form"
}

a_checksum_file_without_one_good_line_stops() {
    each_shell sums_case
}

archive_form_case() {
    for case in "two-folders:holds a name outside the folder" \
        "dotdot:holds a name outside the folder" \
        "symlink:is not a plain file" \
        "no-lptr:holds no lptr-9.8.7-x86_64-unknown-linux-gnu/lptr" \
        "dash-folder:holds a name outside the folder lptr-9.8.7-x86_64-unknown-linux-gnu" \
        "not-gzip:cannot read the archive"; do
        rm -rf "${served:?}/${name:?}" "$cdir/stage" || return 1
        make_release 9.8.7 x86_64-unknown-linux-gnu "${case%%:*}" || return 1
        keep_home
        run_install
        stopped "${case#*:}" "${case%%:*}" || return 1
    done
}

an_archive_of_another_form_stops() {
    each_shell archive_form_case
}

# The members that the script installs, below the top folder.
members="lptr lptr.1 completions/lptr.bash completions/lptr.fish completions/_lptr"

# Each kind in $1 for each member stops the script before a run of the
# stand-in. The home does not change.
member_kind_case() {
    for kind in $1; do
        for member in $members; do
            case $kind in
                missing) expected="holds no lptr-9.8.7-x86_64-unknown-linux-gnu/$member" ;;
                *) expected="$member in the archive lptr-9.8.7-x86_64-unknown-linux-gnu.tar.gz is not a plain file" ;;
            esac
            rm -rf "${served:?}/${name:?}" "$cdir/stage" || return 1
            make_release 9.8.7 x86_64-unknown-linux-gnu "$kind:$member" || return 1
            keep_home
            run_install
            stopped "$expected" "$kind $member" && one_err_line "$kind $member" || return 1
        done
    done
}

missing_member_case() {
    member_kind_case missing
}

a_missing_member_stops() {
    each_shell missing_member_case
}

other_kind_case() {
    member_kind_case "link fifo"
}

a_member_that_is_a_link_or_another_kind_stops() {
    each_shell other_kind_case
}

outside_case() {
    for kind in two-folders dotdot inner-dotdot dot-prefix dash-folder; do
        rm -rf "${served:?}/${name:?}" "$cdir/stage" || return 1
        make_release 9.8.7 x86_64-unknown-linux-gnu "$kind" || return 1
        keep_home
        run_install
        stopped "holds a name outside the folder lptr-9.8.7-x86_64-unknown-linux-gnu" "$kind" || return 1
        # GNU tar adds its own line for a name with "../" when it lists the
        # archive.
        case $kind in
            dotdot | inner-dotdot) ;;
            *) one_err_line "$kind" || return 1 ;;
        esac
    done
}

a_member_outside_the_folder_stops() {
    each_shell outside_case
}

missing_tool_case() {
    make_release 9.8.7 x86_64-unknown-linux-gnu || return 1
    for case in "curl:the tool curl is missing" "tar:the tool tar is missing" \
        "mktemp:the tool mktemp is missing" "grep:the tool grep is missing" \
        "sha256sum shasum:the tool sha256sum or shasum is missing"; do
        # shellcheck disable=SC2086 # Each word is one tool.
        make_toolbin ${case%%:*} && write_fakes || return 1
        if [ "${case%%:*}" = curl ]; then
            rm "$fakebin/curl" || return 1
        fi
        x_path=$toolbin
        keep_home
        run_install
        stopped "${case#*:}" "without ${case%%:*}" && one_err_line "without ${case%%:*}" &&
            no_request "without ${case%%:*}" || return 1
    done
    # With each tool, the short PATH installs, also with shasum only.
    make_toolbin && write_fakes && x_path=$toolbin || return 1
    run_install
    installed "each tool" || return 1
    rm -rf "$home" && mkdir "$home" && make_toolbin sha256sum && x_path=$toolbin || return 1
    run_install
    installed "shasum only"
}

a_missing_tool_stops() {
    each_shell missing_tool_case
}

temporary_folder_case() {
    make_release 9.8.7 x86_64-unknown-linux-gnu || return 1
    x_tmp=$cdir/absent
    keep_home
    run_install
    want 1 "no TMPDIR" && has_err "cannot make a temporary folder" "no TMPDIR" &&
        home_same "no TMPDIR" && no_request "no TMPDIR"
}

a_temporary_folder_that_cannot_be_made_stops() {
    each_shell temporary_folder_case
}

unwritable_case() {
    if [ "$(id -u)" -eq 0 ]; then
        why="the test cannot make a folder that root cannot write"
        return 1
    fi
    make_release 9.8.7 x86_64-unknown-linux-gnu || return 1
    for case in "install-ro:cannot write lptr in the folder $home/ro" \
        "install-ro-bin:cannot write lptr in the folder $home/ro/bin" \
        "data-ro:cannot write the bash completion script" \
        "fish-ro:cannot write the fish completion script" \
        "zsh-ro:cannot write the zsh completion script" \
        "man-ro:cannot write the manual page in the folder $home/x/share/man/man1"; do
        chmod -R u+w "$home" && rm -rf "$home" && mkdir "$home" || return 1
        x_install_dir=
        x_data_home=
        case ${case%%:*} in
            install-ro) mkdir "$home/ro" && x_install_dir=$home/ro ;;
            install-ro-bin) mkdir "$home/ro" && x_install_dir=$home/ro/bin ;;
            data-ro) mkdir "$home/ro" && x_data_home=$home/ro ;;
            fish-ro) mkdir -p "$home/.local/share/fish" ;;
            zsh-ro) mkdir -p "$home/.local/share/zsh" ;;
            man-ro) mkdir -p "$home/x/share" && x_install_dir=$home/x/bin ;;
        esac || return 1
        for folder in "$home/ro" "$home/.local/share/fish" "$home/.local/share/zsh" "$home/x/share"; do
            if [ -d "$folder" ]; then
                chmod 555 "$folder" || return 1
            fi
        done
        keep_home files
        run_install
        # The line of mkdir or mktemp stays beside the reason line.
        stopped_late "${case#*:}" "${case%%:*}" || return 1
    done
    chmod -R u+w "$home"
}

a_folder_that_cannot_be_written_stops() {
    each_shell unwritable_case
}

broken_program_case() {
    make_release 9.8.7 x86_64-unknown-linux-gnu || return 1
    mkdir -p "$home/.local/bin" && printf 'the bytes of an installed lptr\n' >"$home/.local/bin/lptr" ||
        return 1
    # A failed start of --version stops the script before each other call.
    x_standin_fail=version
    rm -f "$args_log"
    keep_home
    run_install
    want 1 version && has_err "does not run on this system" version && one_err_line version &&
        has_err "or the temporary folder $x_tmp/lptr-install." version &&
        has_err "does not allow programs; you can set TMPDIR to a folder that allows programs" version &&
        home_same version && tmp_empty version || return 1
    printf '%s\n' "--version stdin=closed" >"$cdir/args-expected"
    if ! cmp -s "$cdir/args-expected" "$args_log"; then
        why="version: the stand-in got other calls: $(tr '\n' ' ' <"$args_log")"
        return 1
    fi
}

a_new_program_that_does_not_run_stops() {
    each_shell broken_program_case
}

exit_code_case() {
    make_release 9.8.7 x86_64-unknown-linux-gnu || return 1
    x_standin_exit=3
    run_install
    want 3 "the step exits 3" && has_out "stand-in: service upgrade" "the step exits 3" &&
        tmp_empty "the step exits 3" || return 1
    if [ ! -x "$home/.local/bin/lptr" ]; then
        why="the step exits 3: lptr is not installed"
        return 1
    fi
}

the_exit_code_of_the_upgrade_step_is_kept() {
    each_shell exit_code_case
}

# End the recorded process group of the signal test with KILL, and reap
# its first process.
end_group() {
    kill -s KILL -- "-$group_pid" 2>/dev/null
    wait "$group_pid" 2>/dev/null
    group_pid=
}

folder_variables_case() {
    make_release 9.8.7 x86_64-unknown-linux-gnu || return 1
    # A relative install folder is below the folder where the script runs.
    x_install_dir=apps
    run_install
    want 0 "a relative folder" &&
        has_out "Installed lptr 9.8.7 at $cdir/apps/lptr" "a relative folder" &&
        has_out "The install folder $cdir/apps does not have the name bin" "a relative folder" ||
        return 1
    if [ -e "$cdir/share" ]; then
        why="a relative folder: a manual page beside a folder that is not bin"
        return 1
    fi
    # A slash at the end does not hide the name bin.
    x_install_dir=$home/tools/bin/
    run_install
    want 0 "a folder with a slash" &&
        has_out "Installed lptr 9.8.7 at $home/tools/bin/lptr" "a folder with a slash" || return 1
    if [ ! -f "$home/tools/share/man/man1/lptr.1" ]; then
        why="a folder with a slash: no manual page in $home/tools/share/man/man1"
        return 1
    fi
    # XDG_DATA_HOME selects the data folder.
    x_install_dir=
    x_data_home=$home/data
    run_install
    want 0 "XDG_DATA_HOME" || return 1
    for file in bash-completion/completions/lptr fish/vendor_completions.d/lptr.fish \
        zsh/site-functions/_lptr; do
        if [ ! -f "$home/data/$file" ]; then
            why="XDG_DATA_HOME: no file $home/data/$file"
            return 1
        fi
    done
    # A relative XDG_DATA_HOME is ignored, and the default below the home
    # applies. The folder where the script runs gets no new path.
    for value in share -x; do
        rm -rf "$home" && mkdir "$home" || return 1
        x_data_home=$value
        keep_folder
        run_install
        installed "XDG_DATA_HOME '$value'" && same_folder "XDG_DATA_HOME '$value'" || return 1
    done
    x_data_home=
    # A relative HOME stops the script before a write.
    for value in home -home; do
        rm -rf "$home" && mkdir "$home" || return 1
        x_home=$value
        rm -f "$args_log"
        keep_home
        keep_folder
        run_install
        stopped "HOME is $value; it must start with /" "HOME '$value'" &&
            one_err_line "HOME '$value'" && same_folder "HOME '$value'" || return 1
    done
}

# Keep the names in the case folder, the folder where the script runs.
# same_folder compares them after a run. A run can add out, err, the log
# of the stand-in, and the two lists of home_same.
keep_folder() {
    { (cd "$cdir" && find . -mindepth 1 -maxdepth 1) && printf './%s\n' args.log err out home-before home-after; } |
        LC_ALL=C sort -u >"$dir/$shell-names-before"
}

same_folder() {
    (cd "$cdir" && find . -mindepth 1 -maxdepth 1) | LC_ALL=C sort >"$dir/$shell-names-after"
    if ! comm -13 "$dir/$shell-names-before" "$dir/$shell-names-after" >"$dir/$shell-names-new" ||
        [ -s "$dir/$shell-names-new" ]; then
        why="$1: the folder $cdir has new names: $(tr '\n' ' ' <"$dir/$shell-names-new")"
        return 1
    fi
}

the_folder_variables_are_kept() {
    each_shell folder_variables_case
}

# Return 0 when the process $1 leads its own process group.
own_group() {
    [ "$(ps -o pgid= -p "$1" 2>/dev/null | tr -d ' ')" = "$1" ]
}

# Start install.sh under $shell_path in its own process group. Set
# group_pid. The child calls setsid after the fork, so ps can show the
# old group for a short time. The test waits up to 5 s for the new group.
start_group() {
    setsid env -i "HOME=$home" "TMPDIR=$tmp" "PATH=$fakebin:$PATH" \
        "CURL_CA_BUNDLE=$work/cert.pem" "LPTR_INSTALL_BASE_URL=$base" \
        "$shell_path" -s <"$script" >"$cdir/out" 2>"$cdir/err" &
    group_pid=$!
    if ! wait_for 50 own_group "$group_pid"; then
        group=$(ps -o pgid= -p "$group_pid" | tr -d ' ')
        why="the install run $group_pid is in the group $group, not its own, after 5 s"
        kill -s KILL "$group_pid" 2>/dev/null
        end_group
        return 1
    fi
}

# Wait up to 20 s for the end of the group run, and keep its exit code in
# $status. $1 names the signal.
group_ended() {
    if ! wait_for 200 ended "$group_pid"; then
        why="the install run did not end in 20 s after $1"
        end_group
        return 1
    fi
    wait "$group_pid"
    status=$?
    group_pid=
}

# TERM to the process group during the download: the shell and curl end,
# and the trap removes the temporary folder.
signal_case() {
    name=slow-$name
    base=https://127.0.0.1:$tls_port/$name
    make_release 9.8.7 x86_64-unknown-linux-gnu || return 1
    keep_home
    start_group || return 1
    if ! wait_for 200 grep -F -q -e "GET /$name/v9.8.7/lptr-" "$server_log"; then
        why="the download did not start in 20 s"
        end_group
        return 1
    fi
    if [ -z "$(ls -A "$tmp")" ]; then
        why="no temporary folder during the download"
        end_group
        return 1
    fi
    kill -s TERM -- "-$group_pid"
    group_ended TERM || return 1
    want 143 "TERM" && home_same "TERM" && tmp_empty "TERM" && not_run "TERM"
}

a_signal_removes_the_temporary_files() {
    each_shell signal_case
}

# No temporary file beside a target stays below the home.
no_part_file() {
    left=$(find "$home" -name '.lptr-install.*')
    if [ -n "$left" ]; then
        why="$1: a temporary file stays: $(printf '%s' "$left" | tr '\n' ' ')"
        return 1
    fi
}

# Write a stand-in cp that marks its start, waits 30 s, and then copies.
write_slow_cp() {
    cat >"$fakebin/cp" <<EOF
#!/bin/sh
: >'$cdir/cp-started'
'$sleep_path' 30
exec '$cp_path' "\$@"
EOF
    chmod 755 "$fakebin/cp"
}

# Start the group run with the slow cp. Wait until the copy of lptr runs
# and its temporary file exists.
start_slow_copy() {
    make_release 9.8.7 x86_64-unknown-linux-gnu && write_slow_cp && start_group || return 1
    if ! wait_for 200 test -e "$cdir/cp-started"; then
        why="the copy did not start in 20 s"
        end_group
        return 1
    fi
    if [ -z "$(find "$home" -name '.lptr-install.*')" ]; then
        why="no temporary file beside the target during the copy"
        end_group
        return 1
    fi
}

# TERM to the process group during the copy: the trap removes the
# temporary file beside the target.
copy_signal_case() {
    start_slow_copy || return 1
    kill -s TERM -- "-$group_pid"
    group_ended TERM || return 1
    want 143 "TERM during the copy" && no_part_file "TERM during the copy" &&
        tmp_empty "TERM during the copy"
}

a_signal_during_the_copy_leaves_no_temporary_file() {
    each_shell copy_signal_case
}

# Send TERM to the process group during the copy. Send a second TERM to
# the shell only, while a slow stand-in rm runs in the cleanup. The cleanup ends its
# work: no temporary file or folder stays.
second_signal_case() {
    cat >"$fakebin/rm" <<EOF
#!/bin/sh
: >'$cdir/rm-started'
'$sleep_path' 2
exec '$rm_path' "\$@"
EOF
    chmod 755 "$fakebin/rm" && start_slow_copy || return 1
    kill -s TERM -- "-$group_pid"
    if ! wait_for 200 test -e "$cdir/rm-started"; then
        why="the cleanup did not start in 20 s"
        end_group
        return 1
    fi
    if ! alive "$group_pid"; then
        why="the install run ended before the second signal"
        end_group
        return 1
    fi
    kill -s TERM "$group_pid"
    group_ended "the second TERM" || return 1
    want 143 "a second TERM" && no_part_file "a second TERM" && tmp_empty "a second TERM"
}

a_second_signal_does_not_stop_the_cleanup() {
    each_shell second_signal_case
}

# A folder at one of the five targets stops the script before its first
# write below the home. A link to a folder does the same.
target_folder_case() {
    make_release 9.8.7 x86_64-unknown-linux-gnu || return 1
    for target in .local/bin/lptr link:.local/bin/lptr \
        .local/share/bash-completion/completions/lptr \
        .local/share/fish/vendor_completions.d/lptr.fish \
        .local/share/zsh/site-functions/_lptr .local/share/man/man1/lptr.1; do
        rm -rf "$home" && mkdir "$home" || return 1
        label=$target
        case $target in
            link:*)
                target=${target#link:}
                mkdir -p "$home/elsewhere" "$home/${target%/*}" &&
                    ln -s "$home/elsewhere" "$home/$target" || return 1
                ;;
            *) mkdir -p "$home/$target/inside" || return 1 ;;
        esac
        keep_home
        run_install
        stopped "the target $home/$target is a folder" "$label" && one_err_line "$label" &&
            no_request "$label" || return 1
    done
}

a_target_that_is_a_folder_stops() {
    each_shell target_folder_case
}

# The sysctl of PATH comes first. With no sysctl on PATH, the script runs
# /usr/sbin/sysctl. A stand-in that names an arm64 processor replaces that
# file in a namespace of the run. So the test needs unshare and mount.
system_sysctl_case() {
    set_uname Darwin x86_64 && make_release 9.8.7 aarch64-apple-darwin &&
        make_release 9.8.7 x86_64-apple-darwin || return 1
    printf '#!/bin/sh\necho "hw.optional.arm64: 1"\n' >"$cdir/system-sysctl" &&
        chmod 755 "$cdir/system-sysctl" && x_sysctl=$cdir/system-sysctl || return 1
    # The fake sysctl on PATH names no arm64 processor, and it comes first.
    run_install
    installed "sysctl on PATH" || return 1
    if ! grep -F -q -e "# The stand-in lptr of x86_64-apple-darwin." "$home/.local/bin/lptr"; then
        why="sysctl on PATH: the installed lptr is not the file of x86_64-apple-darwin"
        return 1
    fi
    # No sysctl on PATH: the system file names the arm64 processor.
    rm -rf "$home" && mkdir "$home" && make_toolbin && x_path=$toolbin &&
        rm "$fakebin/sysctl" || return 1
    run_install
    installed "no sysctl on PATH" || return 1
    if ! grep -F -q -e "# The stand-in lptr of aarch64-apple-darwin." "$home/.local/bin/lptr"; then
        why="no sysctl on PATH: the installed lptr is not the file of aarch64-apple-darwin"
        return 1
    fi
}

a_path_without_sysctl_uses_the_system_sysctl() {
    each_shell system_sysctl_case
}

# A server accepts the connection and sends nothing. The download stops
# after the connect time limit of 30 s, with a reason line.
stalled_server_case() {
    base=https://127.0.0.1:$stall_port/$name
    keep_home
    before=$(grep -c -x -F -e 'stall CONNECT' "$server_log")
    started=$(date +%s)
    run_install
    elapsed=$(($(date +%s) - started))
    stopped "cannot download $base/v9.8.7/" "a stalled server" || return 1
    if [ "$(grep -c -x -F -e 'stall CONNECT' "$server_log")" -le "$before" ]; then
        why="a stalled server: curl made no connection"
        return 1
    fi
    if [ "$elapsed" -lt 29 ] || [ "$elapsed" -gt 50 ]; then
        why="a stalled server: the run took $elapsed s, not 29 s to 50 s"
        return 1
    fi
}

a_stalled_server_stops_the_download() {
    each_shell stalled_server_case
}

# A 64-bit kernel names aarch64 also under a system of 32-bit programs.
word_size_case() {
    for target in aarch64-unknown-linux-gnu armv7-unknown-linux-gnueabihf; do
        make_release 9.8.7 "$target" || return 1
    done
    for case in 32:armv7-unknown-linux-gnueabihf 64:aarch64-unknown-linux-gnu; do
        rm -rf "$home" && mkdir "$home" || return 1
        set_uname Linux aarch64 && set_long_bit "${case%%:*}" || return 1
        run_install
        installed "aarch64 with $case" || return 1
        if ! grep -F -q -e "# The stand-in lptr of ${case#*:}." "$home/.local/bin/lptr"; then
            why="aarch64 with $case: the installed lptr is not the file of ${case#*:}"
            return 1
        fi
    done
}

a_32_bit_system_on_a_64_bit_kernel_gets_the_armv7_archive() {
    each_shell word_size_case
}

no_word_size_case() {
    make_release 9.8.7 aarch64-unknown-linux-gnu && make_release 9.8.7 armv7-unknown-linux-gnueabihf ||
        return 1
    set_uname Linux aarch64 || return 1
    for value in "" 16 "64 bit" x; do
        set_long_bit "$value" || return 1
        keep_home
        run_install
        stopped "cannot tell if the programs of this system are 32-bit or 64-bit" "getconf '$value'" &&
            one_err_line "getconf '$value'" && no_request "getconf '$value'" || return 1
    done
    # No getconf on PATH.
    make_toolbin && x_path=$toolbin && rm "$fakebin/getconf" || return 1
    keep_home
    run_install
    stopped "cannot tell if the programs of this system are 32-bit or 64-bit" "no getconf" &&
        one_err_line "no getconf" && no_request "no getconf" || return 1
    # Another processor does not need getconf.
    set_uname Linux x86_64 && make_release 9.8.7 x86_64-unknown-linux-gnu || return 1
    run_install
    installed "x86_64 with no getconf"
}

a_word_size_that_cannot_be_read_stops() {
    each_shell no_word_size_case
}

passed=0
failed=0
for test in $selected; do
    dir=$work/$test
    mkdir "$dir" || start_failed "cannot make $dir"
    why=
    if "$test"; then
        echo "pass $test"
        passed=$((passed + 1))
    else
        printf 'FAIL %s: %s\n' "$test" "${why:-no cause recorded}"
        failed=$((failed + 1))
    fi
done
echo "test-install: $passed passed, $failed failed"
if [ "$failed" -ne 0 ]; then
    exit 1
fi
