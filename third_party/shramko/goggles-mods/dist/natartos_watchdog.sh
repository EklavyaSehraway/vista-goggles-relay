#!/system/bin/sh
# Shramko Goggles Link: dead-man watchdog. Runs on the goggles, started detached by deploy (setsid),
# one per session; it does not survive a reboot (no boot hook). When the PC goes away (window closed,
# process killed, PC asleep or crashed, cable pulled) it brings the goggles back to their stock state by
# itself: stop the receiver, start the goggles' own dji_glasses again, /vendor read-only, SELinux back to
# enforcing (only at the address the session checked, only if the 4 bytes read exactly the permissive
# pattern, one single-byte write, read back, never a second write). Then it exits.
#
# A PC client = an ESTABLISHED TCP connection on the receiver port 42420 (0x A5B4) in /proc/net/tcp; adbd
# holds it for the PC program through `adb forward` and closes it when the program or the cable goes.
# adbd keeps that connection ESTABLISHED for as long as the USB link is up, even when nothing is behind it
# on the PC (the PC asleep or frozen, the PC's adb server dead): live gate 5, 2026-12-02.
# "Frames flowing" = a client is connected AND the receiver's read counter (/proc/<pid>/io rchar) changed.
# That counter includes the receiver's own reads of the goggles' head-tracking packets (about 100 a second,
# no PC needed), so "frames flowing" only means "a client is connected and the receiver reads something";
# with the link up it stays true without any PC. The stall rule below therefore cannot be relied on.
# The PC program touches natartos_watchdog.alive through adb every 5 s while it runs and its main loop
# makes progress (orchestrator/deadman.py KeepAlive); a killed program, a sleeping or stuck PC, a dead adb
# server or a pulled cable stop the touches. That keep-alive is the dead-man signal. It acts when:
#   - no keep-alive came for ALIVE_LOST s (default 45) once one was seen, or for GRACE s (default 90)
#     since its start if none ever came; this rule acts even while "frames flow": it is the one that covers
#     a sleeping or stuck PC and a dead adb server;
#   - the PC asked to stop (file natartos_watchdog.stop, written by the program as it is closed) and no
#     frames flow;
#   - a client was seen and none has been there for NOCLIENT s (default 20);
#   - a client was seen and the receiver process is gone on two ticks in a row (Back on the goggles: the
#     receiver runs with -b and ends itself; also a crash or a kill); this rule acts even with keep-alives;
#   - no client ever came within GRACE s (default 90: deploy and the first connect);
#   - a client is connected but its read counter did not change for STALL s (default 60).
# Each keep-alive also resets the no-client, first-client and stall counters, so encoder probes without a
# client (up to 25 s each) and pauses that send nothing never trip those rules while the program is there.
# A keep-alive after a gap of 15 s or more is logged once ("keep-alive back after N s"): the margin.
# The WD_* variables exist for the test harness only; deploy starts the script without them, except two
# (fix-tmp-order): WD_CLOSED=deploy|uninstall on goggles whose /data/local/tmp the root shell cannot even
# stat while SELinux is enforcing (deploy switched SELinux first there), and WD_TMPMODE=<octal> when deploy's
# chmod 777 changed that folder's mode. Both come from the start command, never from a file.
T=${WD_TMP:-/data/local/tmp}
CLOSED=${WD_CLOSED:-}
TMPMODE=${WD_TMPMODE:-}
PROC=${WD_PROC:-/proc}
KILL=${WD_KILL:-kill}
NOCLIENT=${WD_NOCLIENT:-20}
GRACE=${WD_GRACE:-90}
STALL=${WD_STALL:-60}
ALIVE_LOST=${WD_ALIVE_LOST:-45}
PORT_HEX=A5B4
PIDF=$T/natartos_watchdog.pid
LOG=$T/natartos_watchdog.log
STATEF=$T/natartos_watchdog.state
RESTORE=$T/natartos_watchdog.restore
STOPF=$T/natartos_watchdog.stop
ALIVEF=$T/natartos_watchdog.alive
INJECT_PID=$T/natartos_inject.pid
PERMISSIVE_WORD=0x01000000

log() { echo "$(date '+%H:%M:%S') $1" >> "$LOG"; }

# The command line as the shell's command substitution of cat gives it: the NUL bytes between the words are
# dropped, so `sh /x/inject.sh` arrives as `sh/x/inject.sh`. No tr here: toybox tr on the goggles spins
# forever when the process exits between the open and the read (live gate 4, 2026-12-02). Every pattern
# below needs no separator: `sh` glued to the path, the path at the very end. Glued is not yet checked on
# the goggles' sh, so each pattern also accepts one separator character there (`sh?/path`).
cmdline() { cat "$PROC/$1/cmdline" 2>/dev/null; }

is_watchdog() {
    case "$(cmdline "$1")" in *sh/*/natartos_watchdog.sh|*sh?/*/natartos_watchdog.sh) return 0;; esac
    return 1
}

# ESTABLISHED (st 01) connections whose local end is the receiver port
clients() {
    n=0
    while read -r sl loc rem st rest; do
        case "$loc $st" in *:$PORT_HEX\ 01) n=$((n + 1));; esac
    done < "$PROC/net/tcp"
    echo "$n"
}

# read counters of the receiver processes, as one string that changes when it reads anything (the PC's
# frames and also the goggles' own head-tracking packets: it changes with no PC at all)
rx() {
    s=
    for p in $(pidof eyepiece_bridge); do
        r=
        while read -r k v; do
            [ "$k" = rchar: ] && r=$v
        done < "$PROC/$p/io"
        s="$s $p:$r"
    done
    echo "$s"
}

inject_loops() {
    for p in $(pidof sh); do
        [ "$p" = "$$" ] && continue
        case "$(cmdline "$p")" in *sh/vendor/natartos/inject.sh|*sh?/vendor/natartos/inject.sh) echo "$p";; esac
    done
}

ours_glasses() {
    for p in $(pidof dji_glasses); do
        grep -q natartos "$PROC/$p/maps" 2>/dev/null && echo "$p"
    done
}

stock_glasses() {
    for p in $(pidof dji_glasses); do
        grep -q natartos "$PROC/$p/maps" 2>/dev/null || echo "$p"
    done
}

# hex value as 0x + upper-case digits, whatever case the prefix and digits came in
norm() { v=${1#0x}; v=${v#0X}; echo "0x$(echo "$v" | tr 'abcdef' 'ABCDEF')"; }

hex_ok() {
    case "$1" in
        0x*) r=${1#0x}
             [ -n "$r" ] || return 1
             case "$r" in *[!0-9A-F]*) return 1;; esac
             return 0;;
    esac
    return 1
}

restore_stock_ui() {
    loops=$(inject_loops)
    [ -n "$loops" ] && $KILL -9 $loops 2>/dev/null
    rm -f "$INJECT_PID"
    ours=$(ours_glasses)
    if [ -n "$ours" ]; then
        $KILL $ours 2>/dev/null
        i=0
        while [ $i -lt 5 ] && [ -n "$(ours_glasses)" ]; do sleep 1; i=$((i + 1)); done
        ours=$(ours_glasses)
        if [ -n "$ours" ]; then
            $KILL -9 $ours 2>/dev/null
            sleep 1
        fi
    fi
    [ "$(getprop init.svc.dji_glasses)" = running ] || start dji_glasses
    i=0
    while [ $i -lt 10 ]; do
        sleep 1
        if [ "$(getprop init.svc.dji_glasses)" = running ] && [ -n "$(stock_glasses)" ] \
                && [ -z "$(ours_glasses)" ] && [ -z "$(inject_loops)" ]; then
            log "the goggles run their own dji_glasses again"
            return 0
        fi
        i=$((i + 1))
    done
    log "WARNING: the goggles' own dji_glasses did not come back; power the goggles off and on"
    return 1
}

vendor_readonly() {
    mount -o remount,ro /vendor 2>/dev/null
    opts=$(mount | while read -r dev on mnt type fs o; do [ "$mnt" = /vendor ] && echo "$o"; done)
    case "$opts" in
        "(ro,"*|"(ro)") log "/vendor is read-only";;
        *) log "WARNING: /vendor could not be made read-only ($opts); it stays writable until power-off";;
    esac
}

restore_selinux() {
    if [ ! -f "$RESTORE" ]; then
        log "SELinux: no restore file (this session did not switch it, or the PC already set it back): nothing written"
        return 0
    fi
    read -r addr byte expect < "$RESTORE"
    rm -f "$RESTORE"            # used once: a second write can never come from this file
    addr=$(norm "$addr"); byte=$(norm "$byte"); expect=$(norm "$expect")
    if ! hex_ok "$addr" || ! hex_ok "$byte" || [ "$expect" != "$PERMISSIVE_WORD" ] \
            || [ "$(printf '0x%X' $((addr + 1)))" != "$byte" ]; then
        log "SELinux report (nothing written): restore file not valid (addr=$addr byte=$byte expect=$expect)"
        return 1
    fi
    w=$(busybox devmem "$addr" 32 2>/dev/null)
    w=$(norm "$w")
    if [ "$w" != "$PERMISSIVE_WORD" ]; then
        log "SELinux report (nothing written): address=$addr read=$w, expected $PERMISSIVE_WORD"
        return 1
    fi
    busybox devmem "$byte" 8 0x01
    b=$(busybox devmem "$byte" 8 2>/dev/null)
    b=$(norm "$b")
    if [ "$b" = 0x01 ]; then
        log "SELinux state at $addr set back to enforcing"
        return 0
    fi
    log "SELinux report (read-back mismatch): address=$addr read_back=$b; no second write. Power the goggles off and on"
    end=blocked
    return 1
}

# the mode deploy's chmod 777 replaced (WD_TMPMODE), set back once; nothing when it was 777 or unknown
restore_tmpmode() {
    [ -n "$TMPMODE" ] || return 0
    case "$TMPMODE" in
        [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7]) ;;
        *) log "folder mode not valid ($TMPMODE): $T not changed"; return 1;;
    esac
    if chmod "$TMPMODE" "$T" 2>/dev/null; then
        log "$T has its own mode $TMPMODE again"
    else
        log "WARNING: the mode of $T could not be set back to $TMPMODE"
    fi
    TMPMODE=
}

act() {
    # 'blocked' (an SELinux write did not read back; the PC's own or ours below) stays until a restart
    end=done
    [ "$(cat "$STATEF" 2>/dev/null)" = blocked ] && end=blocked
    echo acting > "$STATEF"
    log "acting: $1"
    busybox pkill -9 eyepiece_bridge 2>/dev/null
    # with -b the receiver holds the goggles' buttons until it ends: wait up to 2 s, then carry on anyway
    i=0
    while [ -n "$(pidof eyepiece_bridge)" ]; do
        if [ $i -ge 2 ]; then
            log "WARNING: the receiver did not end; the goggles buttons may stay held until power-off"
            break
        fi
        sleep 1
        i=$((i + 1))
    done
    log "receiver stopped"
    restore_stock_ui
    vendor_readonly
    restore_tmpmode
    if [ -n "$CLOSED" ]; then
        # fix-tmp-order A2: once enforcing is back the root shell may not even stat this folder, so every
        # write here comes before the SELinux step; the PC's decisive check is its own devmem read.
        # Round 2 (F1): the state file keeps 'acting' through the SELinux write (never 'done' before it), so
        # the PC's WD_STOP, which waits while it reads 'acting', cannot kill this script before its write;
        # under enforcing that read is refused and the wait ends by itself.
        rm -f "$STOPF" "$PIDF" "$ALIVEF"
        if [ "$CLOSED" = uninstall ] && [ "$end" = done ]; then
            log "$end: the goggles are back in their own state; SELinux next, this watchdog's files removed"
            rm -f "$STATEF" "$LOG" "$T/natartos_watchdog.sh"
            LOG=/dev/null
        else
            log "$end: the goggles are back in their own state; SELinux next (this folder closes with it)"
        fi
        restore_selinux
        # a write that did not read back left the goggles permissive, so this write still lands (rule B)
        [ "$end" = blocked ] && echo blocked > "$STATEF"
        return 0
    fi
    restore_selinux
    rm -f "$STOPF" "$PIDF" "$ALIVEF"
    echo $end > "$STATEF"
    log "$end: the goggles are back in their own state"
}

# -- one instance per session ---------------------------------------------------------------------
if [ -f "$PIDF" ]; then
    old=$(cat "$PIDF" 2>/dev/null)
    if [ -n "$old" ] && [ "$old" != "$$" ] && $KILL -0 "$old" 2>/dev/null && is_watchdog "$old"; then
        log "another watchdog runs (pid $old): this one exits without acting"
        exit 3
    fi
fi
echo $$ > "$PIDF"

# -- leave adbd's service group (release 1.3.2, rule-1 exception of the lead, decisions D1-D3) -----------
# Started from `adb shell`, this shell sits in adbd's cpuacct group /uid_0/pid_<adbd>; when adbd is stopped
# (the goggles leave service mode), init kills that whole group, this watchdog included, exactly when it is
# needed. The one write allowed: our own pid ($$) into exactly ${WD_CGROOT}/acct/cgroup.procs, only when
# /proc/mounts shows /acct as a `cgroup` mount with the whole option `cpuacct`, our own cpuacct line starts
# /uid_, and that file already exists as a regular file (never created). The value is a process attribute
# kept by the kernel: nothing is stored, it ends with the process and at power-off. Under enforcing the
# file is not even visible to the root shell (live read, fw 01.00.1400) and deploy makes SELinux permissive
# only after this watchdog started, so the attempt is repeated once per tick while watching, at most
# CG_TICKS ticks. The proof is a read-back of our own line, never the exit status of echo. Our cgroup file
# is read by redirection, so it is the shell's own (a `cat` would show cat's).
CGROOT=${WD_CGROOT:-}
CG_TARGET=$CGROOT/acct/cgroup.procs
CG_TICKS=${WD_CG_TICKS:-120}
cg=no                                       # no / trying / left / gave_up
cg_n=0                                      # attempts made
cg_tick=0                                   # loop ticks spent trying
cg_why=
cg_path=
cg_wrote=0                                  # 1: the last attempt wrote, its read-back is checked once more
cg_said=0                                   # 1: the first failure is in the log

# our own cpuacct path into cg_now (empty when there is no cpuacct line)
cg_read() {
    cg_now=
    [ -r "$PROC/self/cgroup" ] || return 0
    while IFS=: read -r cg_num cg_ctl cg_p; do
        case ",$cg_ctl," in *,cpuacct,*) cg_now=$cg_p;; esac
    done < "$PROC/self/cgroup"
}

# /acct mounted as cgroup v1 with the whole option cpuacct
cg_mount_ok() {
    [ -r "$PROC/mounts" ] || return 1
    cg_m=1
    while read -r cg_dev cg_mnt cg_type cg_opt cg_rest; do
        [ "$cg_mnt" = /acct ] && [ "$cg_type" = cgroup ] || continue
        case ",$cg_opt," in *,cpuacct,*) cg_m=0;; esac
    done < "$PROC/mounts"
    return $cg_m
}

# one attempt: our line already out = the previous write took; else check D2, one write, read back
cg_try() {
    cg_read
    case "$cg_now" in
        /uid_*) ;;
        "") cg_why="no cpuacct line in our cgroup file any more"; return 1;;
        *) cg=left; log "cgroup: left /acct$cg_path (attempt $cg_n)"; return 0;;
    esac
    # a write that did not show at once and still does not show one tick later: now it is a failure
    if [ "$cg_wrote" = 1 ] && [ "$cg_said" = 0 ]; then
        cg_said=1
        log "cgroup: not yet out of /acct$cg_path ($cg_why), trying again"
    fi
    cg_wrote=0
    [ "$1" = check ] && return 1
    cg_n=$((cg_n + 1))
    if ! cg_mount_ok; then
        cg_why="/acct is not a cgroup mount with cpuacct"
    elif [ ! -f "$CG_TARGET" ]; then
        cg_why="/acct/cgroup.procs is not visible as a file"
    elif ! echo $$ 2>/dev/null > "$CG_TARGET"; then
        cg_why="the write of our pid was refused"
    else
        cg_read
        case "$cg_now" in
            /uid_*) cg_why="still there after the write"; cg_wrote=1; return 1;;
            "") cg_why="no cpuacct line in our cgroup file after the write";;
            *) cg=left; log "cgroup: left /acct$cg_path (attempt $cg_n)"; return 0;;
        esac
    fi
    if [ "$cg_said" = 0 ]; then cg_said=1; log "cgroup: not yet out of /acct$cg_path ($cg_why), trying again"; fi
    return 1
}

cg_read
case "$cg_now" in
    /uid_*) if cg_mount_ok; then cg=trying; cg_path=$cg_now; cg_try; fi;;
esac
[ $cg = no ] && log "cgroup: not in a known service group"

echo watching > "$STATEF"
log "watching (pid $$): no keep-alive ${ALIVE_LOST} s (${GRACE} s before the first), no client ${NOCLIENT} s, first client ${GRACE} s, stall ${STALL} s"

seen=0
idle=0
still=0
quiet=0                                     # s since the last keep-alive (since the start while none came)
alive_seen=0
gone=0                                      # ticks in a row without a receiver process
pre=$(pidof eyepiece_bridge)                # receivers that predate this watchdog: they never arm "ended"
ours=0                                      # 1 once a receiver started after this watchdog was seen
last=$(rx)
why=
while :; do
    sleep 1
    if [ "$(cat "$PIDF" 2>/dev/null)" != "$$" ]; then
        log "the pid file is not ours any more (a new session): exit without acting"
        exit 0
    fi
    if [ $cg = trying ]; then              # leave adbd's group: one attempt per tick, at most CG_TICKS ticks
        cg_tick=$((cg_tick + 1))
        if [ $cg_tick -le "$CG_TICKS" ]; then
            cg_try
        elif ! cg_try check; then
            cg=gave_up
            log "cgroup: could not leave /acct$cg_path ($cg_why); if the goggles leave service mode, this watchdog ends with it"
        fi
    fi
    c=$(clients)
    now=$(rx)
    flowing=0
    [ "$c" -gt 0 ] && [ "$now" != "$last" ] && flowing=1
    last=$now
    if [ "$c" -gt 0 ]; then
        seen=1
        idle=0
    else
        idle=$((idle + 1))
    fi
    if [ $flowing = 1 ]; then still=0; else still=$((still + 1)); fi
    quiet=$((quiet + 1))
    if [ -f "$ALIVEF" ]; then               # the PC program is there (its keep-alive)
        rm -f "$ALIVEF"
        idle=0
        still=0
        if [ $quiet -ge 15 ]; then
            if [ $alive_seen = 1 ]; then log "keep-alive back after $quiet s"; else log "first keep-alive after $quiet s"; fi
        fi
        quiet=0
        alive_seen=1
    fi
    # the keep-alive rule comes before "never act while frames flow": a client stays connected and the read
    # counter grows (head tracking) with no PC behind them; a PC that sends no keep-alive is gone or stuck
    lost=
    limit=$GRACE
    [ $alive_seen = 1 ] && limit=$ALIVE_LOST
    [ $quiet -ge "$limit" ] && lost="no keep-alive from the PC for $quiet s"
    # the receiver ended on the goggles (Back pressed with -b, also on the waiting screen before any PC
    # client, a crash, a kill): two ticks in a row without it, once a receiver that started after this
    # watchdog was seen. Before "never act while frames flow": with no receiver nothing flows (the vanishing
    # read counter looks like one tick of change). Never during deploy: the session's watchdog starts before
    # deploy kills an earlier receiver (pid in $pre, or any client on it) and starts its own only at [6/6].
    p=$(pidof eyepiece_bridge)
    if [ -z "$p" ]; then
        gone=$((gone + 1))
        pre=                                # every receiver from here on is a new one (pid reuse too)
    else
        gone=0
        if [ $ours = 0 ]; then
            for q in $p; do
                case " $pre " in *" $q "*) ;; *) ours=1; log "receiver of this session seen (pid $q)"; break;; esac
            done
        fi
    fi
    if [ $ours = 1 ] && [ $gone -ge 2 ]; then
        why=${lost:-the receiver ended on the goggles}
    elif [ $flowing = 1 ]; then
        [ -z "$lost" ] && continue          # otherwise never act while frames flow
        why=$lost
    elif [ -f "$STOPF" ]; then
        why="the PC asked to stop"
    elif [ "$c" -gt 0 ]; then
        [ $still -ge "$STALL" ] && why="a PC client is connected but nothing arrived for $STALL s"
    elif [ $seen = 1 ]; then
        [ $idle -ge "$NOCLIENT" ] && why="no PC client for $NOCLIENT s"
    else
        [ $idle -ge "$GRACE" ] && why="no PC client came within $GRACE s"
    fi
    [ -z "$why" ] && why=$lost              # another rule that fires in the same second names its own reason
    [ -n "$why" ] && break
done
act "$why"
exit 0
