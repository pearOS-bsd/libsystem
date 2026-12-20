#!/bin/sh
# interpose-run.sh OUTDIR: Apple's /usr/bin/notifyutil with OUR notify library injected (DYLD_INSERT_LIBRARIES), talking to the
# real notifyd, in both directions.  Needs SIP off for the platform binary (the Mac VM).  BSD-2-Clause, pearOS.
cd "$1" || exit 2
LOG=$PWD/ip.log; : > "$LOG"; IP=$PWD/libpear_notify_interpose.dylib
N=com.pear.ip.$$
echo "== ours watches, the system's notifyutil posts"
PEAR_INTERPOSE_LOG=$LOG DYLD_INSERT_LIBRARIES=$IP /usr/bin/notifyutil -1 $N > w1.out 2>&1 &
W=$!; sleep 3; /usr/bin/notifyutil -p $N; sleep 3
if kill -0 $W 2>/dev/null; then echo "FAIL watcher (ours) did not get the post"; kill $W; else echo "watcher (ours) got the post and exited"; fi
cat w1.out
echo "== the system's notifyutil watches, ours posts"
/usr/bin/notifyutil -1 $N > w2.out 2>&1 &
W=$!; sleep 3; PEAR_INTERPOSE_LOG=$LOG DYLD_INSERT_LIBRARIES=$IP /usr/bin/notifyutil -p $N; sleep 3
if kill -0 $W 2>/dev/null; then echo "FAIL watcher (system) did not get the post of ours"; kill $W; else echo "watcher (system) got the post of ours and exited"; fi
cat w2.out
echo "== state set by ours, read by the system's"
PEAR_INTERPOSE_LOG=$LOG DYLD_INSERT_LIBRARIES=$IP /usr/bin/notifyutil -s $N 4242
/usr/bin/notifyutil -g $N
echo "== log of the interposer (which calls really went to ours)"
cat "$LOG"
grep -q "notify_post -> ours" "$LOG" && grep -q "notify_register_check -> ours\|notify_register_plain -> ours\|notify_register_dispatch -> ours" "$LOG" && echo "interposed: ours ran"
