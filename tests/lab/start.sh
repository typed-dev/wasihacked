#!/usr/bin/env bash
mkdir -p /dev/shm/.cache-x /tmp/.X11
echo NOTHING_TO_HIDE >/lab/hide

# "Miner": sleep under another name, then unlinked.
cp /bin/sleep /dev/shm/.cache-x/kworker
bash -c 'exec -a "xmrig -o stratum+tcp://pool.example.invalid:3333 --pass lab-secret-pool" /dev/shm/.cache-x/kworker 100000' &
sleep 0.3; rm /dev/shm/.cache-x/kworker

cp /bin/sleep /tmp/.X11/kw
bash -c 'exec -a "[kworker/0:1]" /tmp/.X11/kw 100001' &

# Loopback only, and the listener never sends a byte.
perl -MIO::Socket::INET -e '$s = IO::Socket::INET->new(Listen => 1, LocalAddr => "127.0.0.1:4444"); $c = $s->accept; sleep 100000' &
sleep 0.5
bash -c 'exec 3<>/dev/tcp/127.0.0.1/4444; exec bash <&3 >&3' &

# sleep running from an anonymous memory file (memfd_create).
perl -e '
  my $n = `uname -m` =~ /aarch64/ ? 279 : 319; my $name = "x";
  my $fd = syscall($n, $name, 0); open(my $o, ">&=", $fd); binmode $o;
  open(my $i, "<", "/bin/sleep"); binmode $i; local $/; my $d = <$i>; print {$o} $d; $o->flush;
  exec { "/proc/$$/fd/$fd" } "sleep", "100002";' &

/usr/local/bin/app 100003 &
echo "^ *$! *\$" >/lab/hide
sleep 0.5
touch /lab/ready
exec sleep 100000
