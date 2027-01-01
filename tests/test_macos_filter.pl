#!/usr/bin/perl
# The filter of the macOS client in motion: one connection, several, and its life with ssh. Socket pairs only, nothing listens,
# no Orca, no ssh. The rules themselves are in test_macos_filter.py.
use strict; use warnings; use FindBin; use Socket; use IO::Handle; use IO::Select; use File::Temp 'tempdir'; use JSON::PP; use MIME::Base64; use POSIX ':sys_wait_h'; use Time::HiRes qw(sleep time);
my $source = $ENV{POCKET_RELAY_SOURCE} // "$FindBin::Bin/.."; require "$source/client/macos/filter.pl";
$SIG{PIPE} = 'IGNORE'; my ($n, $failed, $expected) = (0, 0, 55); my $tmp = tempdir(CLEANUP => 1);
sub ok { my ($what, $ok) = @_; $n++; $failed++ unless $ok; print $ok ? ' ok   ' : 'FAIL  ', "$what\n" }
sub pair { socketpair(my $a, my $b, AF_UNIX, SOCK_STREAM, PF_UNSPEC) or die; $_->autoflush(1), $_->blocking(0) for $a, $b; ($a, $b) }
sub frame { my ($op, $data, %o) = @_; my $l = length $data; my $m = "\1\2\3\4";
    pack('C', ($o{more} ? 0 : 0x80) | $op) . ($l < 126 ? pack('C', 0x80 | $l) : pack('Cn', 0x80 | 126, $l)) . $m . Stream::masked($data, $m) }
sub sealed { my ($op, $version) = @_; my $d = 'invented-sid' . pack('C4', $version // 2, 0, $op - 1, 0) . ("\x5a" x 84); $op == 1 ? encode_base64($d, '') : $d }
my %hello = (type => 'e2ee_hello', v => 2, clientPublicKeyB64 => 'A' x 43 . '=', clientNonceB64 => 'B' x 43 . '=', capabilities => { framing => [2] }, context => { transport => 'direct' });
sub hello { frame(1, encode_json({ %hello, @_ })) }
my $request = "GET / HTTP/1.1\r\nHost: relay.example.org\r\nUpgrade: websocket\r\nConnection: upgrade\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\nSec-WebSocket-Version: 13\r\n\r\n";
my $yes = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"; my ($text, $binary) = (frame(1, sealed(1)), frame(2, sealed(2)));
my $old = frame(1, '{"type":"e2ee_hello","publicKeyB64":"' . 'A' x 43 . '="}'); my $readable = '{"id":"1","deviceToken":"' . 'x' x 200 . '"}';
sub fresh { my ($h, $c) = pair(); my ($o, $x) = pair(); my %s = (phone => $h, orca => $x, called => 0); $s{v} = Connection->new($c, sub { $s{called}++; $s{absent} ? undef : $o }); \%s }
sub turn { my ($s, $times) = @_;
    for (1 .. $times // 8) { my $v = $s->{v}; last if $s->{over};
        my ($r, $w) = IO::Select->select(IO::Select->new($v->reads), IO::Select->new($v->writes), undef, 0.02);
        my %r = map { fileno($_) => 1 } @{ $r || [] }; my %w = map { fileno($_) => 1 } @{ $w || [] };
        for ($v->writes) { $v->transmit($_) if $w{ fileno $_ } } for ($v->reads) { $v->receive($_) if $r{ fileno $_ } and $v->{state} !~ /^(?:gone|closing)$/ }
        if ($v->finished) { $v->end; $s->{over} = 1 } } }
sub got { my $f = shift; my $b = ''; while (1) { my $k = sysread $f, my $t, 65536; last if !$k; $b .= $t } $b }
sub ended { my $k = sysread $_[0], my $b, 65536; defined $k && $k == 0 }
sub say_ { my ($f, $b) = @_; syswrite $f, $b }
sub answered { my $s = fresh(); say_($s->{phone}, $request); turn($s); got($s->{orca}); say_($s->{orca}, $yes); turn($s); got($s->{phone}); $s }
sub open_ { my $s = answered(); say_($s->{phone}, hello()); turn($s); $s->{hello} = got($s->{orca}); $s }

# ---- One connection
my $s = open_(); ok('current protocol reaches Orca', !$s->{over} && $s->{hello} =~ /\A\x81/);
say_($s->{phone}, $text); turn($s); ok('text goes up unchanged', got($s->{orca}) eq $text);
say_($s->{orca}, "\x82\x03abc"); turn($s); ok('answers come down unchanged', got($s->{phone}) eq "\x82\x03abc");
say_($s->{phone}, frame(1, $readable)); turn($s); ok('readable text later on: cut, Orca sees nothing of it', $s->{over} && got($s->{orca}) eq '');
$s = fresh(); say_($s->{phone}, $request); turn($s); ok('request reaches Orca', $s->{called} == 1 && got($s->{orca}) =~ m{\AGET / HTTP/1\.1\r\n});
say_($s->{orca}, $yes . "\x81\x02{}"); turn($s); ok('before the hello, nothing of Orca comes down', got($s->{phone}) eq $yes);
for (['old protocol', $old, 'Please update the Orca app'], ['newer protocol', hello(v => 3), 'Computer is older than this app: update its relay client'], ['extra field', hello(extra => 1), 'Computer does not know this app version: update its relay client'],
     ['other cipher', hello(capabilities => { ciphers => ['aes-256-gcm', 'xsalsa20-poly1305'] }), 'App version not supported yet: update the relay client on the computer'], ['something else', frame(1, 'hi'), 'Expected an Orca pairing hello'], ['binary', frame(2, 'hi'), 'Expected an Orca pairing hello']) {
    my ($name, $data, $reason) = @$_; $Connection::unsupported = 0; $s = answered(); say_($s->{phone}, $data); turn($s);
    ok("$name: closed with a reason, no byte for Orca", $s->{over} && got($s->{phone}) eq pack('CCn', 0x88, 2 + length $reason, 4001) . $reason && got($s->{orca}) eq '');
    ok("$name: " . ($reason =~ /update (?:its|the) relay/ ? 'noted for "status"' : 'not reported as unsupported'), $Connection::unsupported == ($reason =~ /update (?:its|the) relay/ ? 1 : 0)) }
$s = fresh(); say_($s->{phone}, $request . hello() . $text); turn($s); ok('a hello sent along waits for the 101', got($s->{orca}) !~ /\x81/);
say_($s->{orca}, $yes); turn($s); ok('and follows after it', length(got($s->{orca})) > length $text);
for (['other path', $request =~ s{GET /}{GET /secret}r], ['POST', $request =~ s/GET/POST/r], ['chunked', $request =~ s/\r\n\r\n/\r\nTransfer-Encoding: chunked\r\n\r\n/r], ['no upgrade', $request =~ s/Upgrade: websocket\r\n//r]) {
    $s = fresh(); say_($s->{phone}, $_->[1]); turn($s); ok("request, $_->[0]: 400, Orca is not called", $s->{called} == 0 && $s->{over} && got($s->{phone}) =~ m{\AHTTP/1\.1 400}) }
$s = fresh(); for (1 .. 5) { say_($s->{phone}, 'x' x 4000); turn($s) } ok('endless header: cut', $s->{called} == 0 && $s->{over});
$s = fresh(); $s->{absent} = 1; say_($s->{phone}, $request); turn($s); ok('Orca is not there: 503', got($s->{phone}) =~ / 503 /);
$s = fresh(); say_($s->{phone}, $request); turn($s); say_($s->{orca}, "HTTP/1.1 200 OK\r\n\r\nsecret"); turn($s); my $a = got($s->{phone}); ok('another answer of Orca stays inside', $a =~ / 502 / && $a !~ /secret/);
$s = fresh(); say_($s->{phone}, 'GET'); turn($s); $s->{v}{until} = 1; turn($s); ok('time limit for the request', $s->{over});
$s = answered(); $s->{v}{until} = 1; turn($s); ok('time limit for the hello', $s->{over});
$s = open_(); say_($s->{orca}, "\x88\x00"); say_($s->{phone}, $text); turn($s); ok('Orca closes: arrives and ends it', $s->{over} && got($s->{phone}) eq "\x88\x00");
$s = open_(); say_($s->{phone}, "\x88\x80\1\2\3\4"); turn($s); ok('phone closes: arrives and ends it', $s->{over} && got($s->{orca}) eq "\x88\x80\1\2\3\4");
$s = open_(); close $s->{phone}; turn($s); my $x = $s->{over}; $s = open_(); close $s->{orca}; turn($s); ok('one side gone: the other one is cut', $x && $s->{over});
{ $s = open_(); my $big = pack('CCQ>', 0x82, 127, 8 * 2**20) . ('z' x (8 * 2**20)); my ($sent, $all, $max) = (0, '', 0);
  for (1 .. 20000) { my $k = syswrite $s->{orca}, $big, 65536, $sent; $sent += $k if $k; turn($s, 1); my $l = length $s->{v}{to_c}; $max = $l if $l > $max; $all .= got($s->{phone}) if $_ > 100; last if length $all == length $big }
  ok('slow phone: 8 MiB complete, less than 2 MiB held', $all eq $big && $max < 2**21) }
# Orca starts afresh after an error and would then accept the old protocol. So an old hello must not get through behind anything.
my $broken = frame(2, sealed(2, 1));
$s = open_(); say_($s->{phone}, $broken . $old); turn($s); ok('broken message and old hello at once: both sides cut, Orca sees nothing', $s->{over} && got($s->{orca}) eq '' && ended($s->{orca}) && ended($s->{phone}));
$s = open_(); say_($s->{phone}, $broken); turn($s, 3); say_($s->{phone}, $old); turn($s); ok('old hello after a broken message: arrives nowhere', $s->{over} && got($s->{orca}) eq '' && ended($s->{orca}));
$s = open_(); say_($s->{phone}, $binary); turn($s); got($s->{orca}); say_($s->{orca}, "\x88\x02\x0f\xa1"); say_($s->{phone}, $old); turn($s); ok('Orca reports an error, old hello at the same time: Orca does not see it', $s->{over} && got($s->{orca}) eq '' && ended($s->{orca}));
$s = open_(); say_($s->{phone}, substr frame(2, $readable), 0, 18); turn($s); ok('start of a readable message: no byte at Orca yet', got($s->{orca}) eq '');
$s = open_(); for (split //, $binary) { say_($s->{phone}, $_); turn($s, 1) } turn($s); ok('byte by byte: arrives complete', got($s->{orca}) eq $binary);

# ---- What counts as a phone
$s = answered(); my $before = $s->{v}->is_phone; say_($s->{phone}, hello()); turn($s); my $greeted = $s->{v}->is_phone; say_($s->{phone}, frame(9, 'a') . substr $text, 0, 60); turn($s); my $part = $s->{v}->is_phone; say_($s->{phone}, substr $text, 60); turn($s);
ok('a line without a hello is no phone', !$before); ok('a hello alone is no phone', !$greeted); ok('a ping and half a message are no phone', !$part); ok('a complete encrypted message is', $s->{v}->is_phone);

# ---- Several connections
for my $kind ('400', '503') { my $r = eval { $s = fresh(); $s->{absent} = 1; say_($s->{phone}, $kind eq '400' ? "POST / HTTP/1.1\r\n\r\n" : $request); $s->{v}->receive($s->{v}{c}); close $s->{phone}; turn($s); 1 };
  ok("phone leaves while $kind is written: ends only this connection", $r && $s->{over}) }
{ my ($bad, $good, $k, @told) = (fresh(), open_(), 0); $bad->{v}{connector} = sub { die "unexpected\n" }; say_($bad->{phone}, $request); say_($good->{phone}, $text);
  my $r = eval { main::serve(undef, undef, sub { $k++ < 5 }, sub { push @told, $_[0] }, $bad->{v}, $good->{v}); 1 }; ok('an error in one connection does not end the others', $r && got($good->{orca}) eq $text); ok('the number of phones is reported once', "@told" eq '1 0') }

# ---- Addresses: what would be opened is caught, nothing is
{ my @asked; no warnings 'redefine'; local *IO::Socket::INET::new = sub { my ($class, %o) = @_; push @asked, join ' ', map { "$_=$o{$_}" } sort keys %o; undef };
  main::listener(); eval { main::dial(6770) }; ok('listens on 127.0.0.1 only, on any free port', ($asked[0] // '') eq 'Listen=16 LocalAddr=127.0.0.1 LocalPort=0 Proto=tcp');
  ok('calls Orca on 127.0.0.1 only', ($asked[1] // '') eq 'PeerAddr=127.0.0.1 PeerPort=6770 Proto=tcp Timeout=5') }

# ---- Life with ssh: a script takes its place, a socket pair the place of the listener
{ package Pretend; our @ISA = 'IO::Handle'; sub sockport { 54321 } }
# Every life gets a process group of its own, so that all of it can be ended and counted, also after a failure or Ctrl-C.
my ($me, %groups) = ($$);
sub gone { my ($group) = @_; kill KILL => -$group; for (1 .. 60) { return 1 if !kill 0 => -$group; sleep 0.05 } 0 }
END { if ($me && $$ == $me) { my $code = $?; gone($_) for keys %groups; $? = $code } }
$SIG{$_} = sub { exit 130 } for qw(INT TERM HUP);
sub life { my ($name, $script, $act) = @_; my $dir = "$tmp/$name"; mkdir $dir; open my $f, '>', "$dir/ssh" or die; print $f "#!/bin/sh\necho \$\$ > '$dir/pid'; echo \"\$@\" > '$dir/args'\n$script\n"; close $f; chmod 0755, "$dir/ssh";
  my $pid = fork // die; if (!$pid) { setpgrp(0, 0); $SIG{$_} = 'DEFAULT' for qw(INT TERM HUP); my ($l, $keep) = pair(); no warnings 'redefine'; no strict 'refs'; *{'main::listener'} = sub { bless $l, 'Pretend' }; main::main(6768, "$dir/state", '--', "$dir/ssh", '-R', '127.0.0.1:20101:127.0.0.1:{FILTER}'); POSIX::_exit(99) }
  $groups{$pid} = 1;
  my $read = sub { open my $g, '<', "$dir/$_[0]" or return ''; local $/; my $c = <$g> // ''; $c =~ s/\n\z//; $c };
  my $end = time + 5; sleep 0.05 until ($read->('args') && $read->('state')) || time > $end || $script eq 'exit 3'; my %r = (args => $read->('args'), state => $read->('state'), pid => $pid);
  $act->($pid) if $act; $end = time + 8; my $w = 0; while (time < $end) { $w = waitpid $pid, WNOHANG; last if $w; sleep 0.05 } $r{code} = $w == $pid ? $? >> 8 : 'still running'; kill KILL => $pid if !$w;
  $r{left} = kill 0 => $read->('pid'); $r{file} = -e "$dir/state"; delete $groups{$pid} if gone($pid); \%r }
my $r = life('term', 'exec sleep 30', sub { kill TERM => $_[0] });
ok('ssh gets the port of the filter', $r->{args} eq '-R 127.0.0.1:20101:127.0.0.1:54321'); ok('the state names filter, port and no phones', $r->{state} eq "$r->{pid} 6768 0 0");
ok('filter is asked to end: ssh ends as well, the state is gone', $r->{code} eq '0' && !$r->{left} && !$r->{file});
$r = life('gone', 'exit 3'); ok('ssh ends: the filter ends with its code', $r->{code} eq '3' && !$r->{file});
$r = life('stubborn', "trap '' TERM; while :; do sleep 1; done", sub { kill TERM => $_[0] }); ok('ssh does not listen: ended by force', $r->{code} eq '0' && !$r->{left});
{ my $said = `/usr/bin/perl '$source/client/macos/filter.pl' 22 '$tmp/x' -- ssh '{FILTER}' 2>&1`; my $code = $? >> 8; my $more = `/usr/bin/perl '$source/client/macos/filter.pl' 6768 '$tmp/x' -- ssh 2>&1`; ok('without a proper port or without {FILTER} it does not start', $code && $? && "$said$more" =~ /Usage.*Usage/s) }
ok('no process of this test is left', !%groups);
print $n - $failed, " of $n passed\n"; if ($n != $expected) { print "FAIL  $expected checks expected\n"; exit 1 } exit($failed > 0);
