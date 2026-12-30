#!/usr/bin/perl
# Filter on the computer, between the tunnel and Orca. Lets only the current pairing protocol through (PROFILE=orca).
# Same rules as server/gateway/broker.py, so a gateway that was taken over cannot slip in the old protocol either.
# Nothing but what macOS brings along: Perl 5 and its core modules.
#
#   filter.pl <port of Orca> <state file> -- /usr/bin/ssh ... -R 127.0.0.1:<gateway port>:127.0.0.1:{FILTER} ...
#
# It listens on a free port on 127.0.0.1, puts it in place of {FILTER} and starts ssh itself. If one of the two ends, so
# does the other: there is no tunnel without the filter.
# The state file holds "<own pid> <port of Orca> <phones> <1 if an unsupported app was refused>". Nothing else is written, never paths, addresses or content.
use strict; use warnings;

package Stream;   # the rules, without network: bytes in, allowed bytes out, otherwise die
use JSON::PP (); use B (); use MIME::Base64 ();
use constant { HELLO_MAX => 4096, FRAME_MAX => 64 * 2**20, HEADER_MAX => 16384, SEALED_MIN => 24 + 16 + 42 };   # nonce, checksum, inner header
my @FIELDS = sort qw(type v clientPublicKeyB64 clientNonceB64 capabilities context);
my %PASS = map { $_ => 1 } qw(host upgrade sec-websocket-key sec-websocket-version sec-websocket-protocol origin user-agent);
sub violation { die "VIOLATION $_[0]\n" }

sub request {    # builds the request anew: only WebSocket on "/", only known headers, no compression
    my ($head) = @_;
    violation('header') if length $head > HEADER_MAX or $head !~ s/\r\n\r\n\z//;
    my ($first, @lines) = split /\r\n/, $head, -1;
    violation('request') unless defined $first and $first eq 'GET / HTTP/1.1';
    my (%h, @out);
    for (@lines) {
        my ($name, $value) = /\A([A-Za-z0-9-]+):[ \t]*([\x20-\x7e\t]*?)[ \t]*\z/ or violation('header line');
        my $k = lc $name;
        violation('body') if $k eq 'transfer-encoding' or $k eq 'content-length' and $value ne '0';
        next unless $PASS{$k} or $k eq 'connection';
        violation('duplicate') if exists $h{$k};
        $h{$k} = $value; push @out, "$name: $value" if $k ne 'connection';
    }
    violation('no WebSocket') unless lc($h{upgrade} // '') eq 'websocket' and ($h{connection} // '') =~ /(?:\A|,)\s*upgrade\s*(?:,|\z)/i
        and ($h{'sec-websocket-version'} // '') eq '13' and ($h{'sec-websocket-key'} // '') =~ m{\A[A-Za-z0-9+/]{22}==\z} and length($h{host} // '');
    return join("\r\n", 'GET / HTTP/1.1', @out, 'Connection: Upgrade') . "\r\n\r\n";
}
sub hello {      # checks the first message and builds it anew, so nothing hidden comes along
    my ($text) = @_;
    my $d = eval { JSON::PP->new->utf8->decode($text) };
    violation('no hello') unless ref $d eq 'HASH' and is_text($d->{type}) and $d->{type} eq 'e2ee_hello';
    my $v = $d->{v}; my $flags = B::svref_2object(\$v)->FLAGS;
    my $integer = (defined $v and !ref $v and ($flags & B::SVf_IOK) and !($flags & (B::SVf_POK | B::SVf_NOK)));
    violation('newer protocol') if $integer and $v > 2;
    violation('old protocol') unless $integer and $v == 2;
    my %known = map { $_ => 1 } @FIELDS;
    violation('unknown fields') if grep { !$known{$_} } keys %$d;
    my $c = $d->{context};
    violation('malformed hello') unless join(',', sort keys %$d) eq join(',', @FIELDS) and ref $c eq 'HASH' and is_text($c->{transport})
        and $c->{transport} eq 'direct' and is_text($d->{clientPublicKeyB64}) and is_text($d->{clientNonceB64});
    # A cipher offered here changes the format of all later messages. Only the one checked below may be agreed on.
    my $offer = ref $d->{capabilities} eq 'HASH' ? $d->{capabilities}{ciphers} : undef;
    violation('unknown format') if defined $offer and (ref $offer ne 'ARRAY' or grep { !is_text($_) or $_ ne 'xsalsa20-poly1305' } @$offer);
    return JSON::PP->new->ascii->canonical->encode($d);
}
sub is_text { defined $_[0] and !ref $_[0] and (B::svref_2object(\$_[0])->FLAGS & B::SVf_POK) }
sub masked { my ($data, $m) = @_; $data ^ substr($m x (length($data) / 4 + 1), 0, length $data) }
sub text_frame {
    my ($data, $m) = @_; my $n = length $data;
    return pack('C', 0x81) . ($n < 126 ? pack('C', 0x80 | $n) : pack('Cn', 0x80 | 126, $n)) . $m . masked($data, $m);
}
sub new { my ($class, $up) = @_; bless { up => $up, buffer => '', left => undef, hello => $up, open => undef, closed => 0, messages => 0 }, $class }
sub feed {       # bytes in any pieces. Sets {closed} as soon as a close frame went through.
    my ($s, $bytes) = @_; $s->{buffer} .= $bytes; my $out = '';
    while (!$s->{closed}) {
        if (!defined $s->{left}) {
            my $p = \$s->{buffer}; last if length $$p < 2;
            my ($a, $b) = unpack 'CC', $$p; my $n = $b & 0x7f; my $size = 2;
            violation('frame') if $a & 0x70 or !!($b & 0x80) != !!$s->{up};
            my ($fin, $op) = ($a & 0x80 ? 1 : 0, $a & 0x0f);
            violation('opcode') unless $op <= 2 or $op >= 8 and $op <= 10;
            if ($n >= 126) { my $z = $n == 126 ? 2 : 8; last if length $$p < 2 + $z; $n = unpack $z == 2 ? 'n' : 'Q>', substr $$p, 2, $z; $size += $z }
            violation('too large') if $n > FRAME_MAX or $op >= 8 and ($n > 125 or !$fin);
            violation('no hello') if $s->{hello} and ($op != 1 or !$fin or $n > HELLO_MAX);
            if ($s->{up}) { last if length $$p < $size + 4; $size += 4 }
            my $head = substr $$p, 0, $size;
            if ($s->{hello}) {
                last if length $$p < $size + $n; substr($$p, 0, $size) = '';
                my $m = substr $head, -4; my $text = masked(substr($$p, 0, $n, ''), $m);
                $out .= text_frame(hello($text), $s->{mask} // random4()); $s->{hello} = 0; next;
            }
            if ($s->{up} and $op < 8) {
                violation('order') if ($op == 0) != defined $s->{open};
                if ($op) {   # a message starts: check first, only then pass on a single byte, like the gateway
                    violation('too short') if $n < ($op == 1 ? 4 * int((SEALED_MIN + 2) / 3) : SEALED_MIN);
                    my $k = $op == 1 ? 24 : 16; last if length $$p < $size + $k;
                    sealed(masked(substr($$p, $size, $k), substr $head, -4), $op == 1); $s->{open} = $op;
                }
            }
            substr($$p, 0, $size) = ''; $out .= $head;
            @$s{qw(left at op fin m)} = ($n, 0, $op, $fin, $s->{up} ? substr($head, -4) : undef);
        }
        my $k = length $s->{buffer}; $k = $s->{left} if $k > $s->{left};
        if ($k) {
            my $part = substr $s->{buffer}, 0, $k, '';
            if ($s->{up} and $s->{op} < 8 and $s->{open} == 1) {   # text has to be plain Base64 to the end, never JSON
                violation('readable text') if masked($part, substr($s->{m} x 2, $s->{at} % 4, 4)) =~ m{[^A-Za-z0-9+/=]};
            }
            $out .= $part; $s->{left} -= $k; $s->{at} += $k;
        }
        last if $s->{left};
        $s->{closed} = 1 if $s->{op} == 8;
        if ($s->{op} < 8 and $s->{fin}) { $s->{open} = undef; $s->{messages}++ }
        $s->{left} = undef;
    }
    return $out;
}
# Bytes 12 to 15 of an encrypted v2 message from a phone: version 2, direction 0, kind (0 text, 1 binary), 0.
# Readable JSON can never look like that, because these are control characters. So the rule does not depend on what Orca does.
sub sealed {
    my ($start, $text) = @_;   # 24 characters of Base64 or 16 bytes. Padding only at the very end, Perl would read past it.
    violation('not sealed') if $text and $start !~ m{\A[A-Za-z0-9+/]{22}(?:[A-Za-z0-9+/]{2}|[A-Za-z0-9+/]=|==)\z};
    my $b = $text ? MIME::Base64::decode_base64($start) : $start;
    violation('not sealed') if substr($b, 12, 4) ne pack('C4', 2, 0, $text ? 0 : 1, 0);
}
sub random4 { open my $f, '<:raw', '/dev/urandom' or die; read($f, my $m, 4) == 4 or die; $m }

package Connection;  # one phone: request, answer 101, hello, then both directions
use Errno qw(EAGAIN EINTR EWOULDBLOCK); use Time::HiRes 'time';
use constant { TIMEOUT_S => 10, BACKLOG => 2**20 };
our $unsupported = 0;   # an app offered something this filter does not know, "pocket-relay status" says so
my %REASON = ('unknown format' => 'App version not supported yet: update the relay client on the computer',
    'old protocol' => 'Please update the Orca app', 'newer protocol' => 'Computer is older than this app: update its relay client',
    'unknown fields' => 'Computer does not know this app version: update its relay client', 'malformed hello' => 'Malformed pairing hello');
sub new {
    my ($class, $c, $connector) = @_; $c->blocking(0);
    bless { c => $c, connector => $connector, state => 'request', in => '', to_c => '', to_o => '', until => time + TIMEOUT_S,
            up => Stream->new(1), down => Stream->new(0) }, $class;
}
# Counts as a phone only after a complete encrypted message. A mere line, or a hello anybody can invent, is not enough;
# Orca closes at once if it cannot decrypt the first message.
sub is_phone { my $s = shift; $s->{state} eq 'open' && $s->{up}{messages} > 0 }
sub reads {   # whose bytes are wanted right now. With a backlog, no more is read.
    my $s = shift; my $st = $s->{state};
    return $s->{c} if $st eq 'request' or $st eq 'hello';
    return $s->{o} if $st eq 'answer';
    return () if $st eq 'closing' or $st eq 'gone';
    return ((length $s->{to_o} < BACKLOG ? $s->{c} : ()), (length $s->{to_c} < BACKLOG ? $s->{o} : ()));
}
sub writes { my $s = shift; return () if $s->{state} eq 'gone'; ((length $s->{to_c} ? $s->{c} : ()), ($s->{o} && length $s->{to_o} ? $s->{o} : ())) }
sub finished { my $s = shift; $s->{state} eq 'gone' or $s->{state} eq 'closing' && !length $s->{to_c} && !length $s->{to_o}
               or defined $s->{until} && time > $s->{until} }
sub closing { my ($s, $c) = @_; $s->{to_c} .= $c // ''; $s->{state} = 'closing'; $s->{until} = time + 5 }
sub receive {
    my ($s, $f) = @_; my $n = sysread $f, my $b, 65536;
    return if !defined $n and ($! == EAGAIN or $! == EWOULDBLOCK or $! == EINTR);
    if (!$n) { $f == $s->{c} ? ($s->{state} = 'gone') : $s->closing; return }
    eval { $f == $s->{c} ? $s->from_phone($b) : $s->from_orca($b); 1 } and return;
    my ($what) = $@ =~ /\AVIOLATION (.*)/ or die $@;
    $unsupported = 1 if $what =~ /\A(?:unknown|newer)/;
    if ($s->{state} eq 'hello') { my $t = $REASON{$what} // 'Expected an Orca pairing hello'; $s->{to_o} = ''; $s->closing(pack('CCn', 0x88, 2 + length $t, 4001) . $t) }
    elsif ($s->{state} eq 'request') { $s->closing("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") }
    else { $s->{state} = 'gone' }
}
sub from_phone {
    my ($s, $b) = @_;
    if ($s->{state} eq 'request') {
        $s->{in} .= $b; my $i = index $s->{in}, "\r\n\r\n";
        if ($i < 0) { Stream::violation('header') if length $s->{in} > Stream::HEADER_MAX; return }
        my $request = Stream::request(substr $s->{in}, 0, $i + 4, '');
        $s->{o} = $s->{connector}->();
        if (!$s->{o}) { $s->closing("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); return }
        $s->{o}->blocking(0); $s->{to_o} = $request; $s->{state} = 'answer'; $s->{until} = time + TIMEOUT_S; $s->{from_o} = '';
        return;
    }
    my $out = $s->{up}->feed($b);
    if ($s->{state} eq 'hello' and !$s->{up}{hello}) { $s->{state} = 'open'; $s->{until} = undef; my $r = $s->{from_o}; $s->{to_o} .= $out; $out = ''; $s->from_orca($r) if length $r }
    return if $s->{state} eq 'closing';
    $s->{to_o} .= $out; $s->closing if $s->{up}{closed};
}
sub from_orca {
    my ($s, $b) = @_;
    if ($s->{state} eq 'answer') {
        $s->{from_o} .= $b; my $i = index $s->{from_o}, "\r\n\r\n";
        if ($i < 0) { $s->{state} = 'gone' if length $s->{from_o} > Stream::HEADER_MAX; return }
        my $head = substr $s->{from_o}, 0, $i + 4, '';
        if ($head !~ m{\AHTTP/1\.1 101 }) { $s->closing("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); return }
        $s->{to_c} .= $head; $s->{state} = 'hello'; $s->{until} = time + TIMEOUT_S;
        my $rest = $s->{in}; $s->{in} = ''; $s->from_phone($rest) if length $rest;   # receive() deals with violations
        return;
    }
    $s->{to_c} .= $s->{down}->feed($b);
    if ($s->{down}{closed}) { $s->{to_o} = ''; $s->closing }   # once Orca closes, nothing goes up any more
}
sub transmit {
    my ($s, $f) = @_; my $p = $f == $s->{c} ? \$s->{to_c} : \$s->{to_o};
    my $n = syswrite $f, $$p, 65536;
    if (defined $n) { substr($$p, 0, $n) = '' } elsif ($! != EAGAIN and $! != EWOULDBLOCK and $! != EINTR) { $s->{state} = 'gone' }
}
sub end { my $s = shift; close $_ for grep { $_ } @$s{qw(c o)} }

package main;
use IO::Handle; use IO::Select; use IO::Socket::INET; use POSIX ':sys_wait_h'; use Time::HiRes ();
use constant PER_COMPUTER => 10;

sub serve {   # $listener may be missing (tests). $continue decides in every round, $report gets "<phones> <unsupported app seen>" when it changes.
    my ($listener, $connector, $continue, $report, @v) = @_; my $told = '0 0';
    while ($continue->()) {
        last if !$listener and !@v;
        my $l = IO::Select->new(($listener ? $listener : ()), map { $_->reads } @v); my $w = IO::Select->new(map { $_->writes } @v);
        my ($r, $s) = IO::Select->select($l, $w, undef, 1);
        my %r = map { fileno($_) => 1 } @{ $r || [] }; my %w = map { fileno($_) => 1 } @{ $s || [] };
        for my $v (@v) {   # an error ends only its own connection, never the whole filter
            eval {
                for my $f ($v->writes) { $v->transmit($f) if $w{ fileno $f } }
                for my $f ($v->reads) { $v->receive($f) if $r{ fileno $f } and $v->{state} !~ /\A(?:gone|closing)\z/ }
                1 } or $v->{state} = 'gone';
        }
        my @stay; for my $v (@v) { if ($v->finished) { $v->end } else { push @stay, $v } } @v = @stay;
        if ($listener and $r{ fileno $listener } and my $c = $listener->accept) { if (@v < PER_COMPUTER) { push @v, Connection->new($c, $connector) } else { close $c } }
        my $now = (scalar grep { $_->is_phone } @v) . " $Connection::unsupported"; if ($now ne $told) { $told = $now; $report->($now) if $report }
    }
    $_->end for @v;
}
sub note {   # complete or not there at all. An old number must not survive a full disk.
    my ($file, $line) = @_; my $old = umask 077; my $f;
    my $ok = open($f, '>', "$file.new") && print({$f} "$line\n") && close($f) && rename("$file.new", $file);
    umask $old; unlink "$file.new", $file unless $ok; return $ok;
}
sub dial { IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $_[0], Proto => 'tcp', Timeout => 5) }
sub listener { IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0, Proto => 'tcp', Listen => 16) }
sub finish {   # ends ssh, by force if it does not go within three seconds
    my ($child) = @_; kill TERM => $child;
    for (1 .. 30) { return if waitpid($child, WNOHANG) == $child; Time::HiRes::sleep(0.1) }
    kill KILL => $child; waitpid $child, 0;
}
sub main {
    my ($orca, $state, $dashes, @ssh) = @_;
    die "Usage: filter.pl <port of Orca> <state file> -- ssh ... {FILTER} ...\n"
        unless ($orca // '') =~ /\A[1-9][0-9]{3,4}\z/ and $orca >= 1024 and $orca <= 65535 and ($dashes // '') eq '--' and 1 == grep { /\{FILTER\}/ } @ssh;
    $SIG{PIPE} = 'IGNORE';
    my $listener = listener() or die "No free port on 127.0.0.1.\n";
    $listener->blocking(0); my $port = $listener->sockport; s/\{FILTER\}/$port/ for @ssh;
    my ($stop, $code) = (0, 0); $SIG{$_} = sub { $stop = 1 } for qw(TERM INT HUP);
    my $child = fork // die "ssh cannot be started.\n";
    if (!$child) { $SIG{$_} = 'DEFAULT' for qw(TERM INT HUP PIPE); close $listener; no warnings 'exec'; exec { $ssh[0] } @ssh or POSIX::_exit(127) }
    my $report = sub { note($state, "$$ $orca $_[0]") }; $report->('0 0');
    serve($listener, sub { dial($orca) }, sub {
        return 0 if $stop; if (waitpid($child, WNOHANG) == $child) { $code = $? >> 8 || 1; $child = 0; return 0 } 1 }, $report);
    finish($child) if $child;
    unlink $state; exit $code;
}
main(@ARGV) unless caller;
1;
