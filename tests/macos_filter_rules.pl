#!/usr/bin/perl
# Helper of test_macos_filter.py: sends cases (JSON on stdin) through the rules of client/macos/filter.pl, without network.
# Every case is cut into pieces in three ways; the verdict must not depend on that.
use strict; use warnings; use FindBin; use JSON::PP; require(($ENV{POCKET_RELAY_SOURCE} // "$FindBin::Bin/..") . '/client/macos/filter.pl');
local $/; my @answers;
for my $case (@{ JSON::PP->new->decode(<STDIN>) }) {
    my $in = pack 'H*', $case->{in}; my %seen;
    for my $size ($case->{kind} eq 'request' ? 0 : (0, 1, 7)) {
        my ($out, $closed) = ('', 0);
        my $ok = eval {
            if ($case->{kind} eq 'request') { $out = Stream::request($in) }
            else {
                my $s = Stream->new($case->{kind} eq 'up'); $s->{mask} = "\1\2\3\4"; my $n = $size || length($in) || 1;
                for (my $i = 0; $i < length $in; $i += $n) { $out .= $s->feed(substr $in, $i, $n) } $closed = $s->{closed};
            } 1 };
        die $@ if !$ok and $@ !~ /^VIOLATION/;
        $seen{ $ok ? ($closed ? 'closed ' : 'passed ') . unpack('H*', $out) : 'refused' }++;
    }
    push @answers, keys %seen == 1 ? keys %seen : 'DEPENDS ON THE PIECES';
}
print JSON::PP->new->encode(\@answers);
