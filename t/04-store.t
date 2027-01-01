use v5.14.1;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/lib", "$FindBin::Bin/../lib";
use TestUtil;
use JSON::PP ();
use Oracle::Trace::Redact::Store;

my $dir = newdir();
my $map = "$dir/map.json";
my $one = sql_trace("select 'one' from t");

# T04 T05
my ($a) = run(redactor($dir), redact => $one);
my ($b) = run(redactor($dir), redact => sql_trace("select 'two', 'one' from t"));
like $b, qr/'REDACTED_000002', 'REDACTED_000001'/, 'mapping reused by a later run';
my ($c) = run(redactor($dir, collection => 'other'), redact => sql_trace("select 'two' from t"));
like $c, qr/'REDACTED_000001'/, 'collections are independent';
is((run(redactor($dir), restore => $a))[0], $one, 'first collection survives');
is((stat $map)[2] & 0777, 0600, 'map mode');
my $before = slurp($map);
run(redactor($dir), redact => $one);
is slurp($map), $before, 'no rewrite without new values';

# T25
my $good = JSON::PP->new->utf8->decode($before);
my %bad = (
    'truncated'         => sub { substr $before, 0, 50 },
    'empty'             => sub { '' },
    'schema'            => sub { (my $x = $before) =~ s/("schema_version" : )1/${1}9/; $x },
    'counter behind'    => sub { (my $x = $before) =~ s/("data" : )3/${1}2/; $x },
    'duplicate id'      => sub { (my $x = $before) =~ s/REDACTED_000002/REDACTED_000001/; $x },
    'wrong prefix'      => sub { (my $x = $before) =~ s/REDACTED_000002/HOST_000002/; $x },
);
for my $k (sort keys %bad) {
    my $text = $bad{$k}->();
    isnt $text, $before, "$k: changed";
    spew($map, $text);
    my ($o, $e) = run(redactor($dir), redact => $one);
    ok !defined $o && $e->kind eq 'map', "$k: rejected";
    is slurp($map), $text, "$k: not overwritten";
}
spew($map, $before);

# T27 T28
for my $point (qw(write sync rename)) {
    local $Oracle::Trace::Redact::Store::FAULT = sub { die "injected\n" if $_[0] eq $point };
    my ($o, $e) = run(redactor($dir), redact => sql_trace("select 'new $point' from t"));
    ok !defined $o && $e->kind eq 'map', "$point failure: no output";
    is slurp($map), $before, "$point failure: map unchanged";
}
is_deeply [ glob "$dir/.otr*" ], [], 'no temporary files left';

# file system hazards
chmod 0644, $map;
like((run(redactor($dir), redact => $one))[1], qr/accessible by group or others/, 'readable map refused');
chmod 0600, $map;
chmod 0777, $dir;
like((run(redactor($dir), redact => $one))[1], qr/writable by group or others/, 'open directory refused');
chmod 0700, $dir;
rename $map, "$map.real";
symlink "$map.real", $map;
like((run(redactor($dir), redact => $one))[1], qr/symbolic link/, 'symlinked map refused');
unlink $map;
rename "$map.real", $map;

# T36
my $in = "$dir/in.trc";
spew($in, $one);
my $r = redactor($dir);
for my $t ([ $in, 'input' ], [ $map, 'map' ], [ "$map.lock", 'lock' ]) {
    my $was = slurp($t->[0]);
    ok !eval { $r->redact_file(input => $in, output => $t->[0], force => 1); 1 }, "output = $t->[1] refused";
    is slurp($t->[0]), $was, "$t->[1] untouched";
}
ok !eval { $r->redact_file(input => $map, output => "$dir/o"); 1 }, 'input = map refused';
link $in, "$dir/hard";
ok !eval { $r->redact_file(input => $in, output => "$dir/hard", force => 1); 1 }, 'hard link to input refused';
symlink $in, "$dir/soft";
ok !eval { $r->redact_file(input => $in, output => "$dir/soft", force => 1); 1 }, 'symlinked output refused';
spew("$dir/exists", 'keep');
ok !eval { $r->redact_file(input => $in, output => "$dir/exists"); 1 }, 'existing output refused';
is slurp("$dir/exists"), 'keep', 'existing output untouched';
ok eval { $r->redact_file(input => $in, output => "$dir/exists", force => 1); 1 }, 'force replaces it';
is slurp($in), $one, 'input untouched';

# T29: look-alikes
my $d2 = newdir();
my $r2 = redactor($d2);
my $like = sql_trace(qq{select REDACTED_000001, 'REDACTED_000002', 'x' from t});
my ($o, $res) = run($r2, redact => $like);
like $o, qr/select REDACTED_000001, 'REDACTED_000003', 'REDACTED_000004'/, 'look-alike numbers are skipped';
is((run($r2, restore => $o))[0], $like, 'look-alikes restore exactly');
is $res->{lookalikes}, 2, 'counted';
my $log = slurp("$d2/map.json.lookalikes.log");
like $log, qr/\A\S+\/in\t3\tREDACTED_000001\treserved\n\S+\t3\tREDACTED_000002\treserved\n\z/, 'logged: file, line, text';
is((stat "$d2/map.json.lookalikes.log")[2] & 0777, 0600, 'log mode');
run($r2, redact => sql_trace('select REDACTED_000003 from t'));
like slurp("$d2/map.json.lookalikes.log"), qr/REDACTED_000003\tALREADY-IN-USE\n\z/, 'clash logged';

# unknown placeholder
($o, $res) = run($r2, restore => sql_trace("select 'REDACTED_000099' from t"));
ok !defined $o && $res->kind eq 'restore', 'unknown placeholder refused';

# T26
my $d3 = newdir();
my @pid;
for my $w (1 .. 6) {
    my $pid = fork // die;
    if (!$pid) {
        for my $i (1 .. 10) { run(redactor($d3), redact => sql_trace("select 'w$w-$i', 'shared$i' from t")) }
        require POSIX;
        POSIX::_exit(0);
    }
    push @pid, $pid;
}
waitpid $_, 0 for @pid;
my $m = JSON::PP->new->utf8->decode(slurp("$d3/map.json"))->{collections}{default};
my %ph = reverse %{ $m->{mappings}{data} };
is scalar(keys %{ $m->{mappings}{data} }), 70, 'concurrent writers: nothing lost';
is scalar(keys %ph), 70, 'concurrent writers: no duplicates';

done_testing;
