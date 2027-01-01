use v5.14.1;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/lib", "$FindBin::Bin/../lib";
use TestUtil;

my $d = newdir();
my $in = trace_header('cdb', 'cdb2', 'db01.example.com') . sql_trace("select 'secret' from t where n = 5");
spew("$d/in", $in);
my @m = ('--map', "$d/map");

my ($rc, $out, $err) = cli('', @m, '--input', "$d/in", '--output', "$d/out", '--stats');
is $rc, 0, 'redact';
is $out, '', 'nothing on stdout';
like $err, qr/replaced data 1$/m, 'statistics on stderr';
unlike $err, qr/secret|db01|cdb2/, 'no values in messages';                              # T37
is((cli($in, @m))[1], slurp("$d/out"), 'stdin gives the same output');                    # T34
is((cli('', @m, '--restore', '--input', "$d/out"))[1], $in, 'restore');
is((cli('', @m, '--restore', '--input', "$d/out", '--output', "$d/back"))[0], 0, 'restore to file');
is((stat "$d/back")[2] & 0777, 0600, 'restored file is private');

($rc, $out) = cli($in, @m, '--redact', 'numeric-literal', '--preserve', 'hostname');
like $out, qr/db01\.example\.com.*n = REDACTED_\d+/s, 'category options';

is((cli($in))[0], 1, 'no map');
is((cli($in, @m, '--bogus'))[0], 1, 'bad option');
is((cli($in, @m, '--redact', 'nope'))[0], 1, 'bad category');
is((cli($in, @m, '--redact', 'pdb', '--preserve', 'pdb'))[0], 1, 'contradiction');
is((cli('', @m, '--input', "$d/none"))[0], 2, 'missing input');
is((cli($in, '--map', "$d/none/map"))[0], 3, 'missing map directory');
is((cli($in, @m, '--restore', '--collection', 'none'))[0], 3, 'missing collection');
($rc, $out, $err) = cli("$in\nodd secret line\n", @m);
is $rc, 4, 'strict rejection';
is $out, '', 'strict: no output';
unlike $err, qr/secret/, 'strict: no values';
($rc, $out, $err) = cli("$in\nodd line\n", @m, '--permissive');
is $rc, 5, 'permissive';
like $err, qr/REVIEW BEFORE TRANSFER: 1 unresolved/, 'permissive warning';
is((cli(sql_trace("select 'HOST_000099' from REDACTED_000099"), @m, '--restore'))[0], 6, 'restore failure');

($rc, $out, $err) = cli("$in\nmail bob\@example.com on db01.example.com\n", @m, '--audit');
is $rc, 5, 'audit findings';
is $out, '', 'audit writes nothing';
like $err, qr/residual names: .*email 1, hostname 3/, 'audit counts';
unlike $err, qr/bob|db01/, 'audit shows no values';
is((cli(slurp("$d/out"), @m, '--audit'))[0], 0, 'audit of redacted output is clean');
is((cli('', '--help'))[0], 0, 'help');

done_testing;
