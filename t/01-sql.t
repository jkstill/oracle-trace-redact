use v5.14.1;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/lib", "$FindBin::Bin/../lib";
use TestUtil;

my $dir = newdir();
my $r = redactor($dir);

sub sql {    # redact one statement, check the round trip, return the new SQL
    my ($q, $red, $dep) = @_;
    $red ||= $r;
    my $t = sql_trace($q, $dep);
    my ($out, $res) = run($red, redact => $t);
    defined $out or return "FAILED: $res";
    my ($back) = run($red, restore => $out);
    is $back, $t, 'round trip';                                            # T30
    $out =~ /sqlid='9whtn601zbbm7'\n(.*)\nEND OF STMT\nPARSE #140:c=1,e=2,.*plh=677573409/s;
    return $1;
}

# T01 T02 T03 and the example in the specification
is sql("select * from users where username = 'admin' and password = 'password123'"),
    "select * from users where username = 'REDACTED_000001' and password = 'REDACTED_000002'", 'distinct values';
is sql("select 'admin', 'Admin' from dual"), "select 'REDACTED_000001', 'REDACTED_000003' from dual", 'reuse, case-sensitive';
my ($b) = run($r, redact => bind_trace([ '01', '"admin"' ]));
like $b, qr/value="REDACTED_000001"/, 'same value in SQL and bind';

# T06 T07 T08
is sql("select 'it''s' from dual"), "select 'REDACTED_000004' from dual", 'doubled quote';
is sql("select q'[it's]', nQ'{it's}', q'!it's!', N'it''s' from dual"),
    "select q'[REDACTED_000004]', nQ'{REDACTED_000004}', q'!REDACTED_000004!', N'REDACTED_000004' from dual", 'alternative quoting';
is sql("select 'two\nlines', '' from\n dual"), "select 'REDACTED_000005', '' from\n dual", 'multiline, empty';
is sql(qq{select "it's ""x""", :"SYS_B_0", :b1 from t}), qq{select "it's ""x""", :"SYS_B_0", :b1 from t}, 'identifiers and binds';
is sql("select 'END OF STMT' from dual"), "select 'REDACTED_000006' from dual", 'terminator inside a line';
is sql("begin x(date'2020-01-01'); execute immediate 'delete t where a=''b'''; end;"),
    "begin x(date'REDACTED_000007'); execute immediate 'REDACTED_000008'; end;", 'PL/SQL';
is sql("select 'caf\xc3\xa9', '\xff\xfe' from dual"), "select 'REDACTED_000009', 'REDACTED_000010' from dual", 'UTF-8 and invalid UTF-8';

# comments and hints
is sql("select /*+ full(t) */ /* bob's */ a -- note\nfrom t /*+ not a hint */"),
    "select /*+ full(t) */ /*REDACTED_000011*/ a --REDACTED_000012\nfrom t /*REDACTED_000013*/", 'comments';
is sql("select --+ full(t)\n a from t"), "select --+ full(t)\n a from t", 'line hint';

# T09
is sql("select 1 from obj\$ where name = 'admin'", $r, 2), "select 1 from obj\$ where name = 'REDACTED_000001'", 'recursive SQL';

# T10 T11 T22
is sql("select * from v where sql_id = '9whtn601zbbm7' and v.\"SQLID\" in ('a','b') and 'c' = x.sql_id"),
    "select * from v where sql_id = '9whtn601zbbm7' and v.\"SQLID\" in ('a','b') and 'c' = x.sql_id", 'sql_id kept';
like sql("select * from v where sql_id = 'x'||'y' and f(sql_id, '9whtn601zbbm7') = 'z'"),
    qr/sql_id = 'REDACTED_\d+'\|\|'REDACTED_\d+' and f\(sql_id, 'REDACTED_\d+'\) = 'REDACTED_\d+'/, 'ambiguous is redacted';
is sql("insert into h (a, sql_id, bind_data, module) values (f('admin', 2), 'keepme', 'beda0a', 'app')"),
    "insert into h (a, sql_id, bind_data, module) values (f('REDACTED_000001', 2), 'keepme', 'BINDDATA_000001', 'MODULE_000001')", 'insert';
is sql("update h set binddata = 'beda0a', action='go' where id = 3"),
    "update h set binddata = 'BINDDATA_000001', action='ACTION_000001' where id = 3", 'update';
my $keep = redactor($dir, policy => { module => 0 });
is sql("select 1 from s where module = 'app' and action = 'go'", $keep),
    "select 1 from s where module = 'app' and action = 'ACTION_000001'", 'module preserved';

# numeric literals
is sql('select 42, 1.5e3, a1 from t where x between 1 and 10'), 'select 42, 1.5e3, a1 from t where x between 1 and 10', 'numbers kept';
my $d2 = newdir();
my $num = redactor($d2, policy => { 'numeric-literal' => 1 });
is sql("select 42, 1.5e3, col1 from t where x=7and plan_hash_value = 99", $num),
    "select REDACTED_000001, REDACTED_000002, col1 from t where x=REDACTED_000003and plan_hash_value = 99", 'numbers redacted';

# T24 truncation
my $cut = sql_trace("select 'secret' from t");
$cut =~ s/' from t\n.*//s;
my ($o, $e) = run($r, redact => $cut);
ok !defined $o, 'strict: no output';
is $e->kind, 'parse', 'strict: parse error';
unlike "$e", qr/secret/, 'message has no data';
my $p = redactor($dir, strict => 0);
($o, $e) = run($p, redact => $cut);
unlike $o, qr/secret/, 'permissive: still redacted';
cmp_ok $e->{unresolved}, '>', 0, 'permissive: reported';

# PARSE ERROR has no END OF STMT
my $pe = "PARSE ERROR #140:len=31 dep=0 uid=108 oct=3 lid=108 tim=5 err=1756\nselect * from t where a = 'oops\nCLOSE #140:c=0,e=1,dep=0,type=0,tim=6\n";
($o, $e) = run($r, redact => $pe);
like $o, qr/err=1756\nselect \* from t where a = 'REDACTED_\d+\nCLOSE #140:c=0/, 'PARSE ERROR';
is((run($r, restore => $o))[0], $pe, 'PARSE ERROR round trip');

# T23 cursor reuse
my $two = sql_trace("select 'admin' from t") . sql_trace('select 1 from t');
($o) = run($r, redact => $two);
is((run($r, restore => $o))[0], $two, 'cursor reuse');

done_testing;
