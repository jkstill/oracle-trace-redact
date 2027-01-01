use v5.14.1;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/lib", "$FindBin::Bin/../lib";
use TestUtil;

my $dir = newdir();
my $r = redactor($dir);

# T12 T13
my $perf = <<'E';
EXEC #140671164597736:c=92,e=92,p=0,cr=0,cu=0,mis=0,r=0,dep=0,og=1,plh=677573409,tim=2001605157797
FETCH #140671164597736:c=40,e=40,p=0,cr=16,cu=0,mis=0,r=0,dep=0,og=1,plh=677573409,tim=2001605157854
WAIT #140671164597736: nam='SQL*Net message to client' ela= 1 driver id=1952673792 #bytes=1 p3=0 obj#=-1 tim=2001605157873
STAT #140671164597736 id=1 cnt=0 pid=0 pos=1 obj=73 op='TABLE ACCESS FULL HOLIDAY (cr=16 pr=0 pw=0 time=40 us cost=5 size=90 card=1)'
XCTEND rlbk=0, rd_only=1, tim=2001605157874
ERROR #140671164597736:err=1013 tim=2001605157875
LOBREAD: c=0,e=177,p=0,cr=6,cu=0,tim=1413508329136179

*** 2023-06-02T15:23:30.000000-07:00
CLOSE #140671164597736:c=0,e=1,dep=0,type=1,tim=2001605157876
E
is((run($r, redact => $perf))[0], $perf, 'performance records unchanged');

# T14-T17
my $in = bind_trace([ '01', '"2234"' ], [ '01', '"5/9/2023 0:0:0"' ], undef, [ '02', '42' ], [ '02', '-1.5' ],
    [ '02', '###' ], [ '12', '"10/16/2014 18:12:9"' ], [ '23', '28CA6227F792' ], [ '96', '""' ], [ '01', undef ],
    [ '01', qq{"say "hi"\n\n  there"} ], [ '02', 'junk' ], [ '123', undef ]);
my ($out) = run($r, redact => $in);
is_deeply [ $out =~ /^  value=(.*)$/mg ],
    [ '"REDACTED_000001"', '"REDACTED_000002"', 42, '-1.5', '###', '"REDACTED_000003"', 'BINDDATA_000001', '""',
      '"REDACTED_000004"', 'BINDDATA_000002' ], 'binds';
is((run($r, restore => $out))[0], $in, 'bind round trip');
(my $meta = $in)   =~ s/^  value=.*?(?=^ Bind|^EXEC)//msg;
(my $meta2 = $out) =~ s/^  value=.*?(?=^ Bind|^EXEC)//msg;
is $meta2, $meta, 'bind metadata unchanged';
my $num = redactor($dir, policy => { numeric_bind => 1 });
($out) = run($num, redact => bind_trace([ '02', '42' ]));
like $out, qr/value=REDACTED_\d+\n/, 'numeric bind on request';
is((run($r, restore => $out))[0], bind_trace([ '02', '42' ]), 'numeric bind round trip');

# memory dumps
my $dump = <<'E';
IFCDRECV: (bp=0x7fff38c3c260, bl=1, isdblink=0)
 12 bytes sent via fast-path
Dump of memory from 0x000000000BCA1501 to 0x000000000BCA150D
00BCA1500 53454352 01090000 09000000 00000000  [SECRET].........]

*** 2014-10-16 18:12:29.707
        Repeat 3 times
00BCA1510 00534543                             [SEC.]            
WAIT #1: nam='SQL*Net message to client' ela= 1 driver id=1413697536 #bytes=1 p3=0 obj#=-1 tim=1
E
my $res;
($out, $res) = run($r, redact => $dump);
unlike $out, qr/SEC|5345/, 'dump blanked';
like $out, qr/^00BCA1510 XXXXXXXX {29}\[\.{4}\] {12}$/m, 'dump layout kept';
is length $out, length $dump, 'same size';
is $res->{dump_rows}, 2, 'dump rows counted';
is((run($r, redact => $out))[0], $out, 'blanked dump accepted again');
is((run(redactor($dir, policy => { 'memory-dump' => 0 }), redact => $dump))[0], $dump, 'dump preserved on request');

# T18-T22 and section 6.3
my $d3  = newdir();
my $r3  = redactor($d3);
my $hdr = trace_header('cdb', 'cdb2', 'racnode02.example.com') . <<'E';
*** 2023-06-02T15:23:29.596537-07:00 (PDB1(3))
*** SESSION ID:(1208.5243) 2023-06-02T15:23:29.596551-07:00
*** CLIENT ID:() 2023-06-02T15:23:29.596553-07:00
*** SERVICE NAME:(pdb1) 2023-06-02T15:23:29.596556-07:00
*** MODULE NAME:(perl@clienthost (TNS V1-V3)) 2023-06-02T15:23:29.596558-07:00
*** ACTION NAME:() 2023-06-02T15:23:29.596561-07:00
*** CLIENT DRIVER:(DBD::Oracle : 1.83) 2023-06-02T15:23:29.596563-07:00
*** CONTAINER ID:(3) 2023-06-02T15:23:29.596565-07:00
*** 2023-06-02T15:23:29.596537-07:00 (CDB$ROOT(1))
E
($out) = run($r3, redact => $hdr);
(my $want = $hdr) =~ s/racnode02\.example\.com/HOST_000001/g;
$want =~ s{/cdb/cdb2/trace/cdb2_}{/DBNAME_000001/INSTNAME_000001/trace/INSTNAME_000001_};
$want =~ s/Instance name: cdb2/Instance name: INSTNAME_000001/;
$want =~ s/\(PDB1\(/(PDBNAME_000001(/;
$want =~ s/\(pdb1\)/(SERVICE_000001)/;
$want =~ s/\(perl\@clienthost \(TNS V1-V3\)\)/(MODULE_000001)/;
is $out, $want, 'header and session metadata';
is((run($r3, restore => $out))[0], $hdr, 'header round trip');
($out) = run($r3, redact => trace_header('cdb', 'cdb1', 'racnode01.example.com'));
like $out, qr/INSTNAME_000002_ora.*Node name:\tHOST_000002/s, 'second RAC instance';
($out) = run(redactor($d3, policy => { module => 0 }), redact => $hdr);
like $out, qr/MODULE NAME:\(perl\@HOST_000003 \(TNS V1-V3\)\)/, 'preserved module still hides the host';
($out) = run(redactor($d3, policy => { path => 1 }), redact => $hdr);
like $out, qr/_ora_7948_PATH_000001\.trc/, 'trace identifier on request';
(my $home = $hdr) =~ s{19\.0\.0/dbhome_1}{11.2/cdb2};
($out) = run($r3, redact => $home);
like $out, qr{ORACLE_HOME:    /u01/app/oracle/product/11\.2/INSTNAME_000001\n}, 'instance name in ORACLE_HOME';

# T24
my $odd = $perf . "Something about scott\@example.com\n";
my $e;
($out, $e) = run($r, redact => $odd);
ok !defined $out && $e->kind eq 'parse', 'unknown record rejected';
unlike "$e", qr/scott/, 'no data in the message';
($out, $e) = run(redactor($dir, strict => 0), redact => $odd);
unlike $out, qr/scott/, 'permissive: e-mail still removed';
is_deeply $e->{locations}, [ [ 11, 'unrecognised record' ] ], 'permissive: location reported';

# T31
for my $t ("select 'x' from t", "select 1 -- c\nfrom t") {
    (my $crlf = sql_trace($t)) =~ s/\n/\r\n/g;
    ($out) = run($r, redact => $crlf);
    unlike $out, qr/(?<!\r)\n/, 'CRLF kept';
    is((run($r, restore => $out))[0], $crlf, 'CRLF round trip');
}
chomp(my $nonl = $perf);
is((run($r, redact => $nonl))[0], $nonl, 'missing final newline');

# T32
my $small = redactor($dir, max_record => 2000);
($out, $e) = run($small, redact => sql_trace("select '" . 'x' x 3000 . "' from t"));
ok !defined $out && $e->kind eq 'parse', 'oversized record rejected';

done_testing;
