use v5.14.1;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/lib", "$FindBin::Bin/../lib";
use TestUtil;

my $dir = newdir();
my $r = redactor($dir, format => 'alert');
my $ts = "2024-11-14T13:42:41.601193-08:00\n";

sub line {    # redact one entry, check the round trip
    my ($l, $red) = @_;
    $red ||= $r;
    my ($out, $res) = run($red, redact => "$ts$l\n");
    defined $out or return "FAILED: $res";
    is((run($red, restore => $out))[0], "$ts$l\n", 'round trip');
    $out =~ s/\A\Q$ts\E//;
    chomp $out;
    return $out;
}

is line('Errors in file /u01/app/oracle/diag/rdbms/cdb/cdb2/trace/cdb2_arc0_123.trc:'),
    'Errors in file /u01/app/oracle/diag/rdbms/DBNAME_000001/INSTNAME_000001/trace/INSTNAME_000001_arc0_123.trc:', 'ADR path';
is line('PDB1(3):Started service sales/sales/sales.example.com'),
    'PDBNAME_000001(3):Started service SERVICE_000001/SERVICE_000001/SERVICE_000002', 'PDB prefix, service';
is line("ALTER SYSTEM SET remote_listener=' rac-scan:1521' SCOPE=MEMORY SID='cdb2';"),
    "ALTER SYSTEM SET remote_listener='REDACTED_000001' SCOPE=MEMORY SID='INSTNAME_000001';", 'ALTER SYSTEM';
is line("  Current log# 4 seq# 31 mem# 0: +DATA/cdb/ONLINELOG/group_4.270.11"),
    "  Current log# 4 seq# 31 mem# 0: +DATA/DBNAME_000001/ONLINELOG/group_4.270.11", 'ASM path';
is line("ORA-00312: online log 4 thread 2: '+DATA/cdb/ONLINELOG/group_4.270.11'"),
    "ORA-00312: online log 4 thread 2: '+DATA/DBNAME_000001/ONLINELOG/group_4.270.11'", 'quoted path';
is line('ORA-20001: customer Jane Doe is over limit'), 'ORA-20001: REDACTED_000002', 'user error text';    # T33
is line('ORACLE Instance cdb2, archival error, archiver continuing'),
    'ORACLE Instance INSTNAME_000001, archival error, archiver continuing', 'instance';
is line('create user x identified by hunter2;'), 'create user x identified by REDACTED_000003;', 'password';
is line('create user x identified by *'), 'create user x identified by *', 'masked password';
is line('(ADDRESS=(PROTOCOL=TCP)(HOST=db01.example.com)(PORT=1521))(CONNECT_DATA=(SERVICE_NAME=sales)(CID=(PROGRAM=app)(HOST=web1)(USER=jane)))'),
    '(ADDRESS=(PROTOCOL=TCP)(HOST=HOST_000001)(PORT=1521))(CONNECT_DATA=(SERVICE_NAME=SERVICE_000001)(CID=(PROGRAM=MODULE_000001)(HOST=HOST_000002)(USER=CLIENT_000001)))', 'connect descriptor';
is line('(HOST=10.1.2.3)(PORT=1521)'), '(HOST=10.1.2.3)(PORT=1521)', 'IP address left for ip-mask';
is line('lost contact with db01.example.com'), 'lost contact with HOST_000001', 'known host in prose';
is line("The system can't open the users' file"), "The system can't open the users' file", 'apostrophes';
is line("Warning (PDBNAME=CDB\$ROOT) CDB\$ROOT(1):x"), "Warning (PDBNAME=CDB\$ROOT) CDB\$ROOT(1):x", 'Oracle-supplied names';
is line("ALTER TABLE t MODIFY PARTITION p ADD VALUES ('one\ntwo', 'three')"),
    "ALTER TABLE t MODIFY PARTITION p ADD VALUES ('REDACTED_000004\nREDACTED_000005', 'REDACTED_000006')", 'literal across lines';
is line('Thread 2 advanced to log sequence 99 (LGWR switch),  current SCN: 12345'),
    'Thread 2 advanced to log sequence 99 (LGWR switch),  current SCN: 12345', 'recovery information';

is line('Pluggable database SALES1 opened in read write mode'), 'Pluggable database PDBNAME_000002 opened in read write mode', 'PDB in a message';
is line('Unable to restore state for pluggable database due to errors'),
    'Unable to restore state for pluggable database due to errors', 'prose is not a PDB name';

# classic timestamps, autodetection
my ($o) = run(redactor($dir, format => 'auto'), redact => "Thu Nov 14 13:42:41 2024\nStopped service sales\n");
is $o, "Thu Nov 14 13:42:41 2024\nStopped service SERVICE_000001\n", 'classic timestamp';
my $e;
($o, $e) = run(redactor($dir, format => 'auto'), redact => "hello\nworld\n");
ok !defined $o && $e->kind eq 'config', 'ambiguous format refused';

# custom rules
spew("$dir/cfg", '{"preserve":["service"],"rules":[{"name":"account","pattern":"acct (\\\\w+)"}]}');
my $g = redactor($dir, format => 'generic', config => "$dir/cfg");
is line('login acct zz81 ok; Stopped service sales', $g), 'login acct CUSTOM_000001 ok; Stopped service sales', 'custom rule';
for my $bad ('{"rules":[{"pattern":"("}]}', '{"redact":["nope"]}', '{"redact":["pdb"],"preserve":["pdb"]}', '[]', '{"x":1}') {
    spew("$dir/bad", $bad);
    ok !eval { redactor($dir, config => "$dir/bad"); 1 } && $@->kind eq 'config', "rejected: $bad";
}

done_testing;
