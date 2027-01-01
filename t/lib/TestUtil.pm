package TestUtil;

use v5.14.1;
use warnings;
use Exporter 'import';
use File::Temp ();
use FindBin ();

our @EXPORT = qw(newdir slurp spew redactor run cli sql_trace bind_trace trace_header);

my $ROOT = "$FindBin::Bin/..";

sub newdir { File::Temp->newdir }    # mode 0700

sub slurp { open my $fh, '<:raw', $_[0] or die "$_[0]: $!"; local $/; my $x = <$fh>; $x // '' }
sub spew  { open my $fh, '>:raw', $_[0] or die "$_[0]: $!"; print $fh $_[1]; close $fh or die $! }

sub redactor {
    my ($dir, %o) = @_;
    require Oracle::Trace::Redact;
    return Oracle::Trace::Redact->new(map_file => "$dir/map.json", format => 'trace', %o);
}

# Run one operation on a string; returns (output or undef, result or error).
sub run {
    my ($r, $op, $text) = @_;
    my $d = newdir();
    spew("$d/in", $text);
    my $m = "${op}_file";
    my $res = eval { $r->$m(input => "$d/in", output => "$d/out") };
    my $err = $@;
    return (-e "$d/out" ? slurp("$d/out") : undef, $res || $err);
}

# Run the command; returns (exit status, stdout, stderr).
sub cli {
    my ($stdin, @args) = @_;
    my $d = newdir();
    spew("$d/in", $stdin);
    my $pid = fork // die;
    if (!$pid) {
        open STDIN,  '<', "$d/in"  or die;
        open STDOUT, '>', "$d/out" or die;
        open STDERR, '>', "$d/err" or die;
        exec $^X, "-I$ROOT/lib", "$ROOT/bin/oracle-trace-redact", @args;
        die;
    }
    waitpid $pid, 0;
    return ($? >> 8, slurp("$d/out"), slurp("$d/err"));
}

sub sql_trace {
    my ($sql, $dep) = @_;
    $dep //= 0;
    return "=====================\n"
        . "PARSING IN CURSOR #140 len=" . length($sql) . " dep=$dep uid=108 oct=3 lid=108 tim=1 hv=2 ad='73c2e240' sqlid='9whtn601zbbm7'\n"
        . "$sql\nEND OF STMT\n"
        . "PARSE #140:c=1,e=2,p=0,cr=0,cu=0,mis=1,r=0,dep=$dep,og=1,plh=677573409,tim=3\n";
}

sub bind_trace {
    my @b = @_;    # [oacdty, text after "value=" or undef]
    my ($t, $i) = ("BINDS #140:\n", 0);
    for (@b) {
        $t .= " Bind#" . $i++ . "\n";
        if (!$_) { $t .= "  No oacdef for this bind.\n"; next }
        $t .= "  oacdty=$_->[0] mxl=32(30) mxlc=00 mal=00 scl=00 pre=00\n"
            . "  oacflg=05 fl2=1000000 frm=01 csi=873 siz=160 off=0\n"
            . "  kxsbbbfp=7ff08ec36870  bln=32  avl=04  flg=05\n";
        $t .= "  value=$_->[1]\n" if defined $_->[1];
    }
    return $t . "EXEC #140:c=92,e=92,p=0,cr=0,cu=0,mis=0,r=0,dep=0,og=1,plh=677573409,tim=4\n";
}

sub trace_header {
    my ($db, $inst, $host) = @_;
    return <<"E";
Trace file /u01/app/oracle/diag/rdbms/$db/$inst/trace/${inst}_ora_7948_MYTEST.trc
Oracle Database 19c Enterprise Edition Release 19.0.0.0.0 - Production
Version 19.12.0.0.0
Build label:    RDBMS_19.12.0.0.0DBRU_LINUX.X64_210715
ORACLE_HOME:    /u01/app/oracle/product/19.0.0/dbhome_1
System name:\tLinux
Node name:\t$host
Release:\t4.14.35
Version:\t#2 SMP Wed Jan 12 12:07:06 PST 2022
Machine:\tx86_64
Instance name: $inst
Redo thread mounted by this instance: 2
Oracle process number: 147
Unix process pid: 7948, image: oracle\@$host


E
}

1;
