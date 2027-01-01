package Oracle::Trace::Redact::Infrastructure;

# Hosts, databases, instances, PDBs, services and sessions: in trace headers,
# in ADR paths, and in the free text of alert logs.
#
# The "ctx" passed around provides:
#   sub(category, namespace, value)   text to write for a value
#   known(namespace, value)           true when the value is already mapped
#   rules()                           custom rule patterns

use v5.14.1;
use warnings;
use re '/a';
use Exporter 'import';
use Oracle::Trace::Redact::Map ();

our @EXPORT_OK = qw(header_line path free_text residual);

my $PH = $Oracle::Trace::Redact::Map::PLACEHOLDER;

# Names supplied by Oracle; they identify nobody.
my %BUILTIN = map { $_ => 1 } 'CDB$ROOT', 'PDB$SEED', 'SYS$USERS', 'SYS$BACKGROUND';

my $TS   = qr/[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9:.]+(?:[+-][0-9:]+|Z)?/;
my $HOST = qr/[A-Za-z0-9](?:[\w-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[\w-]*[A-Za-z0-9])?)*/;
my $IP   = qr/\A[0-9]{1,3}(?:\.[0-9]{1,3}){3}\z/;
my $OMF  = qr/(?:onlinelog|datafile|controlfile|archivelog|autobackup|backupset|tempfile|changetracking|flashback|flashbacklog|parameterfile|password|standbylog|dumpset|arch|[0-9a-f]{32})/i;

my %CAT = (hostname => 'hostname', database => 'database', instance => 'instance',
           pdb => 'pdb', service => 'service', module => 'module',
           action => 'action', client => 'client-id', path => 'path');

sub _n {
    my ($ctx, $ns, $v) = @_;
    return $v if $v !~ /\S/ || $BUILTIN{$v};
    return $v if $ns eq 'hostname' && ($v =~ $IP || lc $v eq 'localhost');    # IPs: see ip-mask
    return $ctx->sub($CAT{$ns}, $ns, $v);
}

# Program names look like "sqlplus@host (TNS V1-V3)".
sub _program {
    my ($ctx, $v) = @_;
    $v =~ s/^([^@]*\@)($HOST)(?=\s|\z)/$1 . _n($ctx, 'hostname', $2)/e;
    return $v;
}

# A line of a trace header or session metadata. Returns undef when the line
# is not recognised. $_[2] is true inside the header block.
sub header_line {
    my ($ctx, $l, $in_header) = @_;
    if ($l =~ /\A\*\*\* /) {
        return $l if $l =~ /\A\*\*\* $TS\s*\z/;
        return $l if $l =~ /\A\*\*\* (?:SESSION ID|CONTAINER ID):\([0-9.]*\)(?: $TS)?\s*\z/;
        return $l if $l =~ /\A\*\*\* CLIENT DRIVER:\(.*\)(?: $TS)?\s*\z/;
        return $l if $l =~ /\A\*\*\* (?:DUMP FILE SIZE IS LIMITED TO [0-9]+ BYTES|TRACE SEGMENT .*) \*\*\*\s*\z/;
        return $1 . _n($ctx, 'pdb', $2) . $3
            if $l =~ /\A(\*\*\* $TS \()([^()]*)(\([0-9]+\)\)\s*)\z/;
        if ($l =~ /\A(\*\*\* (SERVICE NAME|MODULE NAME|ACTION NAME|CLIENT ID):\()(.*)(\)(?: $TS)?\s*)\z/) {
            my ($a, $f, $v, $z) = ($1, $2, $3, $4);
            my $ns = { 'SERVICE NAME' => 'service', 'MODULE NAME' => 'module',
                       'ACTION NAME' => 'action', 'CLIENT ID' => 'client' }->{$f};
            my $new = _n($ctx, $ns, $v);
            $new = _program($ctx, $v) if $ns eq 'module' && $new eq $v;
            return $a . $new . $z;
        }
        return $1 . path($ctx, $2) . $3
            if $l =~ /\A(\*\*\* TRACE (?:CONTINUED FROM|CONTINUES IN) FILE )(\S+)(.*)\z/;
        return undef;
    }
    return $1 . path($ctx, $2) . $3 if $l =~ /\A((?:Trace|Dump) file:? )(\S+)(\s*)\z/;
    return undef unless $in_header;

    return $1 . _n($ctx, 'hostname', $2) . $3 if $l =~ /\A(Node name:\s*)(\S+)(\s*)\z/;
    return $1 . _n($ctx, 'instance', $2) . $3 if $l =~ /\A(Instance name:\s*)(\S+)(\s*)\z/;
    return $1 . _n($ctx, 'database', $2) . $3
        if $l =~ /\A((?:Database|DB) (?:unique )?name\s*[:=]\s*)(\S+)(\s*)\z/i;
    if ($l =~ /\A((?:Unix process pid|Windows thread id): [0-9]+, image: )(.*)\z/) {
        return $1 . _program($ctx, $2);
    }
    return $1 . _home($ctx, $2) if $l =~ /\A(ORACLE_HOME\s*[:=]\s*)(.*)\z/;
    return $l if $l =~ /\A(?:System name|Release|Version|Machine|Build label|Redo thread mounted by this instance|Oracle process number|VM name|Storage)\b/;
    return $l if $l =~ /\AOracle (?:Database|AI Database) .*(?:Release|Production)/;
    return $l if $l =~ /\A(?:With the )?[A-Za-z, ]+(?:,|and|options?)\s*\z/;
    return undef;
}

# The standard part of ORACLE_HOME is kept; components equal to a known
# database or instance name are not.
sub _home { my ($ctx, $p) = @_; return _known_parts($ctx, $p) }

sub _known_parts {
    my ($ctx, $p) = @_;
    return join '/', map {
        my $c = $_;
        my ($ns) = grep { $ctx->known($_, $c) } qw(instance database);
        $ns ? _n($ctx, $ns, $c) : $c;
    } split m{/}, $p, -1;
}

# Replace the sensitive components of one path.
sub path {
    my ($ctx, $p) = @_;
    if ($p =~ m{\A(.*?/diag/)(rdbms|asm|asmtool|tnslsnr|crs|clients|[a-z]+)/([^/]+)(?:/([^/]+)(.*))?\z}s) {
        my ($root, $type, $one, $two, $rest) = ($1, $2, $3, $4, $5 // '');
        my $head = _known_parts($ctx, $root) . "$type/";
        if ($type eq 'rdbms' || $type eq 'asm') {
            my $db = _n($ctx, 'database', $one);
            return $head . $db unless defined $two;
            return $head . $db . '/' . _n($ctx, 'instance', $two) . _file($ctx, $rest, $two);
        }
        if ($type eq 'tnslsnr' || $type eq 'crs') {
            return $head . _n($ctx, 'hostname', $one) . (defined $two ? "/$two$rest" : '');
        }
        if ($type eq 'clients') {
            $one =~ s/\A(user_)(.+)/$1 . _n($ctx, 'client', $2)/es;
            return $head . $one . (defined $two ? "/$two$rest" : '');
        }
        $ctx->unresolved('unsupported diagnostic path');
        return $p;
    }
    # +DG/DB/ONLINELOG/..., /u01/oradata/DB/datafile/...
    $p =~ s{(?<=/)([^/]+)(?=/$OMF(?:/|\z))}{$1 =~ /\A$OMF\z|\Apdbseed\z/i ? $1 : _n($ctx, 'database', $1)}e;
    my ($dir, $file) = $p =~ m{\A(.*/)([^/]*)\z}s or return $p;
    $file =~ s/\A(alert_|log_|spfile|init|orapw|snapcf_|hc_|lk)([^.]+)(?=\.|\z)/
        $1 . ($ctx->known('instance', $2) ? _n($ctx, 'instance', $2) : $2)/e;
    return _known_parts($ctx, $dir) . $file;
}

# Trace file names start with the instance name.
sub _file {
    my ($ctx, $rest, $inst) = @_;
    my ($dir, $file) = $rest =~ m{\A(.*/)([^/]*)\z}s or return $rest;
    $file =~ s/\A(alert_|log_|)\Q$inst\E(?=[_.]|\z)/$1 . _n($ctx, 'instance', $inst)/e;
    # cdb2_ora_7948_IDENTIFIER.trc: the identifier is free text chosen by a user
    $file =~ s/(_[a-z][a-z0-9]{2,3}_[0-9]+_)(.+)(?=\.tr[cm]\z)/$1 . _n($ctx, 'path', $2)/e;
    return $dir . $file;
}

my $SQL_START = qr/\A(?:ALTER|CREATE|DROP|GRANT|REVOKE|ANALYZE|AUDIT|BEGIN|DECLARE|INSERT|UPDATE|DELETE|MERGE|SELECT|TRUNCATE|WITH|ORA-[0-9]+ signalled during:|Completed:)\b/i;

# One line of an alert log or other free text. $state carries an open SQL
# literal from one line to the next.
sub free_text {
    my ($ctx, $l, $state) = @_;
    if ($l eq '' || $l =~ /\A$TS\s*\z/ || $l =~ /\A[A-Z][a-z]{2} [A-Z][a-z]{2} [ 0-9]?[0-9] [0-9:]{8}(?: [A-Z]+)? [0-9]{4}\s*\z/) {
        $ctx->unresolved('unterminated literal') if delete $state->{open};
        return $l;
    }

    my %made;    # placeholders written on this line: never replaced again
    my $sub = sub {
        my ($ns, $v) = @_;
        return $v if $made{$v} || $v !~ /\S/;
        my $new = $ns eq 'data'   ? $ctx->sub('sql-literal', 'data', $v)
                : $ns eq 'custom' ? $ctx->sub(undef, 'custom', $v)
                :                   _n($ctx, $ns, $v);
        $made{$new} = 1 if $new ne $v;
        return $new;
    };

    if ($state->{open}) {
        if ($l =~ /\A([^']*)(.*)\z/s) {
            my ($a, $z) = ($1, $2);
            delete $state->{open} if $z ne '';
            $l = $sub->('data', $a) . $z;
            return $l if $z eq '';
        }
    }

    for my $re ($ctx->rules) {
        my ($out, $from) = ('', 0);
        while ($l =~ /$re/g) {
            my ($s, $e) = defined $-[1] ? ($-[1], $+[1]) : ($-[0], $+[0]);
            next if $s < $from || $e == $s;
            my $v = substr $l, $s, $e - $s;
            # a nested or digit-adjacent placeholder could not be restored
            if ($v =~ $PH || substr($l, $e, 1) =~ /[0-9]/) {
                $ctx->unresolved('custom rule match overlaps other text') unless $made{$v};
                next;
            }
            $out .= substr($l, $from, $s - $from) . $sub->('custom', $v);
            $from = $e;
        }
        $l = $out . substr $l, $from if $from;
    }

    # User-defined error text
    $l =~ s/(ORA-20[0-9]{3}: )(?!.*$PH)(.*\S)/$1 . $sub->('data', $2)/e;

    my $pdb_prefix = $l =~ s/\A([A-Za-z][\w\$#]*)(?=\([0-9]+\):)/$sub->('pdb', $1)/e;
    my $stmt = $l;
    $stmt =~ s/\A[\w\$#]+\([0-9]+\):// if $pdb_prefix;

    $l =~ s/\b(SID\s*=\s*')([^'*]+)(?=')/$1 . $sub->('instance', $2)/gie;
    $l =~ s/\b(IDENTIFIED BY (?:VALUES )?)(?!\*)([^\s;']+)/$1 . $sub->('data', $2)/gie;

    # Quoted strings: paths by component, anything else as a whole
    $l =~ s{(?<![\w'])'([^']*)'}{
        my $v = $1;
        $v =~ m{\A[+/]} || $v =~ /\A$PH\z/ && $made{$v} ? "'$v'" : "'" . $sub->('data', $v) . "'"
    }ge;
    if ($stmt =~ $SQL_START && $l =~ /\A((?:[^']|'[^']*')*)'([^']*)\z/) {
        $l = "$1'" . $sub->('data', $2);
        $state->{open} = 1;
    }

    $l =~ s{\b((?:started|stopped|starting|stopping) service )(\S+)}{
        my ($a, $v) = ($1, $2);
        $a . join('/', map { $sub->('service', $_) } split(m{/}, $v, -1))
    }gie;
    $l =~ s/\(((?:PDBNAME|CON_NAME)=)([^()\s]+)\)/"($1" . $sub->('pdb', $2) . ')'/gie;
    $l =~ s/(?<=\()([A-Za-z][\w\$#]*)(?=\([0-9]+\)\))/$sub->('pdb', $1)/ge;
    $l =~ s/(\bpluggable database )("?)((?!all\b)[A-Za-z][\w\$#]*)(?=" |" ?\z|;| ?\z| (?:open|clos|mount|dismount|pseudo|abort|with |admin|using|unplug|drop|save|discard|default|storage|rename|refresh|from|as |in |\(container))/$1 . $2 . $sub->('pdb', $3)/gie;
    $l =~ s/(\bservice )(\S+)(?= not found)/$1 . $sub->('service', $2)/gie;
    $l =~ s/(\b(?:Characterset for|PDB shutdown abort of|Audit Trail in) "?)([A-Za-z][\w\$#]*)(?=" ?,| is | \(container)/$1 . $sub->('pdb', $2)/ge;
    $l =~ s/(\bcreated internal service )(\S+)/$1 . $sub->('service', $2)/ge;
    $l =~ s/(\bORACLE instance )([\w\$#+]+)(?=, archival error| - )/$1 . $sub->('instance', $2)/gie;
    $l =~ s{(\bClient instance )([\w\$#+]+):([\w\$#+]+):($HOST)}{
        my ($a, $i, $d, $h) = ($1, $2, $3, $4);
        $a . $sub->('instance', $i) . ':' . $sub->('database', $d) . ':' . $sub->('hostname', $h)
    }e;
    $l =~ s/(\bhost ?name is )($HOST)/$1 . $sub->('hostname', $2)/gie;
    $l =~ s/(\b(?:Node name|System name on|hostname|host name)\s*:\s*)($HOST)/$1 . $sub->('hostname', $2)/gie;
    $l =~ s/(\bDBlink Name: )([^\s,]+)/$1 . $sub->('service', $2)/ge;
    if (index($l, '=') >= 0) {
        $l =~ s/(\binstance_name\s*=\s*"?)([\w\$#+]+)/$1 . $sub->('instance', $2)/gie;
        $l =~ s/(\bdb_(?:unique_)?name\s*=\s*"?)([\w\$#]+)/$1 . $sub->('database', $2)/gie;
        $l =~ s/(\bdb_domain\s*=\s*"?)($HOST)/$1 . $sub->('hostname', $2)/gie;
        $l =~ s/(\bservice(?:_names?)?\s*=\s*"?)([\w\$#.]+)/$1 . $sub->('service', $2)/gie;
        $l =~ s/(\(SID=)([^()]+)/$1 . $sub->('instance', $2)/gie;
        $l =~ s/(\(PROGRAM=)([^()]+)/$1 . $sub->('module', $2)/gie;
        $l =~ s/(\(USER=|\busername=)([^()\s]+)/$1 . $sub->('client', $2)/gie;
        $l =~ s/(\bhost(?:name)?\s*=\s*"?)($HOST)/$1 . $sub->('hostname', $2)/gie;
        $l =~ s/(\b(?:local|remote)_listener\s*=\s*"\s*)($HOST)(?=:[0-9])/$1 . $sub->('hostname', $2)/gie;
    }
    if (index($l, '@') >= 0) {
        $l =~ s/(\boracle\@)($HOST)/$1 . $sub->('hostname', $2)/ge;
        $l =~ s/(?<![\w@])[\w.+-]+\@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/$sub->('data', $&)/ge;
    }

    # Paths
    if (index($l, '/') >= 0) {
        my $pctx = bless { ctx => $ctx, sub => $sub }, 'Oracle::Trace::Redact::Infrastructure::Line';
        $l =~ s{(?<![\w.])[+/][^\s'",;:()\[\]=]*/[^\s'",;:()\[\]]*}{path($pctx, $&)}ge;
    }

    # Names already seen in a recognised position. Hosts always; other names
    # only when they do not look like an ordinary word.
    $l =~ s{(?<![\w\$#.-])[A-Za-z][\w\$#-]*(?:\.[\w-]+)*}{
        my $w = $&;
        my ($ns) = $made{$w} ? () : grep { _replaceable($_, $w) && $ctx->known($_, $w) } qw(hostname instance pdb database service);
        $ns ? $sub->($ns, $w) : $w
    }ge;
    return $l;
}

sub _replaceable {
    my ($ns, $w) = @_;
    return length $w >= 4 && ($ns eq 'hostname' || $w =~ /[0-9_.]/);
}

# Count of known infrastructure names and e-mail addresses left in a line.
sub residual {
    my ($ctx, $l) = @_;
    my %n;
    $n{email}++ while $l =~ /(?<![\w@])(?!oracle\@)[\w.+-]+\@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/g;
    while ($l =~ /(?<![\w\$#.-])[A-Za-z][\w\$#-]*(?:\.[\w-]+)*/g) {
        my $w = $&;
        next if $BUILTIN{$w};
        for my $ns (qw(hostname instance pdb database service)) {
            if ($ctx->known($ns, $w)) { $n{$ns}++; last }
        }
    }
    return \%n;
}

package Oracle::Trace::Redact::Infrastructure::Line;

# ctx wrapper that also honours the per-line "already replaced" list.
sub sub        { $_[0]{sub}->($_[2], $_[3]) }
sub known      { my $s = shift; $s->{ctx}->known(@_) }
sub unresolved { my $s = shift; $s->{ctx}->unresolved(@_) }

1;
