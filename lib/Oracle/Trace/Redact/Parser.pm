package Oracle::Trace::Redact::Parser;

# Extended SQL trace (10046) parser. Feed it lines; it returns the text to
# write. State: header, normal, sql, parse_error, bind value, memory dump.

use v5.14.1;
use warnings;
use re '/a';
use Oracle::Trace::Redact::Error qw(throw);
use Oracle::Trace::Redact::Infrastructure qw(header_line free_text);
use Oracle::Trace::Redact::SQL qw(transform_sql);

# Lines that start a new record and so end whatever came before them.
my $RECORD = qr/\A(?:
      (?:PARSING\ IN\ CURSOR|PARSE\ ERROR|PARSE|EXEC|FETCH|CLOSE|UNMAP|SORT\ UNMAP|STAT|WAIT|BINDS|ERROR)\ \#[0-9]+
    | XCTEND\ rlbk= | =====+\s*\z | \*\*\*\ [0-9A-Z]
    | LOB[A-Z]*:\ | IFCD(?:SEND|RECV):\ | [ ]Bind\#[0-9]+\s*\z | END\ OF\ STMT\s*\z
    | Dump\ of\ memory\ from\ 0x | [ ]{2}An\ invalid\ number\ has\ been\ seen
    )/x;

my $SAFE = qr/\A(?:
      (?:PARSE|EXEC|FETCH|CLOSE|UNMAP|SORT\ UNMAP)\ \#[0-9]+:[a-z]+=[\w=,.-]*\s*\z
    | WAIT\ \#[0-9]+:\ nam='[^']*'\ ela=
    | STAT\ \#[0-9]+\ id=[0-9]+\ cnt=
    | BINDS\ \#[0-9]+:\s*\z
    | ERROR\ \#[0-9]+:\s*err=[0-9]+\ tim=[0-9]+\s*\z
    | XCTEND\ rlbk=[0-9]+,\ rd_only=[0-9]+
    | =====+\s*\z | \s*\z
    | LOB[A-Z]*:\ [a-z]+=[\w=,.-]*\s*\z
    | [ ]Bind\#[0-9]+\s*\z
    | [ ]{2}(?:oacdty|oacflg|kxsbbbfp)=[\w=()\ \t]*[\r\n]*\z
    | [ ]{2}No\ oacdef\ for\ this\ bind\.?\s*\z
    | IFCD(?:SEND|RECV):\ \([\w=,\ ]*\)\s*\z
    | [ ][0-9]+\ bytes\ (?:sent\ via\ fast-path|received\ via\ SQL\*Net|sent\ via\ SQL\*Net)\s*\z
    | [ ]{2}An\ invalid\ number\ has\ been\ seen\.\s*Memory\ contents\ are\ :\s*\z
    | toid\ ptr\ value=[0-9A-F]+\ length=[0-9]+\s*\z
    | Dump\ of\ memory\ from\ 0x[0-9A-Fa-f]+\ to\ 0x[0-9A-Fa-f]+\s*\z
    )/x;

my %NUMERIC = map { $_ => 1 } 2, 3, 4, 6, 21, 22, 29, 68, 91, 100, 101;
my $NUMBER  = qr/\A[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\z|\A(?:#+|[+-]?(?:Inf|Nan|~))\z/i;

sub new {
    my ($class, $ctx, $max) = @_;
    return bless { ctx => $ctx, max => $max, state => '', header => 0,
                   dty => undef, buf => [], size => 0 }, $class;
}

sub _hold {
    my ($self, $line) = @_;
    push @{ $self->{buf} }, $line;
    $self->{size} += length $line;
    throw('parse', "line $self->{ctx}{line}: statement or bind value exceeds the record size limit")
        if $self->{size} > $self->{max};
}

sub _take {
    my ($self) = @_;
    my $text = join '', @{ $self->{buf} };
    @{$self}{qw(buf size state)} = ([], 0, '');
    return $text;
}

sub line {
    my ($self, $line) = @_;
    my $state = $self->{state};
    my $ctx   = $self->{ctx};
    my $out   = '';

    if ($state eq 'sql') {
        if ($line =~ /\AEND OF STMT\s*\z/) { return $self->_sql . $line }
        if ($line !~ /\A(?:PARSING IN CURSOR #[0-9]+ len=|={10,}\s*\z)/) { $self->_hold($line); return '' }
        $ctx->unresolved('SQL statement without END OF STMT');
        $out = $self->_sql;
    }
    elsif ($state eq 'parse_error') {
        if ($line !~ $RECORD) { $self->_hold($line); return '' }
        $out = $self->_sql;
    }
    elsif ($state eq 'value') {
        if ($line !~ $RECORD) { $self->_hold($line); return '' }
        $out = $self->_value;
    }
    elsif ($state eq 'dump') {
        my $row = $self->_dump_row($line);
        return $row if defined $row;
        # a timestamp can interrupt a dump
        return $line if $line =~ /\A(?:\*\*\* [0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9:.+-]+)?\s*\z/;
        $self->{state} = '';
    }
    elsif ($state eq 'toid') {
        $self->{state} = '';
        return $line if $line =~ /\A[0-9A-F]{32}\s*\z/;
    }
    return $out . $self->_record($line);
}

sub _record {
    my ($self, $line) = @_;
    my $ctx = $self->{ctx};

    if ($line =~ $SAFE) {
        if    ($line =~ /\A  oacdty=([0-9]+)/) { $self->{dty} = $1 + 0 }
        elsif ($line =~ /\A Bind#/)            { $self->{dty} = undef }
        elsif ($line =~ /\ADump of memory/)    { $self->{state} = 'dump' }
        elsif ($line =~ /\Atoid ptr/)          { $self->{state} = 'toid' }
        return $line;
    }
    if ($line =~ /\A\s+value=/) {
        $self->{value_line} = $ctx->{line};
        $self->{state} = 'value';
        $self->_hold($line);
        return '';
    }
    if ($line =~ /\APARSING IN CURSOR #[0-9]+ len=[0-9]+ [\w =']+\s*\z/) {
        $self->{header} = 0;
        $self->{state}  = 'sql';
        $self->{stmt_line} = $ctx->{line};
        return $line;
    }
    if ($line =~ /\APARSE ERROR #[0-9]+:[\w =,-]+\s*\z/) {
        $self->{header} = 0;
        $self->{state}  = 'parse_error';
        $self->{stmt_line} = $ctx->{line};
        return $line;
    }

    $line =~ s/([\r\n]*)\z//;
    my $eol = $1;
    $self->{header} = 1 if $line =~ /\A(?:Trace|Dump) file /;
    my $new = header_line($ctx, $line, $self->{header});
    if (defined $new) {
        $self->{header} = 0 if $line =~ /\A\*\*\* /;
        return $new . $eol;
    }
    # oradebug echoes commands; only tracefile_name prints something sensitive
    return $line . $eol
        if $line =~ /\A(?:Processing Oradebug command|Oradebug command) '(?:setmypid|event [0-9]+ trace name context (?:forever, level [0-9]+|off)|tracefile_name|unlimit|flush_cache|flush|close_trace|setorapid [0-9]+|setospid [0-9]+)'(?: console output: <none>)?\s*\z/;
    $ctx->unresolved('unrecognised record');
    return free_text($ctx, $line, {}) . $eol;
}

# Used by restore: does this line end a statement opened by $start?
sub ends_sql {
    my ($start, $line) = @_;
    return $line =~ $RECORD if $start eq 'PARSE ERROR';
    return $line =~ /\A(?:END OF STMT\s*\z|PARSING IN CURSOR #[0-9]+ len=|={10,}\s*\z)/;
}

sub _sql {
    my ($self) = @_;
    my $was = $self->{state};
    my $ctx = $self->{ctx};
    my $sql = $self->_take;
    local $ctx->{line} = $self->{stmt_line};
    my ($out, $err) = transform_sql($sql, sub { $ctx->sub(@_) });
    # Statements that failed to parse are expected to be malformed; the
    # unterminated part has been replaced to its end.
    $ctx->unresolved($err) if $err && $was ne 'parse_error';
    return $out;
}

sub _value {
    my ($self) = @_;
    my $ctx  = $self->{ctx};
    my $text = $self->_take;
    local $ctx->{line} = $self->{value_line};
    my ($pre, $v, $post) = $text =~ /\A(\s+value=)(.*?)(\s*)\z/s;
    return $text if $v eq '' || $v eq 'NULL';
    my $dty = $self->{dty} // 0;
    if ($v =~ /\A"(.*)"(\.*)\z/s) {
        my ($body, $dots) = ($1, $2);
        return $text if $body !~ /\S/;
        return qq{$pre"} . $ctx->sub('bind', 'data', $body) . qq{"$dots$post};
    }
    if ($v =~ /\A"(.*)\z/s) {
        $ctx->unresolved('unterminated bind value');
        return qq{$pre"} . $ctx->sub('bind', 'data', $1) . $post;
    }
    return $pre . ($v =~ /\A#/ ? $v : $ctx->sub('numeric-bind', 'data', $v)) . $post
        if $NUMERIC{$dty} && $v =~ $NUMBER;
    $ctx->unresolved('unrecognised bind value') if $v =~ /\n/;
    return $pre . $ctx->sub('bind', 'bind_data', $v) . $post;
}

# Hex rows: address, groups of hex digits, the same bytes as text.
sub _dump_row {
    my ($self, $line) = @_;
    if ($line =~ /\A(\s*[0-9A-Fa-f]{6,16} )([0-9A-FXa-f ]+)\[(.*)\](\s*)\z/s) {
        my ($addr, $hex, $chars, $post) = ($1, $2, $3, $4);
        return $line unless $self->{ctx}->dump_row;
        $hex =~ tr/0-9A-Fa-f/X/;
        return "$addr$hex\[" . ('.' x length $chars) . "]$post";
    }
    return $line if $line =~ /\A\s*Repeat [0-9]+ times\s*\z/;
    return undef;
}

# End of input. Returns any remaining text.
sub finish {
    my ($self) = @_;
    my $state = $self->{state};
    if ($state eq 'sql') {
        $self->{ctx}->unresolved('input ends inside a SQL statement');
        return $self->_sql;
    }
    return $self->_sql   if $state eq 'parse_error';
    return $self->_value if $state eq 'value';
    return '';
}

1;
