package Oracle::Trace::Redact;

use v5.14.1;
use warnings;
use re '/a';
use Fcntl qw(O_RDONLY);
use File::Basename qw(dirname);
use File::Spec ();
use File::Temp ();
use IO::Handle ();
use Oracle::Trace::Redact::Error qw(throw);
use Oracle::Trace::Redact::Infrastructure qw(free_text residual);
use Oracle::Trace::Redact::Map ();
use Oracle::Trace::Redact::Parser ();
use Oracle::Trace::Redact::Policy ();
use Oracle::Trace::Redact::SQL qw(restore_sql);
use Oracle::Trace::Redact::Store ();

our $VERSION = '0.01';

use constant { BLOCK => 1 << 20, MAX_LOCATIONS => 20 };
my $PH = $Oracle::Trace::Redact::Map::PLACEHOLDER;

my %OPTION = map { $_ => 1 } qw(map_file collection format strict policy config max_record);

sub new {
    my ($class, %o) = @_;
    for (keys %o) { throw('config', "unknown option '$_'") unless $OPTION{$_} }
    throw('config', 'a map file is required') unless defined $o{map_file} && length $o{map_file};
    my $self = bless {
        map_file   => $o{map_file},
        collection => $o{collection} // 'default',
        format     => $o{format} // 'auto',
        strict     => $o{strict} // 1,
        max        => $o{max_record} // 16 * 1024 * 1024,
        policy     => Oracle::Trace::Redact::Policy->new(config => $o{config}, set => $o{policy}),
    }, $class;
    throw('config', 'invalid collection name') unless $self->{collection} =~ /\A[\w.-]+\z/;
    throw('config', 'invalid format') unless $self->{format} =~ /\A(?:auto|trace|alert|generic)\z/;
    $self->_reset;
    return $self;
}

sub _reset {
    my ($self) = @_;
    $self->{stats} = { lines => 0, replaced => {}, unresolved => 0, locations => [],
                       dump_rows => 0, lookalikes => 0, residual => {} };
    $self->{line} = 0;
}

sub statistics { $_[0]{stats} }

# ---- services used by the parser --------------------------------------------

sub sub {
    my ($self, $cat, $ns, $v) = @_;
    return $v if defined $cat && !$self->{policy}->on($cat);
    $self->{stats}{replaced}{$ns}++;
    return $self->{map}->placeholder($ns, $v);
}

sub known { defined $_[0]{map}->lookup($_[1], $_[2]) }
sub rules { $_[0]{policy}->rules }

sub dump_row {
    my ($self) = @_;
    return 0 unless $self->{policy}->on('memory-dump');
    return ++$self->{stats}{dump_rows};
}

sub unresolved {
    my ($self, $why) = @_;
    throw('parse', "line $self->{line}: $why (strict mode; no output written)") if $self->{strict};
    my $s = $self->{stats};
    $s->{unresolved}++;
    push @{ $s->{locations} }, [ $self->{line}, $why ] if @{ $s->{locations} } < MAX_LOCATIONS;
}

# ---- input --------------------------------------------------------------------

# Calls $code with array refs of complete lines. Lines longer than the record
# limit are rejected, so memory stays bounded whatever the input looks like.
sub _blocks {
    my ($self, $fh, $code) = @_;
    binmode $fh;
    my $tail = '';
    while (1) {
        my $n = sysread $fh, my $buf, BLOCK;
        if (!defined $n) { next if $!{EINTR}; throw('io', "cannot read input: $!") }
        last unless $n;
        my $nl = rindex $buf, "\n";
        if ($nl < 0) {
            $tail .= $buf;
            throw('parse', 'a line exceeds the record size limit') if length $tail > $self->{max};
            next;
        }
        my $block = $tail . substr $buf, 0, $nl + 1;
        $tail = substr $buf, $nl + 1;
        $code->($block);
    }
    $code->($tail) if length $tail;
}

sub _detect {
    my ($self, $block) = @_;
    return $self->{format} unless $self->{format} eq 'auto';
    my $head = substr $block, 0, 65536;
    return 'trace' if $head =~ /\A\s*(?:Trace|Dump) file \S|^PARSING IN CURSOR #[0-9]+ len=|^(?:EXEC|FETCH|WAIT|CLOSE) #[0-9]+:/m;
    return 'alert' if $head =~ /\A\s*(?:[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+[+-][0-9:]+|[A-Z][a-z]{2} [A-Z][a-z]{2} [ 0-9]?[0-9] [0-9:]{8}(?: [A-Z]+)? [0-9]{4})\r?\n/;
    # A log cut mid-entry: several timestamps alone on their lines
    my $ts = () = $head =~ /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+[+-][0-9:]+\r?$/mg;
    return 'alert' if $ts >= 3;
    throw('config', 'cannot identify the input format; use --format');
}

sub _redact_stream {
    my ($self, $in, $out, $name, $store) = @_;
    my ($parser, $format, %state);
    my $emit = sub { print {$out} $_[0] or throw('io', "cannot write temporary output: $!") };
    $self->_blocks($in, sub {
        my ($block) = @_;
        $format ||= $self->_detect($block);
        my $first = $self->{line} + 1;
        $self->_lookalikes($block, $first, $name, $store) if $block =~ $PH;
        $parser ||= Oracle::Trace::Redact::Parser->new($self, $self->{max}) if $format eq 'trace';
        my $text = '';
        for my $l ($block =~ /[^\n]*\n|[^\n]+\z/g) {
            $self->{line}++;
            if ($parser) { $text .= $parser->line($l); next }
            $l =~ s/(\r?\n)\z//;
            my $eol = $1 // '';
            my $new = free_text($self, $l, \%state);
            my $r   = residual($self, $new);
            $self->{stats}{residual}{$_} += $r->{$_} for keys %$r;
            $text .= $new . $eol;
        }
        $emit->($text);
    });
    $emit->($parser->finish) if $parser;
    $self->unresolved('unterminated literal') if $state{open};
    $self->{stats}{lines} = $self->{line};
}

sub _lookalikes {
    my ($self, $block, $line, $name, $store) = @_;
    (my $file = $name) =~ s/[\t\r\n]/?/g;
    my $log = '';
    for my $l (split /^/, $block) {
        while ($l =~ /$PH/g) {
            my $ph = $&;
            my $free = $self->{map}->reserve($ph);
            $self->{stats}{lookalikes}++;
            $log .= join("\t", $file, $line, $ph, $free ? 'reserved' : 'ALREADY-IN-USE') . "\n";
        }
        $line++;
    }
    $store->append_log($log);
}

# ---- output -------------------------------------------------------------------

sub _same { my ($a, $b) = @_; my @a = stat $a; my @b = stat $b; @a && @b && $a[0] == $b[0] && $a[1] == $b[1] }

sub _open_in {
    my ($self, $file) = @_;
    sysopen(my $fh, $file, O_RDONLY) or throw('io', "cannot open input file: $!");
    throw('io', 'input is not a regular file') if -d $fh;
    throw('config', 'input file is the map file') if _same($fh, $self->{map_file});
    return $fh;
}

sub _check_out {
    my ($self, $file, $in, $force) = @_;
    throw('config', 'output file is a symbolic link') if -l $file;
    my $abs = File::Spec->rel2abs($file);
    for ('', '.lock', '.lookalikes.log') {
        throw('config', 'output file is the map file or belongs to it')
            if _same($file, $self->{map_file} . $_) || $abs eq File::Spec->rel2abs($self->{map_file} . $_);
    }
    return unless -e $file;
    throw('config', 'output file is the input file') if _same($in, $file);
    throw('io', 'output file exists (use --force to replace it)') unless $force;
    throw('io', 'output is not a regular file') unless -f $file;
}

# Runs $work->($spool), then $commit, then publishes the spooled output.
sub _staged {
    my ($self, $o, $private, $work, $commit) = @_;
    my $file  = $o->{output};
    my $dir   = defined $file ? dirname($file) : File::Spec->tmpdir;
    my $spool = eval { File::Temp->new(DIR => $dir, TEMPLATE => '.otr-out.XXXXXXXX') }
        or throw('io', 'cannot create a temporary file for the output');
    binmode $spool;
    $work->($spool);
    $spool->flush or throw('io', "cannot write temporary output: $!");
    $commit->() if $commit;
    if (defined $file) {
        chmod 0666 & ~umask, $spool->filename unless $private;
        $spool->sync  or throw('io', "cannot write output: $!");
        close $spool  or throw('io', "cannot write output: $!");
        if ($o->{force}) { rename $spool->filename, $file or throw('io', "cannot create output file: $!") }
        else {    # link fails if the file has appeared meanwhile
            link $spool->filename, $file or throw('io', "cannot create output file: $!");
        }
        $spool->unlink_on_destroy(0) if $o->{force};
        return;
    }
    my $fh = $o->{out_fh};
    binmode $fh;
    seek $spool, 0, 0 or throw('io', "cannot read temporary output: $!");
    while (1) {
        my $n = read $spool, my $buf, BLOCK;
        throw('io', "cannot read temporary output: $!") unless defined $n;
        last unless $n;
        print {$fh} $buf or throw('io', "cannot write output: $!");
    }
    $fh->flush or throw('io', "cannot write output: $!");
}

sub _result { my ($self) = @_; return { %{ $self->{stats} } } }

# ---- public operations ----------------------------------------------------------

sub _redact {
    my ($self, $in, $name, $o) = @_;
    $self->_reset;
    my $store = Oracle::Trace::Redact::Store->new($self->{map_file});
    $store->lock;
    my $ok = eval {
        my $map = $self->{map} = Oracle::Trace::Redact::Map->new($store->read, $self->{collection});
        $self->_staged($o, 0,
            sub { $self->_redact_stream($in, $_[0], $name, $store) },
            sub { $store->write($map->serialize) if $map->dirty });
        1;
    };
    my $err = $@;
    $store->unlock;
    delete $self->{map};
    die $err unless $ok;
    return $self->_result;
}

sub redact_file {
    my ($self, %o) = @_;
    my $in = $self->_open_in($o{input});
    $self->_check_out($o{output}, $in, $o{force});
    return $self->_redact($in, $o{input}, { output => $o{output}, force => $o{force} });
}

# input => handle, and output => handle or file => name; name labels the input
sub redact_fh {
    my ($self, %o) = @_;
    $self->_check_out($o{file}, $o{input}, $o{force}) if defined $o{file};
    return $self->_redact($o{input}, $o{name} // '-',
                          { output => $o{file}, out_fh => $o{output}, force => $o{force} });
}

sub _load_map {
    my ($self, $need) = @_;
    my $bytes = Oracle::Trace::Redact::Store->new($self->{map_file})->read;
    throw('map', 'map file does not exist') if $need && !defined $bytes;
    my $map = Oracle::Trace::Redact::Map->new($bytes, $self->{collection});
    throw('map', 'the map file has no such collection') if $need && !$map->exists_in_file;
    return $map;
}

sub _restore {
    my ($self, $in, $o) = @_;
    $self->_reset;
    my $map  = $self->_load_map(1);
    my $back = sub {
        my ($ph) = @_;
        my $v = $map->reverse_lookup($ph);
        if (defined $v) { $self->{stats}{replaced}{restored}++; return $v }
        return $ph if $map->is_reserved($ph);
        throw('restore', "line $self->{line}: a placeholder is not in this collection") if $self->{strict};
        $self->unresolved('a placeholder is not in this collection');
        return $ph;
    };
    my $value = sub { $_[0] =~ /\A$PH\z/ ? $back->($_[0]) : $_[0] };
    $self->_staged($o, 1, sub {
        my ($out) = @_;
        my ($format, $sql, $start);
        my $flush = sub {
            my $text = restore_sql($sql, $value);
            undef $sql;
            return $text;
        };
        $self->_blocks($in, sub {
            my ($block) = @_;
            $format ||= $self->_detect($block);
            my $text = '';
            for my $l ($block =~ /[^\n]*\n|[^\n]+\z/g) {
                $self->{line}++;
                if ($format eq 'trace') {
                    if (defined $sql) {
                        if (!Oracle::Trace::Redact::Parser::ends_sql($start, $l)) {
                            $sql .= $l;
                            throw('restore', 'a SQL statement exceeds the record size limit')
                                if length $sql > $self->{max};
                            next;
                        }
                        $text .= $flush->();
                    }
                    ($sql, $start) = ('', $1) if $l =~ /\A(PARSING IN CURSOR|PARSE ERROR) #[0-9]+/;
                    $self->{stats}{dump_rows}++ if $l =~ /\A\s*[0-9A-Fa-f]{6,16} +X{2,}[X ]*\[/;
                }
                $l =~ s/($PH)/$back->($1)/ge if $l =~ $PH;
                $text .= $l;
            }
            print {$out} $text or throw('io', "cannot write temporary output: $!");
        });
        if (defined $sql) { print {$out} $flush->() or throw('io', "cannot write temporary output: $!") }
    });
    $self->{stats}{lines} = $self->{line};
    return $self->_result;
}

sub restore_file {
    my ($self, %o) = @_;
    my $in = $self->_open_in($o{input});
    $self->_check_out($o{output}, $in, $o{force});
    return $self->_restore($in, { output => $o{output}, force => $o{force} });
}

sub restore_fh {
    my ($self, %o) = @_;
    $self->_check_out($o{file}, $o{input}, $o{force}) if defined $o{file};
    return $self->_restore($o{input}, { output => $o{file}, out_fh => $o{output}, force => $o{force} });
}

# Looks for e-mail addresses, names known to the map and unfilled memory
# dumps. Reports counts and line numbers, never values.
sub audit_fh {
    my ($self, %o) = @_;
    $self->_reset;
    $self->{map} = $self->_load_map(0);
    my $s = $self->{stats};
    my $found = sub {
        my ($what, $n) = @_;
        $s->{residual}{$what} += $n;
        push @{ $s->{locations} }, [ $self->{line}, $what ] if @{ $s->{locations} } < MAX_LOCATIONS;
    };
    $self->_blocks($o{input}, sub {
        for my $l ($_[0] =~ /[^\n]*\n|[^\n]+\z/g) {
            $self->{line}++;
            my $r = residual($self, $l);
            $found->($_, $r->{$_}) for sort keys %$r;
            $found->('memory dump', 1) if $l =~ /\A\s*[0-9A-F]{6,16} +[0-9A-F]{8}[0-9A-F ]*\[.*\]\s*\z/;
        }
    });
    delete $self->{map};
    $s->{lines} = $self->{line};
    return $self->_result;
}

1;
