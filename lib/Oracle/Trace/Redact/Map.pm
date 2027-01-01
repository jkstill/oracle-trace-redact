package Oracle::Trace::Redact::Map;

# One named collection of value <-> placeholder mappings, plus the JSON form
# of the whole map file. All values are handled as byte strings.

use v5.14.1;
use warnings;
use re '/a';
use JSON::PP ();
use MIME::Base64 qw(encode_base64 decode_base64);
use Oracle::Trace::Redact::Error qw(throw);

use constant SCHEMA => 1;

our %PREFIX = (
    data     => 'REDACTED', bind_data => 'BINDDATA', hostname => 'HOST',
    database => 'DBNAME',   instance  => 'INSTNAME', pdb      => 'PDBNAME',
    service  => 'SERVICE',  module    => 'MODULE',   action   => 'ACTION',
    client   => 'CLIENT',   path      => 'PATH',     custom   => 'CUSTOM',
);
my %NS  = reverse %PREFIX;
my $ALT = join '|', sort values %PREFIX;
our $PLACEHOLDER = qr/(?:$ALT)_[0-9]{6,}/;

sub new {
    my ($class, $bytes, $collection) = @_;
    my $self = bless { name => $collection, dirty => 0,
                       doc => { schema_version => SCHEMA, collections => {} } }, $class;
    if (defined $bytes) {
        $self->{doc} = eval { JSON::PP->new->utf8->decode($bytes) };
        _bad('not valid JSON') unless ref $self->{doc} eq 'HASH';
        my $v = $self->{doc}{schema_version};
        throw('map', 'unsupported map schema version') unless _int($v) && $v == SCHEMA;
        _bad('no collections object') unless ref $self->{doc}{collections} eq 'HASH';
    }
    my $all = $self->{doc}{collections};
    my $mine;
    for my $name (keys %$all) {
        my $c = _load($all->{$name});
        $mine = $c if $name eq $collection;
    }
    $self->{exists} = !!$mine;
    $mine ||= { fwd => {}, rev => {}, next => {}, reserved => {} };
    @{$self}{keys %$mine} = values %$mine;
    return $self;
}

sub _bad { throw('map', "map file is damaged: $_[0]") }

# Copies its argument: matching a number in place makes old JSON::PP quote it.
sub _int { my ($v) = @_; defined $v && !ref $v && $v =~ /\A[1-9][0-9]{0,14}\z/ }

sub _id {
    my ($ns, $ph) = @_;
    return undef unless defined $ph && !ref $ph;
    my ($p, $n) = $ph =~ /\A([A-Z]+)_([0-9]{6,15})\z/ or return undef;
    return undef unless $p eq $PREFIX{$ns} && sprintf('%06d', $n) eq $n && $n > 0;
    return $n + 0;
}

sub _load {
    my ($c) = @_;
    _bad('collection is not an object') unless ref $c eq 'HASH';
    my (%fwd, %rev);
    my $next = $c->{next_id};
    _bad('missing counters') unless ref $next eq 'HASH';
    for my $ns (keys %$next) {
        _bad('unknown namespace or bad counter') unless $PREFIX{$ns} && _int($next->{$ns});
    }
    my $reserved = $c->{reserved} || {};
    _bad('bad reserved list')
        if ref $reserved ne 'HASH' || grep { ref || !/\A$PLACEHOLDER\z/ } keys %$reserved;
    _bad('missing mappings') unless ref $c->{mappings} eq 'HASH';
    for my $part ([ mappings => 0 ], [ mappings_base64 => 1 ]) {
        my ($field, $b64) = @$part;
        my $group = $c->{$field} || {};
        _bad("bad $field") unless ref $group eq 'HASH';
        for my $ns (keys %$group) {
            _bad('unknown namespace') unless $PREFIX{$ns} && ref $group->{$ns} eq 'HASH';
            while (my ($k, $ph) = each %{ $group->{$ns} }) {
                my $raw = $k;
                if ($b64) { $raw = decode_base64($k) }
                else      { utf8::encode($raw) }
                my $id = _id($ns, $ph);
                _bad('bad placeholder')       unless $id;
                _bad('duplicate placeholder') if exists $rev{$ph};
                _bad('duplicate value')       if exists $fwd{$ns}{$raw};
                _bad('counter behind an allocated placeholder')
                    unless $next->{$ns} && $id < $next->{$ns};
                _bad('placeholder is also reserved') if $reserved->{$ph};
                $fwd{$ns}{$raw} = $ph;
                $rev{$ph} = $raw;
            }
        }
    }
    return { fwd => \%fwd, rev => \%rev, next => {%$next}, reserved => {%$reserved} };
}

sub exists_in_file { $_[0]{exists} }
sub dirty          { $_[0]{dirty} }
sub lookup         { $_[0]{fwd}{ $_[1] }{ $_[2] } }
sub reverse_lookup { $_[0]{rev}{ $_[1] } }
sub is_reserved    { $_[0]{reserved}{ $_[1] } }

# Placeholder for a value, allocated when the value is new.
sub placeholder {
    my ($self, $ns, $raw) = @_;
    return $self->{fwd}{$ns}{$raw} // do {
        my $ph;
        do {
            my $id = $self->{next}{$ns} // 1;
            $ph = sprintf '%s_%06d', $PREFIX{$ns}, $id;
            $self->{next}{$ns} = $id + 1;
        } while $self->{reserved}{$ph};
        $self->{dirty}    = 1;
        $self->{rev}{$ph} = $raw;
        $self->{fwd}{$ns}{$raw} = $ph;
    };
}

# Keep a placeholder-shaped string found in the input from being allocated.
# Returns false when it is already in use.
sub reserve {
    my ($self, $ph) = @_;
    return 0 if exists $self->{rev}{$ph};
    $self->{dirty} = 1 unless $self->{reserved}{$ph};
    $self->{reserved}{$ph} = 1;
    return 1;
}

sub serialize {
    my ($self) = @_;
    my (%text, %b64);
    for my $ns (keys %{ $self->{fwd} }) {
        while (my ($raw, $ph) = each %{ $self->{fwd}{$ns} }) {
            my $s = $raw;
            my $back;
            $back = $s if utf8::decode($s);
            utf8::encode($back) if defined $back;
            if (defined $back && $back eq $raw) { $text{$ns}{$s} = $ph }
            else { $b64{$ns}{ encode_base64($raw, '') } = $ph }
        }
    }
    my %next = map { $_ => $self->{next}{$_} + 0 } keys %{ $self->{next} };
    my $c = { next_id => \%next, mappings => \%text };
    $c->{mappings_base64} = \%b64 if %b64;
    $c->{reserved} = { map { $_ => 1 } keys %{ $self->{reserved} } } if %{ $self->{reserved} };
    local $self->{doc}{collections}{ $self->{name} } = $c;
    return JSON::PP->new->utf8->canonical->pretty->encode($self->{doc});
}

1;
