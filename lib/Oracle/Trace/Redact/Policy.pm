package Oracle::Trace::Redact::Policy;

# Category settings and custom rules: defaults, then config file, then
# command line / API overrides.

use v5.14.1;
use warnings;
use JSON::PP ();
use Oracle::Trace::Redact::Error qw(throw);

our %DEFAULT = (
    'sql-literal' => 1, 'numeric-literal' => 0, 'comment'   => 1,
    'bind'        => 1, 'numeric-bind'    => 0, 'bind-data' => 1,
    'hostname'    => 1, 'database'        => 1, 'instance'  => 1,
    'pdb'         => 1, 'service'         => 1, 'module'    => 1,
    'action'      => 1, 'client-id'       => 1, 'path'      => 0,
    'memory-dump' => 1,
);

# %a: config => file, set => { category => 0|1 }
sub new {
    my ($class, %a) = @_;
    my $self = bless { on => {%DEFAULT}, rules => [] }, $class;
    $self->_config($a{config}) if defined $a{config};
    my $set = $a{set} || {};
    for my $k (keys %$set) { $self->_set($k, $set->{$k}) }
    return $self;
}

sub _set {
    my ($self, $cat, $v) = @_;
    (my $c = $cat) =~ tr/_/-/;
    throw('config', "unknown category '$cat'") unless exists $DEFAULT{$c};
    $self->{on}{$c} = $v ? 1 : 0;
}

sub _config {
    my ($self, $file) = @_;
    open my $fh, '<:raw', $file or throw('config', "cannot open configuration file: $!");
    my $text = do { local $/; <$fh> };
    my $c = eval { JSON::PP->new->utf8->decode($text) };
    throw('config', 'configuration file is not a JSON object') unless ref $c eq 'HASH';
    for (keys %$c) {
        throw('config', "unknown configuration field '$_'") unless /\A(?:redact|preserve|rules)\z/;
        throw('config', "configuration field '$_' must be an array") unless ref $c->{$_} eq 'ARRAY';
    }
    my %seen;
    for my $f (qw(redact preserve)) {
        for my $cat (@{ $c->{$f} || [] }) {
            throw('config', "category '$cat' is both redacted and preserved")
                if $seen{$cat} && $seen{$cat} ne $f;
            $seen{$cat} = $f;
            $self->_set($cat, $f eq 'redact');
        }
    }
    for my $r (@{ $c->{rules} || [] }) {
        throw('config', 'each rule needs a "pattern" string and nothing but "name" besides')
            unless ref $r eq 'HASH' && defined $r->{pattern} && !ref $r->{pattern}
            && length $r->{pattern} && !grep { !/\A(?:name|pattern)\z/ } keys %$r;
        my $p = $r->{pattern};
        utf8::encode($p);
        my $re = eval { no re 'eval'; qr/$p/ } or throw('config', 'a rule has an invalid pattern');
        push @{ $self->{rules} }, $re;
    }
}

sub on    { $_[0]{on}{ $_[1] } }
sub rules { @{ $_[0]{rules} } }

1;
