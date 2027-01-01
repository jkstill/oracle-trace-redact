package Oracle::Trace::Redact::Error;

# Exception with a stable kind. Kinds: config, io, map, parse, restore.
# Messages never contain values taken from the input.

use v5.14.1;
use warnings;
use Exporter 'import';
use overload '""' => sub { $_[0]{message} }, fallback => 1;

our @EXPORT_OK = qw(throw);

sub throw {
    my ($kind, $message) = @_;
    die bless { kind => $kind, message => $message }, __PACKAGE__;
}

sub kind    { $_[0]{kind} }
sub message { $_[0]{message} }

1;
