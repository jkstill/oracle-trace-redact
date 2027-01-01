package Oracle::Trace::Redact::Store;

# Map file storage: sidecar lock, checked reads, durable atomic replacement.
# Adapted from Net::IP::Pseudonymizer::Store. Knows nothing about the contents.

use v5.14.1;
use warnings;
use Errno ();
use Fcntl qw(O_RDONLY O_RDWR O_WRONLY O_APPEND O_CREAT O_NOFOLLOW O_NONBLOCK LOCK_EX);
use File::Basename qw(dirname);
use File::Temp ();
use IO::Handle ();
use Oracle::Trace::Redact::Error qw(throw);

# Test hook: called with a point name (write, sync, rename, dirsync).
our $FAULT;
sub _fault { $FAULT->($_[0]) if $FAULT }

sub new {
    my ($class, $file) = @_;
    my $dir = dirname($file);
    my @st = stat $dir or throw('map', 'map directory does not exist or is not accessible');
    throw('map', 'map directory is not a directory') unless -d _;
    throw('map', 'map directory is not owned by the current user') unless $st[4] == $>;
    throw('map', 'map directory is writable by group or others (chmod go-w it)') if $st[2] & 022;
    return bless { file => $file, dir => $dir }, $class;
}

sub _check {
    my ($fh, $what) = @_;
    my @s = stat $fh;
    throw('map', "$what is not a regular file") unless -f _;
    throw('map', "$what is not owned by the current user") unless $s[4] == $>;
    throw('map', "$what is accessible by group or others (chmod 600 it)") if $s[2] & 077;
}

sub _open {
    my ($path, $flags, $what) = @_;
    sysopen(my $fh, $path, $flags | O_NOFOLLOW | O_NONBLOCK, 0600) or do {
        throw('map', "$what is a symbolic link") if $!{ELOOP};
        return undef if $!{ENOENT} && !($flags & O_CREAT);
        throw('map', "cannot open $what: $!");
    };
    _check($fh, $what);
    return $fh;
}

sub lock {
    my ($self) = @_;
    my $fh = _open("$self->{file}.lock", O_RDWR | O_CREAT, 'lock file');
    until (flock $fh, LOCK_EX) {
        throw('map', "cannot lock map: $!") unless $!{EINTR};
    }
    $self->{lock} = $fh;
}

sub unlock { delete $_[0]{lock} }

# File bytes, or undef when the map does not exist yet.
sub read {
    my ($self) = @_;
    my $fh = _open($self->{file}, O_RDONLY, 'map file') or return undef;
    my $data = '';
    while (1) {
        my $n = sysread $fh, $data, 1 << 20, length $data;
        throw('map', "cannot read map file: $!") unless defined $n;
        last unless $n;
    }
    return $data;
}

sub write {
    my ($self, $bytes) = @_;
    my $ok = eval {
        # Mode 0600. Removed on destruction until it has been renamed.
        my $tmp = File::Temp->new(DIR => $self->{dir}, TEMPLATE => '.otr-map.XXXXXXXX');
        binmode $tmp;
        _fault('write');
        print {$tmp} $bytes or die "write: $!\n";
        $tmp->flush         or die "write: $!\n";
        _fault('sync');
        $tmp->sync          or die "sync: $!\n";
        _fault('rename');
        rename $tmp->filename, $self->{file} or die "rename: $!\n";
        $tmp->unlink_on_destroy(0);
        close $tmp          or die "close: $!\n";
        _fault('dirsync');
        sysopen(my $dh, $self->{dir}, O_RDONLY) or die "directory: $!\n";
        $dh->sync           or die "directory sync: $!\n";
        1;
    };
    return if $ok;
    chomp(my $why = "$@");
    throw('map', "cannot commit map file ($why)");
}

sub log_path { "$_[0]{file}.lookalikes.log" }

sub append_log {
    my ($self, $text) = @_;
    my $fh = $self->{log} ||= _open($self->log_path, O_WRONLY | O_APPEND | O_CREAT, 'look-alike log');
    my $n = syswrite $fh, $text;
    throw('io', 'cannot write look-alike log') unless defined $n && $n == length $text;
}

1;
