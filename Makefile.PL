use 5.014001;
use strict;
use warnings;
use ExtUtils::MakeMaker;

WriteMakefile(
    NAME             => 'Oracle::Trace::Redact',
    VERSION_FROM     => 'lib/Oracle/Trace/Redact.pm',
    ABSTRACT         => 'Reversible redaction of Oracle trace files and alert logs',
    AUTHOR           => 'Jared Still',
    LICENSE          => 'perl_5',
    MIN_PERL_VERSION => '5.014001',
    PREREQ_PM        => {
        'Errno'          => 0,
        'Exporter'       => 0,
        'Fcntl'          => 0,
        'File::Basename' => 0,
        'File::Spec'     => 0,
        'File::Temp'     => 0,
        'FindBin'        => 0,
        'Getopt::Long'   => 0,
        'IO::Handle'     => 0,
        'JSON::PP'       => '2.27',
        'MIME::Base64'   => 0,
    },
    # not TEST_REQUIRES: the MakeMaker shipped with Perl 5.14 lacks it
    BUILD_REQUIRES => { 'Test::More' => '0.88' },
    EXE_FILES      => ['bin/oracle-trace-redact'],
    test           => { TESTS => 't/*.t' },
);
