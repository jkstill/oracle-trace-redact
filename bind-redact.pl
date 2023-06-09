#!/opt/perlbrew/perl5/perlbrew/perls/perl-5.24.0/bin/perl -i

use warnings;
use strict;
use Data::Dumper;
use Try::Tiny;

# this script is a filter

die "requires filename\n" unless $ARGV[0];
die "cannot read filename\n" unless -r $ARGV[0];

my $prevLine='NOOP';

while (<>) {

	my $line = $_;
	chomp $line;

	#if ( $line =~ /^\s*$/) { print "$line\n"; next;};

	if ( $line =~ /^\s+value=".*"/ ) {

		my ($prefix,$value) = split(/=/,$line);

		#if ($value =~ /^[0-9/\s\:\-]+$/) {
		# dates only - full time stamps with time zone will not be caught by this
		#if ($value =~ /^[[:digit:]\s:+\-"\$]$/) {
		if ($value =~ /^[[:digit:]\s:\/]$/) {
			print "$line\n";
			next;
		} else {
			$value='"Redacted"';
			print qq{$prefix=$value\n};
			next;
		}	
	}

	if ($prevLine =~ /^\s+value=/) {
		# prevLine enforced if multiple wrapped lines
		if ( $line =~ '^\s*.*' ) {
			next;
		}
	}

	print "$line\n";
}


