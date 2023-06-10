#!/opt/perlbrew/perl5/perlbrew/perls/perl-5.24.0/bin/perl -i

use warnings;
use strict;

# this script is a filter

die "requires filename\n" unless $ARGV[0];
die "cannot read filename\n" unless -r $ARGV[0];

my $prevLine='NOOP';

while (<>) {

	my $line = $_;
	chomp $line;
	
	# bind value line
	if ( $line =~ /^\s+value=".*"/ ) {

		$prevLine=$line;
		my ($prefix,$value) = split(/=/,$line);

		# dates only - full timestamps with time zone will not be caught by this
		# keep the dates intact
		if ($value =~ /^[[:digit:]\s:\/"]+$/) {
			print "$line\n";
			next;
		} else {
			$value='"Redacted"';
			print qq{$prefix=$value\n};
			next;
		}	
	}

	# catch wrapped lines
	if ($prevLine =~ /^\s+value=".*["]*/ ) {
		unless ( $line =~ / +Bind#[0-9]+/ ) {
			#warn "redacting wrapped line\n";
			print "#WRAP REDACTED\n";
			next;
		}
	}

	print "$line\n";
	$prevLine=$line;
}


