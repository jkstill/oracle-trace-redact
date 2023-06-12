#!/opt/perlbrew/perl5/perlbrew/perls/perl-5.24.0/bin/perl -i

use warnings;
use strict;

# set to 0 to redact dates
my $preserveDates=0; 

# preserver purely numeric values
# the intent is to preserve data that is only useful from within the database
# primary key values, record number, etc
# be careful that there are no values such as SSN, Phone#, etc.
my $preserveNumerics=0; 

# this script is a filter

die "requires filename\n" unless $ARGV[0];
die "cannot read filename\n" unless -r $ARGV[0];

my $prevLine='NOOP';

while (<>) {

	my $line = $_;
	chomp $line;
	
	# bind value line
	if ( $line =~ /^\s+value=".*["]*/ ) {

		$prevLine=$line;
		my ($prefix,$value) = split(/=/,$line);


		# date-time only - eg '05/09/2019', '2023-05-19 15:31:15', '2019-12-42'
		# yes, that is an invalid date - no date validation performed
		# full timestamps with time zone will not be caught by this
		# keep the dates intact
		my $digits='[[:digits:]]{1,4}';
		my $sep = '[/\\.-]{1}';

		#if ($value =~ /^[[:digit:](\s)*:\/"(AM|PM|am|pm)*-]+$/) {
		if ($value =~ /^[[:digit:](\s)*:\/"(AM|PM|am|pm)*-]+$/) {
			if ($preserveDates) {
				print "$line\n";
			} else {
				$value='"Date Redacted"';
				print qq{$prefix=$value\n};
			}
			next;
		# timestamps
		} elsif ( $value =~ /^[[:alnum:]\s.-]+\s+(AM|PM|am|pm)+(\s+[[:digit:]:+-]+)*$/ ) {
			if ($preserveDates) {
				print "$line\n";
			} else {
				$value='"Timestamp Redacted"';
				print qq{$prefix=$value\n};
			}
			next;
	 #	} elsif ($value =~ /^[[:digit:]"]+$/) {
		} elsif ($value =~ /^[[:digit:]"]+$/) {
			if ($preserveNumerics) {
				print "$line\n";
			} else {
				$value='"Numeric Redacted"';
				print qq{$prefix=$value\n};
			}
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


