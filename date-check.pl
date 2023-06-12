#!/usr/bin/env perl

use warnings;
use strict;


while (<STDIN>){
	my $line=$_;
	chomp $line;

	printf "%5i - " , $.+0;

	if ($line =~ /^\s*$/) {
		print "blank:$line|\n";	
	# this is identifying all 'date' values in dates.txt
	#} elsif ($line =~ /^[[:digit:](\s)*:\/"(AM|PM|am|pm)*-]+$/) {
	} elsif (
		$line =~ /^["]{0,1}
			[[:digit:]]{1,4}			# year, month or day
			[\/-]{1}        
			[[:digit:]]{1,2}			# month or day
			[\/-]{1}        
			[[:digit:]]{1,4}			# year, month or day
			(\s)*							# whitespace
			([[:digit:]:_-]{1,8})*  # time
			[\s+-]*						# whitespace
			(AM|PM|am|pm)*
			["]{0,1}
		$/x
	) {
		print "date: $line\n";
	# now for timestamps
	} elsif (
		$line =~ /^["]{0,1}
			[[:alnum:]\s.-]{9,11}			# date in dd-Mon-YY - maybe YYYY
			[[:digit:].]{10,20}				# time
			[\s]+
			(AM|PM|am|pm)+(\s+[[:digit:]:+-]+)*
			["]{0,1}
		$/x
	) {
		print "timestamp $line\n";
	} else {
		print "not date: $line\n";
	}
}


