#!/opt/perlbrew/perl5/perlbrew/perls/perl-5.24.0/bin/perl -i

use warnings;
use strict;
use Data::Dumper;

=head1 Test

 cp trace/base-test.trc test.trc; chmod u+w test.trc
 ./bind-redact-02.pl test.trc
 grep -E '^\s+value=' test.trc | sort | uniq -c | sort -n
 
 or use this for group by obfuscated bind values
 grep -E '^\s+value=' test.trc | sort | uniq -c | sort -t- -k2 -n

=cut

# set to 0 to redact dates
my $preserveDates=0; 

# preserver purely numeric values
# the intent is to preserve data that is only useful from within the database
# primary key values, record number, etc
# be careful that there are no values such as SSN, Phone#, etc.
my $preserveNumerics=0; 

my $quoted=0;

# this script is a filter

die "requires filename\n" unless $ARGV[0];
die "cannot read filename\n" unless -r $ARGV[0];

my $prevLine='NOOP';

my $counterPrecision=5; # number of digits on displayed bind value counters
my $useObfuscatedRedactions=1;
my %obfuscatedNumerics=();
my %obfuscatedDates=();
my %obfuscatedTimestamps=();

my %obfuscatedCounters = (
	numeric		=> 0,
	date			=> 0,
	timestamp	=> 0,
);

sub isDate($$);
sub isTimestamp($$);
sub getObfuscatedRedaction($$);

# this will not work with <STDIN> because of perl -i - it is NOT STDIN
while (<>) {

	my $line = $_;
	chomp $line;
	
	# bind value line
	if ( $line =~ /^\s+value=["]{0,1}.*["]{0,1}$/ ) {

		$prevLine=$line;
		my ($prefix,$value) = split(/=/,$line);


		if ( isTimestamp($value,\$quoted)) {
			if ($preserveDates) {
				print "$line\n";
			} else {
				if ($useObfuscatedRedactions) {
					$value=getObfuscatedRedaction('timestamp',$value);
				} else {
					$value='"Timestamp Redacted"';
				}
				print qq{$prefix=$value\n};
			}
			next;
		} elsif ( isDate($value,\$quoted) ) {
			if ($preserveDates) {
				print "$line\n";
			} else {
				if ($useObfuscatedRedactions) {
					$value=getObfuscatedRedaction('date',$value);
				} else {
					$value='"Date Redacted"';
				}
				print qq{$prefix=$value\n};
			}
			next;
		# timestamps

		# integer numeric values
		#} elsif ($value =~ /^[[:digit:]"]+$/) {
		} elsif (
			$value =~ /^["]{0,1}[[:digit:]]+["]{0,1}$/
				or
			$value =~ /^[[:digit:]]+$/
			or
			$value =~ /^1227$/
		) {
			#warn "numeric: $value\n";
			if ($preserveNumerics) {
				print "$line\n";
			} else {
				if ($useObfuscatedRedactions) {
					$value=getObfuscatedRedaction('numeric',$value);
				} else {
					$value='"Numeric Redacted"';
				}
				#warn "$value : $line\n";
				print qq{$prefix=$value\n};
				next;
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


# return 0 if not date, 1 if date
# if date, then set quoted to 0 if no double quotes, and to 1 if double quotes
# my $quoted=0
# my $isThisADate = isDate($dateString,\$quoted)
sub isDate ($$) {
	my ($internalDateString, $quotedRef) = @_;
	if (
		$internalDateString =~ /^["]{0,1}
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
		#no strict 'refs';
		$$quotedRef = 1 if $internalDateString =~ /^".*"$/;
		return 1;
	}

	return 0;
}

sub isTimestamp ($$) {
	my ($internalDateString, $quotedRef) = @_;
	if (
		$internalDateString =~ /^["]{0,1}
			[[:alnum:]\s.-]{9,11}			# date in dd-Mon-YY - maybe YYYY
			[[:digit:].]{10,20}				# time
			[\s]+
			(AM|PM|am|pm)+(\s+[[:digit:]:+-]+)*
			["]{0,1}
		$/x
	) {
		$$quotedRef = 1 if $internalDateString =~ /^".*"$/;
		return 1;
	}
	return 0;
}

sub getObfuscatedRedaction($$) {

	my ($type,$value) = @_;
	my ($counter,$prefix);

	if ($type eq 'numeric') {
		$prefix = 'Numeric';
		if ($obfuscatedNumerics{$value}) {
			$counter=sprintf("%0${counterPrecision}s", $obfuscatedNumerics{$value});	
		} else {
			$counter=sprintf("%0${counterPrecision}s", $obfuscatedCounters{$type}++);
			$obfuscatedNumerics{$value} = $counter;
		}
	} elsif ($type eq 'date') {
		$prefix = 'Date';
		if ($obfuscatedDates{$value}) {
			$counter=sprintf("%0${counterPrecision}s", $obfuscatedDates{$value});	
		} else {
			$counter=sprintf("%0${counterPrecision}s", $obfuscatedCounters{$type}++);
			$obfuscatedDates{$value} = $counter;
		}
	} elsif ($type eq 'timestamp') {
		#warn "Timestamp - $type - $value\n";
		$prefix = 'Timestamp';
		if ($obfuscatedTimestamps{$value}) {
			$counter=sprintf("%0${counterPrecision}s", $obfuscatedTimestamps{$value});	
		} else {
			$counter=sprintf("%0${counterPrecision}s", $obfuscatedCounters{$type}++);
			$obfuscatedTimestamps{$value} = $counter;
		}
	} else {
		die "unknown type of $type in getObfuscatedRedaction()\n";
	}


	return sprintf('%s', $prefix . '-' . $counter);
}


