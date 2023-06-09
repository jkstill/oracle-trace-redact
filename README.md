
Tracefile Redact
================

## Bind Variable Values

If a tracefile has bind variable values in it, they may contain sensitive data.

Here are some methods to redact bind values.

### What are the bind values?

This test file has no identifiable data in it other than dates and digits

```text
$  grep -E '^\s+value=' trace/base-test.trc  |  sort -u
  value="2230"
  value="2231"
  value="2232"
  value="2233"
  value="2234"
  value="2235"
  value="2236"
  value="5/10/2023 0:0:0"
  value="5/11/2023 0:0:0"
  value="5/9/2023 0:0:0"
  value="Block Count Current"
  value="Block Count Max"
  value="Block Size"
  value="Create Count Failure"
  value="Create Count Success"
  value="Delete Count Invalid"
  value="Delete Count Valid"
  value="FAKEDATA"
  value="Find Count"
  value="Hash Bucket Count"
  value="Invalidation Count"
  value="net8://?PR=0"
  value=0
  value=1
  value=10
  value=1024
  value=1227
  value=128
  value=2
  value=256
  value=3
  value=4
  value=4096
  value=5
  value=6
  value=7
  value=8
  value=9
```

There are no identifiable values hard coded into any SQL:

```text
$  grep -A1 -E PARSING trace/base-test.trc  |  sort -u | grep -Ev '^--|PARSING IN'
SELECT H.* FROM TEST_TABLE_1 H WHERE ( H."Col01" = 0 OR H."Col01" = (SELECT C."Col01" FROM TEST_TABLE_2 C WHERE C."Col01" = :p1)) AND H."StartDate" <= :p2 AND H."EndDate" >= :p2 AND H."PartDay" = 0 ORDER BY H."Id" DESC
delete from CRC$_RESULT_CACHE_STATS where CACHE_ID = :1
delete from chnf$_reg_queries where regid = :1
delete from invalidation_registry$ where regid = :1
delete from reg$ where subscription_name = :1 and namespace = :2
select location_name, user#, user_context, context_size, presentation,  version, status, any_context, context_type, qosflags, payload_callback,  timeout, reg_id, reg_time, ntfn_grouping_class, ntfn_grouping_value,  ntfn_grouping_type, ntfn_grouping_start_time, ntfn_grouping_repeat_count,  state, session_key from reg$  where subscription_name = :1 and  namespace = :2  order by location_name, user#, presentation, version
select queryid, fromList from chnf$_queries where queryid IN     (select unique(queryId) from chnf$_reg_queries where regid = :1)
select user# from reg$ where location_name = :1 and  (subscription_name != :2 or namespace != :3)
update CRC$_RESULT_CACHE_STATS                   set NAME = :1, VALUE = :2 where CACHE_ID = :3 and                   STAT_ID = :4
```

The test trace file has been modified so that two quoted bind values will wrap to the following line.  

This happens with text that may be inserted or selected.

### Nuke them all

This is fairly straightforward with sed.

The following script will edit the trace file in place, replacing all bind values that appear in double quotes with 'Redacted'

Testing will be done with copies of the base trace file.

`cp trace/base-test.trc test.trc; chmod u+w test.trc`

The following sed replaces 35k of bind values.


The following command will redact all bind values

```text
$  sed -r -e 's/^(\s+)(value=)(.*)$/\1\2"Redacted"/' test.trc| grep -E '^\s+value='| sort | uniq -c
  35339   value="Redacted"
```

This sed command will redact only quoted bind values.

The final double quote is optional, as it will not be at the end of line that has wrapped to the next line.

```text
$  sed -r -e 's/^(\s+)(value=)(".*["]{0,1}$)$/\1\2"Redacted"/' test.trc| grep -E '^\s+value='| sort | uniq -c
  35302   value="Redacted"
      6   value=0
      1   value=1
      1   value=10
      1   value=1024
     14   value=1227
      1   value=128
      4   value=2
      1   value=256
      1   value=3
      1   value=4
      1   value=4096
      1   value=5
      1   value=6
      1   value=7
      1   value=8
```

What it did not do is replace values where the bind value has wrapped to the next line:

```text
$  sed -r -e 's/^(\s+)(value=)(.*)$/\1\2"Redacted"/' test.trc | grep -A1 -E '^\s+value=' | grep -vE 'Bind#|^--|Redacted|^(BINDS|EXEC|WAIT)'
the next line"
   next line - has      tabs and spaces "
```

These can be saved to a file, and the file used by sed to delete these lines

```text
sed -r -e 's/^(\s+)(value=)(.*)$/\1\2"Redacted"/' test.trc | grep -A1 -E '^\s+value=' | grep -vE 'Bind#|^--|Redacted|^(BINDS|EXEC|WAIT)' | awk '{print "/"$0"/d" }' > sed-exp.txt
```

Now use the sed command with the `sed-exp.txt` file to delete the wrapped lines

```text
$ sed -f sed-exp.txt test.trc > x
```

The lines are removed

```test
$  diff test.trc x
287d286
< the next line"
409d407
<    next line - has    tabs and spaces "
```

Now we can use these commands to make a few passes on the file, and edit it in place.


```text

sed -i -r -e 's/^(\s+)(value=)(.*)$/\1\2"Redacted"/' test.trc

sed -r -e 's/^(\s+)(value=)(.*)$/\1\2"Redacted"/' test.trc | grep -A1 -E '^\s+value=' | grep -vE 'Bind#|^--|Redacted|^(BINDS|EXEC|WAIT)' | awk '{print "/"$0"/d" }' > sed-exp.txt

sed -i -f sed-exp.txt test.trc

```

Now run the same discovery checks on the redacted file:

```text
$  grep -E '^\s+value=' test.trc  |  sort | uniq -c
  35339   value="Redacted"

$ grep -A1 -E '^\s+value=' test.trc | grep -vE 'Bind#|^--|Redacted|^(BINDS|EXEC|WAIT)' | sort | uniq -c
```

### Selectively keeping some bind variable values.

It may be that some bind values can be preserved.

For instance, the step that redacts all bind variables can be modified as shown previously to affect only quoted values.
This would leave numeric data only, which typically is not sensitive data.

It may be that dates can be preserved, as dates are not sensitive when not associated with person or action.

Keeping just the dates and possibly numeric data my be possible with sed, but probably easier to do with awk, perl or python.

Following is how it might be done in perl.

#### bind-redact.pl

```perl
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

```

#### Results

```text
cp trace/base-test.trc test.trc; chmod u+w test.trc

./bind-redact.pl  test.trc
```

Dates and numerics preserved

```text
$  diff trace/base-test.trc test.trc | sort | uniq -c | sort -n| head
      1 100007c100007
      1 100012c100012
      1 100025c100025
      1 10002c10002
      1 100030c100030
      1 100043c100043
      1 100048c100048
      1 100061c100061
      1 100066c100066
      1 100079c100079

$  diff trace/base-test.trc test.trc | sort | uniq -c | sort -n| tail -30
      1 99958c99958
      1 99971c99971
      1 99976c99976
      1 9997c9997
      1 99989c99989
      1 99994c99994
      1 <   value="Block Count Current"
      1 <   value="Block Count Max"
      1 <   value="Block Size"
      1 <   value="Create Count Failure"
      1 <   value="Create Count Success"
      1 <   value="Delete Count Invalid"
      1 <   value="Delete Count Valid"
      1 <   value="Find Count"
      1 <   value="Hash Bucket Count"
      1 <   value="Invalidation Count"
      1 <   value="net8://?PR=0"
      3 <   value="FAKEDATA"
   1764 <   value="2233"
   2646 <   value="2230"
   2646 <   value="2235"
   2646 <   value="2236"
   2647 <   value="2231"
   2647 <   value="2232"
   2647 <   value="2234"
   5292 <   value="5/10/2023 0:0:0"
   6173 <   value="5/11/2023 0:0:0"
   6178 <   value="5/9/2023 0:0:0"
  35300 ---
  35300 >   value="Redacted"
```

## Hard Coded SQL Predicates

Sensitive data may be found in hard coded SQL as well.

The test trace file has been modified by replacing bind values with hard coded values.

These can be found with grep:

The blanks that appear in the final grep are TAB and SPACE

For some reason '\t' and '\s' were not working, even when escaped.
 

```test

$  grep -A1 -E PARSING trace/base-test.trc  |  sort -u | grep -Ev '^--|PARSING IN' | grep -Eo "'[[:alnum:]_\.\,         -]+'"
'0'
'HARD-CODE-01'
'HARD-CODE,02 '
'       HARD.CODE-03'

```


If necessary, these can be redacted with a technique used earlier.

The warning can be ignored.

```text
$  grep -A1 -E PARSING trace/base-test.trc  |  sort -u | grep -Ev '^--|PARSING IN' | grep -Eo "'[[:alnum:]_\.\,         -]+'" | awk '{ print "s/"$0"/\\'REDACTED\\'/g" }'  | sed -e "s/REDACTED/'REDACTED'/" > sed-exp.txt
awk: cmd. line:1: warning: escape sequence `\/' treated as plain `/'

```

```text
$   sed -i -f sed-exp.txt test.trc
```

The hard coded values have been redacted.

```text
$  grep 'FROM TEST_TABLE' test.trc
SELECT H.* FROM TEST_TABLE_1 H WHERE ( H."Col01" = 'REDACTED' OR H."Col01" = (SELECT C."Col01" FROM TEST_TABLE_2 C WHERE C."Col01" = 'REDACTED')) AND H."StartDate" <= 'REDACTED' AND H."EndDate" >= 'REDACTED' AND H."PartDay" = 0 ORDER BY H."Id" DESC
SELECT H.* FROM TEST_TABLE_1 H WHERE ( H."Col01" = 0 OR H."Col01" = (SELECT C."Col01" FROM TEST_TABLE_2 C WHERE C."Col01" = :p1)) AND H."StartDate" <= :p2 AND H."EndDate" >= :p2 AND H."PartDay" = 0 ORDER BY H."Id" DESC
```



