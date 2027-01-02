# oracle-trace-redact

Replaces sensitive values in Oracle SQL trace files and text alert logs with
consistent placeholders, and can put them back. Run it on the database server
before a file leaves it. It needs only core Perl (5.14.1 or later), and uses
no database connection and no network.

    select * from users where name = 'admin'
    select * from users where name = 'REDACTED_000001'

This is pseudonymization, not a guarantee of anonymity. **Review the output
before you send it anywhere.**

## Use

No installation is needed; run it from the checkout. To install it somewhere
other than the Oracle home:

    perl Makefile.PL INSTALL_BASE=$HOME/perl5
    make && make test && make install
    export PERL5LIB=$HOME/perl5/lib/perl5 PATH=$HOME/perl5/bin:$PATH

    mkdir -m 700 ~/maps

    bin/oracle-trace-redact --map ~/maps/map.json --collection incident_001 \
        --input original.trc --output redacted.trc

    bin/oracle-trace-redact --map ~/maps/map.json --collection incident_001 \
        --restore --input redacted.trc --output restored.trc

Without `--input` and `--output` it reads stdin and writes stdout. The same
value gets the same placeholder in every file that uses the same collection.
`--help` lists all options and exit codes.

Output file names are yours to choose: trace file names contain the instance
name.

## The map file

The map holds the original values. Treat it like a password file: keep it on
the server, never send it with the traces, never commit it.

- The directory must be yours and not writable by others; the map must be mode
  0600. Anything else is refused.
- Beside it are `<map>.lock` and, when needed, `<map>.lookalikes.log`.
- One process at a time can use a map. Others wait.

**Look-alikes.** Input that already contains text such as `HOST_000001` is
logged (file, line, text, status; tab separated) and processing continues. The
number is reserved so it is not handed out. Status `ALREADY-IN-USE` means it had
been handed out before; restoring may then put a wrong value at that spot.

## What is replaced

| Category | Default | Placeholder |
| --- | --- | --- |
| `sql-literal`, `comment`, `bind` | on | `REDACTED_` |
| `bind-data` (and raw binds, under `bind`) | on | `BINDDATA_` |
| `hostname`, `database`, `instance`, `pdb`, `service` | on | `HOST_`, `DBNAME_`, `INSTNAME_`, `PDBNAME_`, `SERVICE_` |
| `module`, `action`, `client-id` | on | `MODULE_`, `ACTION_`, `CLIENT_` |
| `memory-dump` | on | hex becomes `X`, text becomes `.` |
| `numeric-literal`, `numeric-bind` | off | `REDACTED_` |
| `path` (the trace identifier in file names) | off | `PATH_` |

Change them with `--redact` and `--preserve`, or a file given to `--config`:

    { "redact":   ["numeric-bind"],
      "preserve": ["module"],
      "rules":    [ { "name": "account", "pattern": "acct (\\w+)" } ] }

Rules are Perl patterns. They replace the first group, or the whole match, with
`CUSTOM_` placeholders. They apply to alert logs, `--format generic`, and
unrecognised trace lines, not to recognised trace records.

Always kept: timings, wait events, row counts, cursor numbers, SQL IDs, plan
hash values, bind metadata, `STAT` lines, and literals compared with `sql_id`
or `plan_hash_value`.

## Strict and permissive

Strict mode, the default, stops at the first trace line it does not recognise
and writes nothing. `--permissive` keeps going, reports the line numbers, and
exits with status 5. Traces produced by errors (incident and crash dumps) are
not supported.

Alert logs are free text, so strict mode can only stop on malformed SQL there.
Known kinds of message are handled, and the tool reports how many known names
remain. `--audit` lists the lines.

## Limits

- **Memory dumps cannot be restored.** Everything else restores byte for byte.
- Kept, and possibly revealing: table, column, schema and tablespace names,
  optimizer hints, numbers, ASM disk group names, and database links in SQL.
- IP addresses are kept. Use [ip-mask](https://github.com/jkstill/ip-mask) for those.
- In alert logs, a name is recognised in prose only after it has been seen in a
  recognised position, and only if it contains a digit, dot or underscore
  (host names excepted). Double-quoted text is kept.
- A hostname and its fully qualified form get different placeholders.
- Literals in Oracle's own recursive SQL are redacted too; there is no
  allowlist.
- The whole map is held in memory and rewritten when it grows.
- Output is staged in a temporary file in the output directory (or `$TMPDIR`
  for stdout), so it needs that much free space.

## Perl API

    use Oracle::Trace::Redact;
    my $r = Oracle::Trace::Redact->new(map_file => $map, collection => 'x',
                                       policy => { module => 0 });
    my $stats = $r->redact_file(input => $in, output => $out);

Also `redact_fh`, `restore_file`, `restore_fh` and `audit_fh`. Errors are
exceptions with a `kind` (config, io, map, parse, restore) and a `message`.

## Tests

    prove -j4 t

## Building a distribution

    perl Makefile.PL
    make manifest       # adds new files; delete removed ones by hand
    git diff MANIFEST   # check that nothing sensitive was added
    make distcheck
    make dist
    make realclean

The version number is in `lib/Oracle/Trace/Redact.pm`. `MANIFEST.SKIP` keeps
traces, logs, JSON maps and the local reference directories out.

## License

MIT. See `LICENSE`.
