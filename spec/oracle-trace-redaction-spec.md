# Oracle Trace File Redaction

## Software Requirements and Design Specification

**Status:** Proposed design  
**Implementation language:** Perl  
**Minimum Perl version:** 5.14.1  
**Target environment:** Oracle database servers, primarily Linux

## 1. Purpose

Oracle trace files and diagnostic logs are valuable sources of information for database performance analysis and troubleshooting. They may also contain personally identifiable information (PII), credentials, application data and infrastructure identifiers that should not be disclosed outside the database server or other authorized environment.

Develop a Perl application that replaces sensitive information with consistent, reversible placeholders while preserving the diagnostic usefulness of the original files.

Redaction should normally occur on the database server before files are transferred elsewhere. The application must not require a database connection, an external service or network access.

The terms MUST, SHOULD and MAY identify mandatory requirements, recommended behavior and optional capabilities, respectively.

## 2. Scope

### 2.1 Supported input

- Oracle SQL trace files, including SQL text, wait events, execution statistics and bind dumps.
- Oracle diagnostic trace files and trace headers.
- Oracle text alert logs.
- Other text log files through explicitly configured redaction rules.

Support for additional Oracle diagnostic formats should be implemented incrementally using representative fixtures. XML alert logs, binary diagnostic files, compressed input and arbitrary dump formats are not required for the initial release.

### 2.2 Sensitive information

The application must support the following categories:

- SQL string literals and application data, including PII and credentials.
- Bind values and serialized bind data.
- Hostnames and domain-qualified hostnames.
- Database names, database unique names, instance names, PDB names and service names.
- Client identifiers, module names and action names.
- Additional application-specific values identified by configurable rules.

The application should not attempt to determine whether every individual string is actually PII. Context-based replacement of potentially sensitive application data is preferable to relying exclusively on PII recognition patterns.

### 2.3 IP addresses

IP address redaction is outside the scope of this application. IP addresses may occur in some Oracle diagnostic records, particularly network-related diagnostics; their absence must not be assumed for arbitrary logs.

Use the existing project when IP address redaction is required:

```text
/home/jkstill/pythian/jira/ip-mask
```

The two applications should be composable through standard input and output. Integration must not inadvertently replace an IP address twice or invalidate an existing mapping.

## 3. Core requirements

| ID | Requirement |
| --- | --- |
| CORE-01 | Replace each selected sensitive value with a stable placeholder. |
| CORE-02 | Reuse the same mapping across all files processed with the same mapping collection. |
| CORE-03 | Support reverse lookup and restoration of replaced values. |
| CORE-04 | Preserve non-sensitive diagnostic information without modification. |
| CORE-05 | Preserve line ordering, record boundaries, whitespace and line endings wherever possible. |
| CORE-06 | Process input incrementally with bounded parser buffering. |
| CORE-07 | Support input from a file or stdin and output to a file or stdout. |
| CORE-08 | Support configurable redaction categories and explicit exceptions. |
| CORE-09 | Persist mappings in a user-specified JSON file. |
| CORE-10 | Run with Perl 5.14.1 and without a database connection. |
| CORE-11 | Never modify the source file in place by default. |
| CORE-12 | Report unsupported or ambiguous input rather than silently claiming complete redaction. |

## 4. Redaction model

### 4.1 Mapping identity and placeholders

A mapping collection represents a related set of files, such as a customer environment, incident or performance investigation. Its lifetime may extend across multiple application executions.

Use exact decoded values as the default mapping identity for application data. The same application value encountered in a SQL literal and a bind value should receive the same placeholder. Infrastructure identifiers may use separate namespaces where their semantic roles differ. Within a namespace, a value must always map to the same placeholder.

Proposed placeholder formats:

| Category | Example |
| --- | --- |
| Application data, including character binds | `REDACTED_000001` |
| Serialized bind data | `BINDDATA_000001` |
| Hostname | `HOST_000001` |
| Database name | `DBNAME_000001` |
| Instance name | `INSTNAME_000001` |
| PDB name | `PDBNAME_000001` |
| Service name | `SERVICE_000001` |
| Module | `MODULE_000001` |
| Action | `ACTION_000001` |
| Client identifier | `CLIENT_000001` |

Placeholder allocation must be collision-free within a mapping collection. Counters must persist across executions and must not wrap or reuse previously allocated identifiers. Six digits are a minimum display width, not a maximum capacity.

The application must distinguish generated placeholders from original values that happen to resemble placeholders. A preflight check, reserved token convention with escaping, or equivalent documented mechanism is required. If safe disambiguation is not possible, processing must fail rather than produce ambiguous reversible output.

Redaction of an already-redacted file is not required to be idempotent. It must not be assumed that a placeholder-looking string is safe simply because of its spelling.

### 4.2 Preservation of relationships

Mappings must preserve the distinction between different original values and the equality of repeated values within a namespace.

Infrastructure aliases require special consideration. A short hostname and its fully qualified hostname must not be assumed to identify the same machine unless an explicit alias rule establishes that relationship. Similarly, database names, instance names, PDB names and services must not be conflated merely because they have identical text.

Case-sensitive application values must remain distinct. Case-insensitive normalization of infrastructure identifiers may be supported, but exact original spelling must be recoverable if restoration is enabled.

### 4.3 Reversibility

The mapping store must provide forward and reverse lookup. Restoration must be context-aware and must not perform indiscriminate global substitution of placeholder strings.

Where exact byte-for-byte restoration requires occurrence-specific information (for example, alternate SQL quoting, normalized spellings or escaped values), preserve the original representation in an appropriately protected restoration manifest or avoid lossy normalization.

The initial implementation must support exact restoration of its supported, non-lossy transformations. Any transformation that cannot be restored exactly must be explicitly documented and must not be represented as lossless.

### 4.4 Data type and length

Preserve SQL quoting and the surrounding syntax where possible. Placeholder values need not have the same length as the original value.

Preserve recorded bind metadata, including `mxl`, `avl`, datatype, character set and buffer information. These fields describe the original execution, not the replacement text. Do not recalculate them to match the placeholder length.

Redacted SQL is diagnostic text, not necessarily executable SQL. It must not be executed as part of validation.

## 5. Oracle trace parsing

### 5.1 Parser architecture

Use a stateful parser with context-specific handlers rather than applying global substitutions to every quoted string.

The parser should recognize at least:

- Trace headers and session metadata.
- `PARSING IN CURSOR` records and SQL text through `END OF STMT`.
- `PARSE`, `EXEC`, `FETCH`, `CLOSE`, `STAT`, `WAIT` and error records.
- `BINDS` records and individual bind descriptors.
- Execution plan and row source information.
- Alert log records and supported infrastructure fields.
- Unknown or unsupported diagnostic sections.

Maintain cursor context by cursor identifier, including recursion depth, SQL ID and SQL text classification when available. Cursor identifiers can be reused; context must be refreshed when a new statement is associated with a cursor.

A parser must tolerate incomplete traces, truncated records, interleaved cursor activity and differences between Oracle releases. It must not carry stale context into an unrelated record.

### 5.2 SQL text

Redact potentially sensitive string literals in user SQL by default. This includes statements embedded in PL/SQL blocks and application-generated recursive SQL.

Input:

```sql
select * from users where username = 'admin' and password = 'password123';
select * from customers where SSN = '123-45-6789' and email = 'scott@example.com';
```

Illustrative output:

```sql
select * from users where username = 'REDACTED_000001' and password = 'REDACTED_000002';
select * from customers where SSN = 'REDACTED_000003' and email = 'REDACTED_000004';
```

The SQL lexer must distinguish:

- Ordinary single-quoted literals, including doubled single quotes.
- Oracle alternative quoting (`q'[...]'`, `q'{...}'`, and other valid delimiters).
- National character literals and supported national alternative quoting.
- Double-quoted identifiers, which are not ordinary string literals.
- Numeric literals, bind placeholders and operators.
- Line comments, block comments and optimizer hints.
- Multiline literals and statements.

Preserve SQL structure, identifiers, bind names and optimizer hints by default. Comments may contain sensitive information; provide a policy to redact comment bodies while retaining recognized optimizer hints. Warn that identifiers, hints and preserved comments can disclose information.

Dynamic SQL contained inside a string literal may be replaced as a single value in the initial implementation. Recursive parsing of embedded SQL is optional.

### 5.3 Recursive SQL and PL/SQL

A recursion depth greater than zero does not establish that a statement was generated by the Oracle kernel. User SQL executed from PL/SQL may appear at `dep=1` or greater.

The default policy must redact application literals at every recursion depth. Do not exempt a statement solely on the basis of `dep`, parsing schema or references to dictionary objects.

A configurable, conservative allowlist may preserve known Oracle-generated SQL literals needed for diagnostics. Such exceptions must be based on positive recognition of a statement or specific field, not on recursion depth alone. Uncertain statements must be treated as potentially sensitive.

### 5.4 Field-specific SQL policies

Recognize the following column names case-insensitively, including qualified and quoted forms where applicable. Associate values with columns only when the SQL structure makes the association unambiguous.

| Column or field | Default policy |
| --- | --- |
| `sql_id`, `sqlid` | Preserve |
| `plan_hash_value`, `planhashvalue` | Preserve |
| `bind_data`, `binddata` | Redact |
| `module` | Redact |
| `action` | Redact |
| Other string-valued application columns | Redact |
| Other numeric-valued application columns | Preserve, configurable |

Support common predicates, INSERT column/value lists and UPDATE assignments where practical. Do not assume that the closest preceding identifier determines the meaning of a literal in a complex expression.

For example, a literal compared directly to `sql_id` may be preserved, but a similar-looking string elsewhere must not be exempted simply because it resembles a SQL ID.

If a column association cannot be established, apply the general literal policy. Report the limitation where it affects a requested exception.

### 5.5 Performance records

The following is diagnostic information and must be preserved:

```text
EXEC #140671164597736:c=92,e=92,p=0,cr=0,cu=0,mis=0,r=0,dep=0,og=1,plh=677573409,tim=2001605157797
FETCH #140671164597736:c=40,e=40,p=0,cr=16,cu=0,mis=0,r=0,dep=0,og=1,plh=677573409,tim=2001605157854
WAIT #140671164597736: nam='SQL*Net message to client' ela= 1 driver id=1952673792 #bytes=1 p3=0 obj#=-1 tim=2001605157873
WAIT #140671164597736: nam='SQL*Net message from client' ela= 1604 driver id=1952673792 #bytes=1 p3=0 obj#=-1 tim=2001605159485
BINDS #140671164597736:
```

Preserve recognized wait event names, wait parameters, elapsed and CPU times, timestamps, row counts, logical and physical I/O statistics, cursor identifiers, recursion depths, SQL IDs, plan hash values, object numbers, session identifiers and process identifiers.

Preserve execution plan operations, row source statistics, cardinalities and costs. If a supported plan format contains predicate literals, redact those literals without changing the surrounding plan structure.

Never recompute a SQL ID or plan hash value after redaction. The retained identifier refers to the original execution.

### 5.6 Bind dumps

Recognize bind descriptors and redact the value field rather than the entire bind record.

Input:

```text
BINDS #140671164597736:
 Bind#0
  oacdty=01 mxl=32(30) mxlc=00 mal=00 scl=00 pre=00
  oacflg=05 fl2=1000000 frm=01 csi=873 siz=160 off=0
  kxsbbbfp=7ff08ec36870  bln=32  avl=04  flg=05
  value="2234"
 Bind#1
  oacdty=01 mxl=128(48) mxlc=00 mal=00 scl=00 pre=00
  oacflg=05 fl2=1000000 frm=01 csi=873 siz=0 off=32
  kxsbbbfp=7ff08ec36890  bln=128  avl=14  flg=01
  value="5/9/2023 0:0:0"
 Bind#2
  No oacdef for this bind.
```

Illustrative output:

```text
BINDS #140671164597736:
 Bind#0
  oacdty=01 mxl=32(30) mxlc=00 mal=00 scl=00 pre=00
  oacflg=05 fl2=1000000 frm=01 csi=873 siz=160 off=0
  kxsbbbfp=7ff08ec36870  bln=32  avl=04  flg=05
  value="REDACTED_000001"
 Bind#1
  oacdty=01 mxl=128(48) mxlc=00 mal=00 scl=00 pre=00
  oacflg=05 fl2=1000000 frm=01 csi=873 siz=0 off=32
  kxsbbbfp=7ff08ec36890  bln=128  avl=14  flg=01
  value="REDACTED_000002"
 Bind#2
  No oacdef for this bind.
```

The example intentionally redacts `"2234"` because it is a character bind, even though its contents consist entirely of digits.

Preserve actual numeric bind values by default, using the datatype and record format rather than a digits-only regular expression. Provide an option to redact numeric application binds. Preserve NULL and missing-bind markers.

Date and timestamp application values should be redacted by default; diagnostic timestamps must be preserved.

Support multiline, escaped, hexadecimal and raw bind representations where documented by the reference material or verified fixtures. Unrecognized bind representations must be treated as potentially sensitive. Do not pass through unknown bind payloads in strict mode.

## 6. Infrastructure redaction

### 6.1 Trace header fields

Recognize infrastructure fields using their record context. Do not globally replace every occurrence of a short database or instance name in arbitrary text.

| Field | Required behavior |
| --- | --- |
| `Node name:` | Replace hostname |
| `Instance name:` | Replace instance name |
| Database name or unique name fields | Replace database identifier |
| `image: oracle@hostname` | Preserve `oracle@`; replace hostname |
| `SERVICE NAME:` | Replace service name |
| `MODULE NAME:` | Replace module value by default |
| `ACTION NAME:` | Replace action value by default |
| `CLIENT ID:` | Replace nonempty client identifier |
| `CLIENT DRIVER:` | Preserve recognized driver name and version |
| `CONTAINER ID:` | Preserve numeric container ID |
| `SESSION ID:` | Preserve session ID and serial number |
| PDB name in timestamp record | Replace PDB name; preserve timestamp and container ID |
| Oracle version, build label, OS and kernel | Preserve |
| Redo thread, Oracle process number, Unix PID | Preserve |
| `ORACLE_HOME:` | Preserve standard path by default; configurable for sensitive custom components |

### 6.2 ADR paths and trace filenames

Parse known ADR path structures and replace their sensitive components individually.

Input:

```text
/u01/app/oracle/diag/rdbms/cdb/cdb2/trace/cdb2_ora_7948_SQL-NO-RC-OPCOUNT-20230505152329.trc
```

Illustrative output:

```text
/u01/app/oracle/diag/rdbms/DBNAME_000001/INSTNAME_000001/trace/INSTNAME_000001_ora_7948_SQL-NO-RC-OPCOUNT-20230505152329.trc
```

Preserve the directory structure, process type, PID, extension and non-sensitive filename suffix. The instance placeholder in the filename must match the instance placeholder in the header.

The standard RDBMS ADR path contains database and instance identifiers, not necessarily a hostname. Other ADR structures, such as listener diagnostics, may contain hostnames and require separate rules.

Custom trace identifiers and nonstandard path components can contain sensitive information. Provide configurable redaction of these components and report unsupported path structures.

Redacting a path inside a file does not rename the actual input or output file. The caller is responsible for selecting a safe output filename. A future batch interface may support consistent filename redaction.

### 6.3 Session metadata example

Input:

```text
Node name:  ora192rac02.jks.com
Instance name: cdb2
Unix process pid: 7948, image: oracle@ora192rac02.jks.com
*** 2023-06-02T15:23:29.596537-07:00 (PDB1(3))
*** SESSION ID:(1208.5243) 2023-06-02T15:23:29.596551-07:00
*** CLIENT ID:() 2023-06-02T15:23:29.596553-07:00
*** SERVICE NAME:(pdb1) 2023-06-02T15:23:29.596556-07:00
*** MODULE NAME:(perl@prefect (TNS V1-V3)) 2023-06-02T15:23:29.596558-07:00
*** ACTION NAME:() 2023-06-02T15:23:29.596561-07:00
*** CLIENT DRIVER:(DBD::Oracle : 1.83) 2023-06-02T15:23:29.596563-07:00
*** CONTAINER ID:(3) 2023-06-02T15:23:29.596565-07:00
```

Illustrative output:

```text
Node name:  HOST_000001
Instance name: INSTNAME_000001
Unix process pid: 7948, image: oracle@HOST_000001
*** 2023-06-02T15:23:29.596537-07:00 (PDBNAME_000001(3))
*** SESSION ID:(1208.5243) 2023-06-02T15:23:29.596551-07:00
*** CLIENT ID:() 2023-06-02T15:23:29.596553-07:00
*** SERVICE NAME:(SERVICE_000001) 2023-06-02T15:23:29.596556-07:00
*** MODULE NAME:(MODULE_000001) 2023-06-02T15:23:29.596558-07:00
*** ACTION NAME:() 2023-06-02T15:23:29.596561-07:00
*** CLIENT DRIVER:(DBD::Oracle : 1.83) 2023-06-02T15:23:29.596563-07:00
*** CONTAINER ID:(3) 2023-06-02T15:23:29.596565-07:00
```

Nested parentheses in module names must be handled correctly. Empty metadata fields must remain empty.

### 6.4 Alert logs and other diagnostic records

Implement record-specific rules for supported alert log formats, including database and instance identification, diagnostic paths, service information and embedded SQL where recognized.

Preserve diagnostic timestamps, ORA error codes, incident numbers, redo sequence and thread numbers, SCNs, checkpoint information and other recognized performance or recovery information.

Error messages, connection descriptions, incident dumps and arbitrary diagnostic text may contain sensitive information. A recognized ORA error code does not imply that the remainder of the record is safe.

Provide configurable contextual rules for additional log formats. Do not claim comprehensive redaction of arbitrary free-form text.

## 7. Redaction policy

### 7.1 Default settings

| Category | Default |
| --- | --- |
| SQL string literals | Redact |
| Character, date and raw bind payloads | Redact |
| Serialized bind data | Redact |
| Numeric SQL literals and numeric binds | Preserve |
| Hostnames | Redact |
| Database, instance, PDB and service names | Redact |
| Module, action and client identifiers | Redact |
| Ordinary SQL comments | Redact |
| SQL identifiers and optimizer hints | Preserve |
| Recognized diagnostic metrics and identifiers | Preserve |
| Known Oracle-generated SQL exemptions | Disabled unless configured |
| IP addresses | Delegate to external application |

Disabling a category must not implicitly disable unrelated categories. For example, preserving module names must not disable hostname redaction inside a recognized module hostname field if such a rule is enabled.

Define policy precedence explicitly: recognized protected diagnostic fields, specific field rules, general context rules and custom rules. Custom rules must not modify protected diagnostic fields unless an explicit override is enabled. Conflicting policies must produce a configuration error rather than silently choosing an unsafe interpretation.

### 7.2 Unknown records

Provide two operating modes:

- **Strict (default):** Reject unsupported potentially sensitive records, malformed SQL or unknown bind payloads when their safety cannot be established. Recognized safe records pass unchanged.
- **Permissive:** Preserve unsupported records and report counts and locations of unresolved content. Output must be identified as requiring review before transfer.

Strict mode does not guarantee that every form of PII can be recognized. It guarantees only the documented behavior for supported formats and detection of known parsing failures.

An optional audit mode should identify residual candidates, such as email addresses or known infrastructure identifiers, without printing the actual values. Audit results are supplementary and must not be treated as proof that a file contains no sensitive information.

## 8. Persistent mapping store

### 8.1 JSON structure

The user must specify the mapping file path. Create the file if it does not exist. Use a versioned JSON schema with independent named collections.

Illustrative structure:

```json
{
  "schema_version": 1,
  "collections": {
    "customer_a_incident_001": {
      "next_id": {
        "data": 3,
        "hostname": 2
      },
      "mappings": {
        "data": {
          "admin": "REDACTED_000001",
          "password123": "REDACTED_000002"
        },
        "hostname": {
          "ora192rac02.jks.com": "HOST_000001"
        }
      }
    }
  }
}
```

This example contains plaintext original values to illustrate the schema. Real mapping files are highly sensitive.

Load the selected collection into Perl hashes for forward and reverse lookup. The reverse hash may be derived from the persisted forward map to avoid storing redundant copies.

Validate schema version, collection names, placeholder uniqueness, counters and data types before processing. Reject malformed or inconsistent maps. Never silently reset a damaged mapping file.

### 8.2 Persistence and concurrency

- Use a dedicated lock file and advisory locking for cooperating processes.
- Hold an exclusive lock across the mapping transaction, including reading the current state, allocating identifiers and committing updates.
- Write updated JSON to a secure temporary file in the same directory and atomically rename it into place.
- Check all write, close, synchronization and rename results. Use appropriate file and directory synchronization where crash durability is required.
- Never truncate the existing mapping file before the replacement is ready.
- Do not publish output that references mappings that have not been successfully committed.
- If output publication fails after the map is committed, retaining unused mappings is acceptable. Reusing their identifiers is not.

For the initial release, serializing writers to the same map is acceptable. Parallel processing of separate maps must remain possible.

### 8.3 Security

The mapping file is effectively a recovery key for sensitive data. Keeping it on the database server reduces exposure but does not eliminate risk.

Create mapping files and temporary files with owner-only permissions (`0600` on Linux), and use protected directories. Validate existing file permissions and reject unsafe destinations unless an explicit, documented override is supplied. Protect against unsafe symlinks and input/output path aliasing.

Do not include original values in logs, exception messages, statistics or ordinary debug output. Do not transfer mapping files alongside redacted traces. Do not commit plaintext mapping files to source control, including private repositories, without an independently approved security policy.

Encryption at rest may be provided by an external storage mechanism. Application-level encryption and key management are optional future features.

## 9. Application architecture

### 9.1 Proposed module layout

```text
bin/
    oracle-trace-redact
lib/Oracle/Trace/Redact.pm
lib/Oracle/Trace/Redact/Parser.pm
lib/Oracle/Trace/Redact/SQL.pm
lib/Oracle/Trace/Redact/Bind.pm
lib/Oracle/Trace/Redact/Infrastructure.pm
lib/Oracle/Trace/Redact/AlertLog.pm
lib/Oracle/Trace/Redact/Policy.pm
lib/Oracle/Trace/Redact/Map.pm
lib/Oracle/Trace/Redact/Restore.pm
lib/Oracle/Trace/Redact/Report.pm
t/
    fixtures/
    unit/
    integration/
    performance/
```

Module names and boundaries are proposed, not mandatory. Avoid unnecessary abstraction, but separate parsing, policy decisions and mapping persistence so they can be tested independently.

| Module | Responsibility |
| --- | --- |
| `Redact` | Public API and processing orchestration |
| `Parser` | Record classification, cursor context and dispatch |
| `SQL` | SQL tokenization and contextual literal replacement |
| `Bind` | Bind descriptor and payload parsing |
| `Infrastructure` | Header, session metadata and path redaction |
| `AlertLog` | Alert log record handling |
| `Policy` | Category settings, exceptions and rule precedence |
| `Map` | Mapping allocation, lookup, locking and persistence |
| `Restore` | Context-aware restoration |
| `Report` | Sanitized diagnostics, counters and audit results |

### 9.2 Proposed public Perl API

```perl
use Oracle::Trace::Redact;

my $redactor = Oracle::Trace::Redact->new(
    map_file   => '/secure/maps/trace-map.json',
    collection => 'customer_a_incident_001',
    format     => 'trace',
    strict     => 1,
    policy     => {
        module          => 1,
        action          => 1,
        numeric_literal => 0,
        numeric_bind    => 0,
    },
);

my $result = $redactor->redact_file(
    input  => 'input.trc',
    output => 'output.trc',
);
```

Provide equivalent methods for filehandles and restoration:

- `new(%options)`
- `redact_file(%options)`
- `redact_fh(%options)`
- `restore_file(%options)`
- `restore_fh(%options)`
- `statistics()`

The mapping module should expose methods for opening a transaction, forward lookup, reverse lookup, allocating a placeholder, committing and rolling back. Exact signatures may be finalized during implementation.

Library methods must not call `exit`, print to stdout unexpectedly or terminate the caller on recoverable errors. Use documented exceptions or structured return values consistently.

## 10. Command-line interface

### 10.1 Syntax

```text
oracle-trace-redact [options]
```

| Option | Description |
| --- | --- |
| `--input FILE` | Input file; `-` or omitted means stdin |
| `--output FILE` | Output file; `-` or omitted means stdout |
| `--map FILE` | Required mapping JSON file |
| `--collection NAME` | Mapping collection; default `default` |
| `--format auto\|trace\|alert\|generic` | Input format; default `auto` |
| `--config FILE` | Optional JSON policy configuration |
| `--redact CATEGORY` | Enable a category; repeatable |
| `--preserve CATEGORY` | Disable a category; repeatable |
| `--strict` | Reject unresolved potentially sensitive records; default |
| `--permissive` | Allow unresolved records with warnings |
| `--restore` | Restore values using an existing mapping collection |
| `--audit` | Scan input for residual candidates without modifying it |
| `--stats` | Print sanitized processing statistics to stderr |
| `--force` | Permit replacement of an existing output file |
| `--help` | Display usage |
| `--version` | Display application version |

Category names should be stable and documented, for example `sql-literal`, `numeric-literal`, `bind`, `numeric-bind`, `bind-data`, `hostname`, `database`, `instance`, `pdb`, `service`, `module`, `action`, `client-id`, `comment` and `path`.

Configuration precedence: built-in defaults, configuration file, command-line overrides. Reject contradictory command-line category settings. Format autodetection must be conservative; require an explicit format when identification is ambiguous.

### 10.2 Examples

Redact a trace file:

```bash
oracle-trace-redact \
    --map /secure/maps/trace-map.json \
    --collection customer_a_incident_001 \
    --input original.trc \
    --output redacted.trc
```

Process an alert log through stdin and stdout:

```bash
oracle-trace-redact \
    --format alert \
    --map /secure/maps/trace-map.json \
    --collection customer_a_incident_001 \
    < alert_cdb.log > alert_redacted.log
```

Preserve module and action names while redacting numeric application values:

```bash
oracle-trace-redact \
    --map /secure/maps/trace-map.json \
    --preserve module \
    --preserve action \
    --redact numeric-literal \
    --redact numeric-bind \
    --input original.trc \
    --output redacted.trc
```

Restore a redacted trace:

```bash
oracle-trace-redact \
    --restore \
    --map /secure/maps/trace-map.json \
    --collection customer_a_incident_001 \
    --input redacted.trc \
    --output restored.trc
```

Process multiple files with a shared collection:

```bash
mkdir -p redacted

for f in trace/*.trc; do
    [ -f "$f" ] || continue
    oracle-trace-redact \
        --map /secure/maps/trace-map.json \
        --collection customer_a_incident_001 \
        --input "$f" \
        --output "redacted/${f##*/}" || exit 1
done
```

The batch example preserves original filenames. Review them for sensitive identifiers before transfer. The stdin/stdout example uses shell redirection, which may create or truncate the destination before the application starts; prefer `--output` when atomic file publication is required.

### 10.3 Exit status

| Code | Meaning |
| --- | --- |
| 0 | Successful processing under the selected policy, no unresolved records |
| 1 | Invalid command-line arguments or configuration |
| 2 | Input/output failure |
| 3 | Mapping file, locking or persistence failure |
| 4 | Parsing failure or strict-policy rejection |
| 5 | Permissive output generated with unresolved content, or audit findings requiring review |
| 6 | Restoration failure |

All diagnostics must go to stderr. Stdout must contain only requested data. An exit code of zero does not certify that the output is free of all sensitive information.

## 11. Performance and resource requirements

- Read input incrementally. Do not slurp complete trace or alert log files.
- Buffer only the current logical record or statement, subject to configurable limits.
- Set explicit limits for oversized records and SQL statements; reject or securely spool oversized records rather than exhausting memory.
- Use Perl hashes for expected constant-time mapping lookups.
- Avoid spawning external processes for individual lines or values.
- Compile reusable regular expressions once and avoid pathological backtracking.
- Avoid iterating over every known sensitive value for every input line.
- Retain only necessary cursor state; define a safe eviction or cleanup policy for long-running traces.
- Load the mapping collection once per transaction and commit it at completion, rather than rewriting JSON for every value.

Parser memory should be independent of total input size, apart from bounded cursor state and buffers. Mapping memory grows with the number and size of distinct sensitive values. A JSON-backed in-memory map is the required initial design; document its practical limits and consider a disk-backed implementation only if benchmarks justify it.

For strict processing, spool output to a protected temporary file, validate processing and commit mappings before publishing output. This applies to stdout as well as named files. This design permits streaming input but delays output until validation is complete and requires temporary disk space proportional to output size. Check disk failures and clean up temporary files on normal failure and catchable termination signals.

Benchmark representative files at approximately 100 MB, 1 GB and 10 GB. Report elapsed time, throughput, peak RSS, distinct mappings and temporary disk usage. Establish numerical throughput targets after measuring real fixtures; no arbitrary hardware-independent target is imposed initially.

## 12. Perl compatibility and dependencies

The minimum supported Perl version is 5.14.1, corresponding to the intended Oracle 12c Release 1 deployment environment. Validate against the actual Oracle-supplied Perl installation, rather than assuming that all installations contain identical modules.

Prefer core modules available in the target runtime, including `Getopt::Long`, `JSON::PP`, `Fcntl`, `File::Temp`, `File::Spec`, `Encode` and `Test::More`, subject to verification on the minimum supported installation.

Do not use syntax or features introduced after Perl 5.14.1. Avoid mandatory XS or CPAN dependencies unless they are justified and deployment instructions are supplied.

Use `strict` and `warnings`. Define byte and character encoding behavior explicitly. Support ASCII-compatible UTF-8 input and preserve non-redacted bytes. Invalid or unsupported encodings must not be silently normalized or corrupted. Where arbitrary bytes need to be mapped, use a reversible, JSON-safe encoding with explicit type information.

Test using both the Oracle-supplied Perl and a current system Perl. Provide installation and invocation instructions that do not require modifying the Oracle home.

## 13. Testing requirements

### 13.1 Unit and integration tests

| ID | Test | Expected result |
| --- | --- | --- |
| T01 | Repeated SQL literal | Identical placeholder |
| T02 | Different literals | Distinct placeholders |
| T03 | Same value in SQL and character bind | Identical application-data placeholder |
| T04 | Same collection across files and executions | Mapping reused |
| T05 | Different collections | Independent mapping state |
| T06 | SQL escaped and alternative quoting | Correct tokenization and reversible replacement |
| T07 | Multiline SQL and literals | Correct parsing and preserved record structure |
| T08 | Double-quoted identifiers | Preserved by default |
| T09 | User SQL at `dep=1` or greater | Sensitive literals redacted |
| T10 | Recognized SQL ID and plan hash fields | Original values preserved |
| T11 | `bind_data` and `binddata` | Payload redacted |
| T12 | Wait event names and parameters | Unchanged |
| T13 | EXEC, FETCH and STAT metrics | Unchanged |
| T14 | Digit-only character bind | Redacted |
| T15 | Actual numeric bind | Preserved by default; redacted when enabled |
| T16 | Date bind versus diagnostic timestamp | Bind redacted; timestamp preserved |
| T17 | Missing and NULL binds | Unchanged |
| T18 | Hostname in header and process image | Consistent replacement |
| T19 | ADR path and instance header | Consistent instance mapping |
| T20 | Multiple RAC instances and PDBs | Distinct placeholders |
| T21 | Nested parentheses in module name | Correctly parsed |
| T22 | Disabled module/action categories | Values preserved according to policy |
| T23 | Cursor identifier reuse | No stale statement context |
| T24 | Unknown or truncated sensitive record | Strict rejection; permissive warning |
| T25 | Malformed JSON mapping | Rejected without overwriting map |
| T26 | Concurrent writers | No lost mappings or duplicate placeholders |
| T27 | Interrupted map update | Previously committed map remains valid |
| T28 | Failed mapping commit | No newly redacted output published |
| T29 | Original value resembles placeholder | Safely escaped or processing rejected |
| T30 | Redact and restore | Byte-for-byte equality for supported lossless input |
| T31 | UTF-8, CRLF, missing final newline | Non-sensitive bytes preserved |
| T32 | Large file and oversized record | Bounded parser memory and documented failure behavior |
| T33 | Alert log with sensitive error text | Supported payload redacted or unresolved record reported |
| T34 | File and stdin processing | Equivalent output with equivalent mapping state |
| T35 | Minimum Perl version | All mandatory tests pass |
| T36 | Output aliases input or map | Rejected without data loss |
| T37 | Audit and error messages | No original sensitive values disclosed |

### 13.2 Regression fixtures

Use the supplied trace and alert log directories as sources of representative cases. Construct sanitized fixtures with synthetic secrets and expected output files. Do not add original customer trace data or mapping files to the test repository.

Cover multiple Oracle releases, conventional and parallel SQL execution, PL/SQL, RAC, multitenant environments, bind tracing, cursor reuse and incomplete traces.

Where existing trace analysis tools are available, compare analysis of original and redacted fixtures. For supported records, wait totals, CPU and elapsed times, execution counts, row counts, SQL IDs and plan hash values must agree. Differences in displayed SQL literals and original bind lengths versus placeholder lengths are expected.

## 14. Acceptance criteria

The initial release is acceptable when:

1. The mandatory tests pass on Perl 5.14.1 and a current Perl release.
2. Supported sensitive fields are replaced according to the configured policy.
3. Repeated values retain consistent placeholders across separate files and executions.
4. Distinct values do not collapse to the same placeholder within a namespace.
5. Supported lossless redactions can be reversed exactly.
6. Recognized performance records and diagnostic identifiers are preserved.
7. Large files can be processed without loading the entire input into memory.
8. Mapping updates are safe under concurrent access and simulated failures.
9. Strict processing does not publish output after a detected parsing or mapping failure.
10. Unsupported formats and known residual disclosure risks are documented.
11. Installation, usage, configuration and security documentation is supplied.

## 15. Implementation phases

### Phase 1: Mapping and application foundation

Implement the persistent map, transaction handling, policy model, CLI, filehandle API and synthetic tests.

### Phase 2: SQL trace parser

Implement cursor context, SQL lexical analysis, field-specific policies, bind parsing and preservation of performance records.

### Phase 3: Infrastructure redaction

Implement trace headers, session metadata, ADR paths, database and instance identifiers, hostnames and service names.

### Phase 4: Alert logs and custom rules

Implement supported alert log records, conservative format detection, generic contextual rules and residual-data auditing.

### Phase 5: Restoration, validation and performance

Complete round-trip restoration, failure injection, concurrency tests, compatibility tests, large-file benchmarks and comparison with trace analysis tools.

Each phase should include its associated unit and integration tests. Security and restoration constraints must influence the design from Phase 1 rather than being retrofitted at the end.

## 16. Reference material

### 16.3 Example files

These files are not included in the repo.

```text
./trace/*
./alert-logs/*
```

### 16.4 Supplemental documentation

- Oracle 19c SQL Language Reference, Literals: https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Literals.html
- Oracle 19c Database Reference: https://docs.oracle.com/en/database/oracle/oracle-database/19/refrn/
- Perl 5.14.1 documentation: https://perldoc.perl.org/5.14.1/
- JSON::PP documentation: https://perldoc.perl.org/JSON::PP

## 17. Design decisions requiring confirmation

The following are proposed defaults introduced to make the original requirements implementable:

1. Use numbered, typed placeholders rather than one constant placeholder per category.
2. Share application-value mappings across SQL literals and binds, while using separate semantic namespaces for infrastructure identifiers.
3. Preserve true numeric application values by default, but redact digit-only character values and provide explicit numeric redaction options.
4. Redact SQL literals at all recursion depths unless a positively identified exception applies.
5. Use strict mode by default and require explicit opt-in for unresolved passthrough.
6. Stage output before publication to ensure mapping persistence and avoid exposing partial strict-mode output.
7. Use named collections within a JSON map, with serialized writers for the initial implementation.
8. Preserve schema and object identifiers by default. Their redaction is a potential extension, as changing them may impair execution plan analysis.
9. Preserve original diagnostic bind lengths and SQL identifiers, even though they no longer describe the replacement text.
10. Redact ordinary SQL comments by default and preserve optimizer hints, subject to the residual disclosure warning.

## 18. Limitations and residual risks

This application is a diagnostic-data pseudonymization tool, not a guarantee of anonymization or regulatory compliance. Numeric values, object names, optimizer hints, custom paths, unknown dump formats and correlations among preserved diagnostic fields may disclose information. Users must select a policy appropriate to the intended recipient and review output before external transfer.

The local reference books, reference implementation and example directories were identified in the original requirements but were not inspected while drafting this specification. Their contents must be reviewed before the parser grammar, dependency list and supported-format claims are finalized. The supplemental documentation URLs are provided as reference starting points and were not independently checked during drafting.
