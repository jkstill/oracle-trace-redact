package Oracle::Trace::Redact::SQL;

# SQL and PL/SQL lexer. Replaces literals and comment bodies through a
# callback and leaves every other byte alone.

use v5.14.1;
use warnings;
no warnings 'qw';    # operator lists below contain commas
use re '/a';
use Exporter 'import';

our @EXPORT_OK = qw(transform_sql restore_sql);

my %CLOSE = ('[' => ']', '{' => '}', '(' => ')', '<' => '>');
my $WORD  = qr/[A-Za-z_\x80-\xff][\w\$#\x80-\xff]*/;

# Columns whose literals do not follow the general policy.
my %COLUMN = (
    sql_id          => 'keep',      sqlid         => 'keep',
    plan_hash_value => 'keep',      planhashvalue => 'keep',
    bind_data       => 'bind_data', binddata      => 'bind_data',
    module          => 'module',    action        => 'action',
);

# Tokens are [type, text] or, for replaceable ones, [type, body, before, after].
# Types: ws comment hint str (doubled quotes) raw (q-quoted) num word qid op.
# Returns (tokens, error); an error means an unterminated literal or comment,
# whose token then runs to the end of the text.
sub _lex {
    my ($sql, $restoring) = @_;
    my (@t, $err);
    my $prev = '';    # last significant word, for recognising hints
    pos($sql) = 0;
    while (pos($sql) < length $sql) {
        my $at = pos $sql;
        if ($sql =~ /\G\s+/gc) { push @t, [ ws => $& ]; next }
        if ($restoring && $sql =~ /\GREDACTED_[0-9]{6,}/gc) { push @t, [ num => $&, '', '' ]; next }
        if ($sql =~ /\G--/gc) {
            $sql =~ /\G[^\r\n]*/gc;
            my $body = substr $sql, $at + 2, pos($sql) - $at - 2;
            push @t, $body =~ /\A\+/ && $prev =~ /\A(?:select|insert|update|delete|merge)\z/
                ? [ hint => "--$body" ] : [ comment => $body, '--', '' ];
            next;
        }
        if ($sql =~ m{\G/\*}gc) {
            my $end = index $sql, '*/', $at + 2;
            my $tail = '*/';
            if ($end < 0) { ($end, $tail) = _tail($sql); $err ||= 'unterminated comment' }
            my $body = substr $sql, $at + 2, $end - $at - 2;
            pos($sql) = $end + length $tail;
            push @t, $body =~ /\A\+/ && $tail eq '*/'
                && $prev =~ /\A(?:select|insert|update|delete|merge)\z/
                ? [ hint => "/*$body*/" ] : [ comment => $body, '/*', $tail ];
            next;
        }
        if ($sql =~ /\G[nN]?[qQ]'([^\s])/gc) {
            my $open  = $&;
            my $close = ($CLOSE{$1} // $1) . "'";
            my $from  = pos $sql;
            my $end   = index $sql, $close, $from;
            if ($end < 0) { ($end, $close) = _tail($sql); $err ||= 'unterminated literal' }
            push @t, [ raw => substr($sql, $from, $end - $from), $open, $close ];
            pos($sql) = $end + length $close;
            $prev = '';
            next;
        }
        if ($sql =~ /\G[nN]?'/gc) {
            my $open = $&;
            my $from = pos $sql;
            my ($end, $close) = ($from, "'");
            while (1) {
                $end = index $sql, "'", $end;
                if ($end < 0) { ($end, $close) = _tail($sql); $err ||= 'unterminated literal'; last }
                last unless substr($sql, $end + 1, 1) eq "'";
                $end += 2;
            }
            push @t, [ str => substr($sql, $from, $end - $from), $open, $close ];
            pos($sql) = $end + length $close;
            $prev = '';
            next;
        }
        if ($sql =~ /\G$WORD/gco)   { push @t, [ word => $& ]; $prev = lc $&; next }
        $prev = '';
        if ($sql =~ /\G"[^"]*"/gc)  { push @t, [ qid => $& ]; next }
        if ($sql =~ /\G:(?:\w[\w\$#]*|"[^"]*")/gc) { push @t, [ bind => $& ]; next }
        if ($sql =~ /\G(?:[0-9]+(?:\.(?!\.)[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?(?:[fFdD](?![\w\$#]))?/gc) {
            push @t, [ num => $&, '', '' ]; next;
        }
        if ($sql =~ /\G(?:[<>!^]=|<>|\|\||:=|=>|\*\*|\.\.)/gc) { push @t, [ op => $& ]; next }
        $sql =~ /\G./gcs;
        push @t, [ op => $& ];
    }
    return (\@t, $err);
}

# Position where trailing line endings start, and those line endings.
sub _tail {
    my ($eol) = $_[0] =~ /([\r\n]*)\z/;
    return (length($_[0]) - length $eol, $eol);
}

my %BEFORE = map { $_ => 1 } qw|( , where and or on set not when having if elsif while|;
my %AFTER  = map { $_ => 1 } qw|) , ; and or where group order having union minus intersect
                                connect start fetch for returning then loop log|;
my %COMPARE = map { $_ => 1 } qw(= <> != ^= < > <= >= like);

# Special-column role of each literal: { token index => role }.
# Only structures where the association is unambiguous are recognised.
sub _roles {
    my ($t) = @_;
    my @s = grep { $t->[$_][0] !~ /\A(?:ws|comment|hint)\z/ } 0 .. $#$t;
    my %role;
    my $txt = sub {
        my $i = $_[0];
        return '' if $i < 0 || $i > $#s;
        my $k = $t->[ $s[$i] ];
        return $k->[0] =~ /\A(?:word|op)\z/ ? lc $k->[1] : "\0$k->[0]";
    };
    my $name = sub {
        my $k = $t->[ $s[ $_[0] ] ];
        return lc $k->[1] if $k->[0] eq 'word';
        return $k->[0] eq 'qid' ? lc substr($k->[1], 1, -1) : '';
    };
    my $is_lit = sub { $_[0] <= $#s && $t->[ $s[ $_[0] ] ][0] =~ /\A(?:str|raw|num)\z/ };

    for my $i (0 .. $#s) {
        my $role = $COLUMN{ $name->($i) } or next;
        my $b = $i;
        $b -= 2 while $txt->($b - 1) eq '.' && $b >= 2 && $name->($b - 2) ne '';
        my $before = $txt->($b - 1);
        my $clean  = $b == 0 || $BEFORE{$before};
        my $n      = $i + 1;
        my $op     = $txt->($n);
        $op = $txt->(++$n) if $op eq 'not';
        if ($clean && $COMPARE{$op} && $is_lit->($n + 1)) {
            my $after = $txt->($n + 2);
            $role{ $s[ $n + 1 ] } = $role if $after eq '' || $AFTER{$after};
        }
        elsif ($clean && $op eq 'in' && $txt->($n + 1) eq '(') {
            my ($j, @in) = ($n + 2);
            while ($is_lit->($j)) {
                push @in, $s[$j];
                last unless $txt->($j + 1) eq ',';
                $j += 2;
            }
            @role{@in} = ($role) x @in if @in && $txt->($j + 1) eq ')';
        }
        # 'literal' = column
        my $after = $txt->($i + 1);
        if ($b >= 2 && $COMPARE{$before} && $before ne 'like' && $is_lit->($b - 2)
            && ($after eq '' || $AFTER{$after}) && ($b == 2 || $BEFORE{ $txt->($b - 3) })) {
            $role{ $s[ $b - 2 ] } = $role;
        }
    }

    # insert into t (columns) values (values)
    for my $i (0 .. $#s) {
        next unless $txt->($i) eq 'values' && $txt->($i - 1) eq ')' && $txt->($i + 1) eq '(';
        my ($j, @cols) = ($i - 2);
        while ($j > 0 && $name->($j) ne '') {
            unshift @cols, $name->($j);
            $j--;
            last unless $txt->($j) eq ',';
            $j--;
        }
        next unless @cols && $txt->($j) eq '(' && grep { $COLUMN{$_} } @cols;
        my ($depth, $col, $k, $start) = (0, 0, $i + 2, $i + 2);
        for (; $k <= $#s; $k++) {
            my $x = $txt->($k);
            if ($depth == 0 && ($x eq ',' || $x eq ')')) {
                my $r = $COLUMN{ $cols[$col] // '' };
                $role{ $s[$start] } = $r if $r && $k == $start + 1 && $is_lit->($start);
                last if $x eq ')';
                $col++;
                $start = $k + 1;
            }
            elsif ($x eq '(') { $depth++ }
            elsif ($x eq ')') { $depth-- }
        }
    }
    return \%role;
}

my %ROLE_CATEGORY = (bind_data => 'bind-data', module => 'module', action => 'action');

# $sub->(category, namespace, value) returns the text to write.
# Returns (new text, error or undef).
sub transform_sql {
    my ($sql, $sub) = @_;
    my ($t, $err) = _lex($sql);
    my $role = $sql =~ /sql_?id|plan_?hash_?value|bind_?data|module|action/i ? _roles($t) : {};
    my $out = '';
    for my $i (0 .. $#$t) {
        my ($type, $body, $pre, $post) = @{ $t->[$i] };
        if (!defined $pre) { $out .= $body; next }
        my $r = $role->{$i} // '';
        if ($body =~ /\S/ && $r ne 'keep') {
            my ($cat, $ns) = $type eq 'comment' ? ('comment', 'data')
                           : $type eq 'num'     ? ('numeric-literal', 'data')
                           : $r                 ? ($ROLE_CATEGORY{$r}, $r)
                           :                      ('sql-literal', 'data');
            my $v = $body;
            $v =~ s/''/'/g if $type eq 'str';
            my $new = $sub->($cat, $ns, $v);
            $body = $new unless $new eq $v;
        }
        $out .= $pre . $body . $post;
    }
    return ($out, $err);
}

# $sub->(value) returns the original value for a placeholder.
sub restore_sql {
    my ($sql, $sub) = @_;
    my ($t) = _lex($sql, 1);
    my $out = '';
    for (@$t) {
        my ($type, $body, $pre, $post) = @$_;
        if (!defined $pre) { $out .= $body; next }
        my $new = $sub->($body);
        if ($new ne $body) {
            $new =~ s/'/''/g if $type eq 'str';
            $body = $new;
        }
        $out .= $pre . $body . $post;
    }
    return $out;
}

1;
