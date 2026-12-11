#!/usr/bin/env perl

##
## Author......: See docs/credits.txt
## License.....: MIT
##

use strict;
use warnings;
use DBI;
use DBD::SQLite;

# ZISPASSWORDPROTECTED is set on rows that hold no crypto of their own, so being
# flagged is not enough to build a hash from. A row missing the salt, the wrapped
# key or the iteration count yields an empty field, which hashcat then refuses,
# so those rows are counted and skipped instead of printed.

my $SALT_LEN    = 16;
my $WRAPPED_LEN = 24;

die "usage: $0 NoteStore.sqlite\n" unless (scalar @ARGV == 1);

my $database = shift @ARGV;
my $dsn      = "DBI:SQLite:dbname=$database";
my $userid   = "";
my $password = "";

my $dbh = DBI->connect ($dsn, $userid, $password, { RaiseError => 1 }) or die $DBI::errstr;

my $sth = $dbh->prepare ("SELECT Z_PK,ZCRYPTOITERATIONCOUNT,ZCRYPTOSALT,ZCRYPTOWRAPPEDKEY FROM ZICCLOUDSYNCINGOBJECT WHERE ZISPASSWORDPROTECTED=1");

$sth->execute () or die $DBI::errstr;

my $flagged = 0;
my $written = 0;

while (my $row = $sth->fetchrow_arrayref ())
{
  $flagged++;

  my ($pk, $rounds, $salt, $wrapped) = @{$row};

  my $usable = 1;

  $usable = 0 if (defined ($rounds)  == 0);
  $usable = 0 if (defined ($salt)    == 0);
  $usable = 0 if (defined ($wrapped) == 0);

  next if ($usable == 0);
  next if ($rounds <= 0);

  my $salt_hex    = unpack ("H*", $salt);
  my $wrapped_hex = unpack ("H*", $wrapped);

  printf ("\$ASN\$*%d*%d*%s*%s\n", $pk, $rounds, $salt_hex, $wrapped_hex);

  $written++;

  # A field of the wrong size still goes out, because it is the only evidence a
  # newer schema leaves behind, and the token length hashcat reports names it.

  my $salt_len = length ($salt);

  printf (STDERR "note %d: salt is %d bytes, expected %d\n", $pk, $salt_len, $SALT_LEN) if ($salt_len != $SALT_LEN);

  my $wrapped_len = length ($wrapped);

  printf (STDERR "note %d: wrapped key is %d bytes, expected %d\n", $pk, $wrapped_len, $WRAPPED_LEN) if ($wrapped_len != $WRAPPED_LEN);
}

$sth->finish;

$dbh->disconnect ();

# Without this a file whose notes all predate the columns above reads as a file
# with no protected notes at all.

printf (STDERR "%d of %d password protected rows carried the fields a hash needs\n", $written, $flagged) if ($written != $flagged);

exit (0);
