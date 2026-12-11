# IPXWrapper test suite. See license.txt for licensing.
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/lib";
use Test::More;
use IPXWrapper::Tool::OSVersion;
require "$FindBin::Bin/config.pm";
our $remote_ip_a;

my $os = IPXWrapper::Tool::OSVersion->get($remote_ip_a);
plan skip_all => "Registry isolation needs Windows 2000 or later"
	unless $os->platform_is_winnt && $os->major >= 5;

for my $mode (qw(conflict healthy direct-conflict direct-healthy concurrent-conflict concurrent-healthy logger-refused logger-connected)) {
	is(system("ssh", $remote_ip_a, "Z:\\.d\\fallback\\fallback.exe", $mode), 0, $mode);
}
done_testing();
