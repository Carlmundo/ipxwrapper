# IPXWrapper test suite. See license.txt for licensing.
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/lib";
use File::Basename qw(basename);
use File::Copy qw(copy);
use File::Temp qw(tempdir);
use Test::More;
our $remote_ip_a;

my $local = @ARGV && $ARGV[0] eq "--local";
my $skip = "Registry isolation needs Windows 2000 or later";
if($local) {
	require Win32;
	my (undef, $major, undef, undef, $platform) = Win32::GetOSVersion();
	plan skip_all => $skip unless $platform == 2 && $major >= 5;
} else {
	require IPXWrapper::Tool::OSVersion;
	require "$FindBin::Bin/config.pm";
	my $os = IPXWrapper::Tool::OSVersion->get($remote_ip_a);
	plan skip_all => $skip unless $os->platform_is_winnt && $os->major >= 5;
}

my $root = "$FindBin::Bin/../.d/fallback";
sub run_case {
	my ($dir, $mode) = @_;
	my $relative = $dir eq $root ? "" : basename($dir) . "\\";
	my @cmd = $local ? ("$dir/fallback.exe")
		: ("ssh", $remote_ip_a, "Z:\\.d\\fallback\\$relative" . "fallback.exe");
	is(system(@cmd, $mode), 0, $mode);
}

for my $mode (qw(conflict healthy direct-conflict direct-healthy concurrent-conflict concurrent-healthy logger-refused logger-connected)) {
	run_case($root, $mode);
}

# Each fault gets a private directory so the built DLLs stay untouched.
for my $mode (qw(missing invalid incomplete pcap-invalid pcap-incomplete)) {
	my $dir = tempdir("case-XXXXXXXX", DIR => $root, CLEANUP => 1);
	my $pcap = $mode =~ /^pcap-/;
	for my $file (qw(fallback.exe wsock32.dll mswsock.dll)) {
		copy("$root/$file", "$dir/$file") or die "copy $file: $!";
	}
	if($pcap || $mode eq "missing") {
		my $core = $pcap ? "ipxwrapper.dll" : "replacement.dll";
		copy("$root/ipxwrapper.dll", "$dir/$core") or die "copy $core: $!";
	}
	my $provider = $pcap ? "wpcap.dll" : "ipxwrapper.dll";
	if($mode =~ /invalid$/) {
		open my $bad, ">", "$dir/$provider" or die "create $provider: $!";
		print $bad "Invalid DLL image\n";
		close $bad or die "close $provider: $!";
	} elsif($mode =~ /incomplete$/) {
		# A valid DLL without the required Winsock or WinPcap exports.
		copy("$FindBin::Bin/../tools/dpwsockx.dll", "$dir/$provider") or die "copy $provider: $!";
	}
	run_case($dir, $mode);
}
done_testing();
