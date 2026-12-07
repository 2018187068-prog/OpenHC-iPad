"""Run the production stack admission and Guard LOAD/UNLOAD without a radio."""
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
OWNER = ROOT / "theos/scan-owner"
FIXTURE = ROOT / "scripts/scan-private-stack-production-tests.c"
COMMON = ("ScanPrivateStackIssuer", "ScanPrivateStackPeerIdentity", "ScanPrivateStackPeerIdentityDarwin",
          "ScanPrivateStackGuardChannel", "ScanPrivateStackEndpoint", "ScanPrivateStackOwnerChannel")
DRIVER = ("ScanPrivateStackIssuerLaunch", "ScanOnDemandGuard", "ScanOnDemandGuardUnavailable",
          "ScanOnDemandJournal", "ScanOnDemandFacts", "ScanGuardExecCustody", "ScanGuardExecBootstrap",
          "ScanPrivateStackSessionCreate", "ScanPrivateStackChild", "ScanPrivateStackChildIdentity",
          "ScanPrivateStackLifecycle", "ScanPrivateDescriptors", "ScanRecoveryObserverChannel",
          "ScanStartRoleIssuer", "ScanNativeRecoveryCandidate", "ScanNativeAuthorityUnavailable",
          "ScanRecoveryJournal", "ScanRecoveryRecord", "ScanLeaseChannel", "ScanLeaseProtocol", "ScanOwnerExecRelease",
          "ScanOwnerExecReleaseUnavailable")
DAEMON = ("ScanPrivateStackDaemonProvisionUnavailable", "ScanPrivateStackDaemonAdmission",
          "ScanPrivateStackPeerRoles", "ScanPrivateStackClientAdmission")


def build(command, directory):
    probe, daemon = directory / "probe", directory / "daemon"
    flags = ["-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic",
             f'-DOHC_DEVICE_STACK_ROOT="{(directory / "stack").as_posix()}"', f'-DOHC_DEVICE_STACK_DAEMON="{daemon.as_posix()}"',
             f'-DOHC_STACK_FIXTURE_HASHES="{(directory / "hashes").as_posix()}"']
    for binary, units, definitions in (
        (probe, DRIVER, ("OHC_GUARD_EXEC_CUSTODY", "OHC_GUARD_PRIVATE_STACK_EXEC", "OHC_START_LAUNCHER_ROLES")),
        (daemon, DAEMON, ("OHC_STACK_FIXTURE_DAEMON", "OHC_START_BTDAEMON_POLICY")),
    ):
        sources = [OWNER / (unit + ".c") for unit in (*COMMON, *units)]
        sp.run([*command, *flags, *("-D" + flag for flag in definitions), FIXTURE, *sources, "-o", binary],
               check=True, timeout=90)
    return probe, daemon


def code_hash(image):
    result = sp.run(["codesign", "-d", "--verbose=4", image], capture_output=True, check=True, timeout=20)
    hashes = re.findall(rb"^CDHash=([0-9a-f]{40})$", result.stderr, re.M)
    assert len(hashes) == 1
    return bytes.fromhex(hashes[0].decode())


def main():
    if sys.platform != "darwin":
        print("SKIP: production exec identity regression requires Darwin")
        return
    with tempfile.TemporaryDirectory(prefix="ohc-stack-", dir="/private/tmp") as work:
        directory = Path(work)
        probe, daemon = build(["xcrun", "--sdk", "macosx", "clang"], directory)
        for image in (probe, daemon):
            sp.run(["codesign", "--force", "--sign", "-", image], check=True, timeout=20)
        identities = (code_hash(probe), code_hash(daemon))
        assert identities[0] != identities[1]
        (directory / "hashes").write_bytes(b"".join(identities))
        stack, normal, deny, bound = (directory / name for name in ("stack", "normal", "deny", "bound"))
        sp.run(["sudo", "-n", "install", "-d", "-m", "0700", stack, normal, deny, bound], check=True, timeout=20)
        sp.run(["sudo", "-n", "chown", "0", daemon], check=True, timeout=20)
        try:
            for journal in (normal, deny, bound):
                sp.run(["sudo", "-n", probe, journal, journal.name], check=True, timeout=25)
        finally:
            sp.run(["sudo", "-n", "chown", "-R", str(os.getuid()), stack, normal, deny, bound, daemon], check=True, timeout=20)


if __name__ == "__main__":
    main()
