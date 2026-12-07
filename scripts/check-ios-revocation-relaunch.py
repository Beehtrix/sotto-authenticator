"""Verify checkpoint readback in a second app process on a disposable simulator."""

import argparse
from pathlib import Path
import plistlib
import re
import subprocess
from tempfile import TemporaryDirectory
from uuid import uuid4

REPO = Path(__file__).resolve().parents[1]
PROCESS_MARKER = re.compile(r"Sotto revocation relaunch (\w+)\(\) pid=(\d+)")


def configure_test_run(products):
    test_runs = list(products.glob("*.xctestrun"))
    if len(test_runs) != 1:
        raise SystemExit("Expected one simulator test run from build-for-testing.")
    test_run = test_runs[0]
    configuration = plistlib.loads(test_run.read_bytes())
    target = configuration.get("VaultKeyTests")
    if target is None:
        raise SystemExit("Expected the VaultKeyTests target from the AuthenticatorSpike scheme.")

    # Both launches need the same Keychain item without enabling the tests in a normal suite run.
    target.setdefault("EnvironmentVariables", {})["SOTTO_REVOCATION_RELAUNCH_RUN"] = str(uuid4())
    relaunch_run = test_run.with_name("RevocationRelaunch.xctestrun")
    relaunch_run.write_bytes(plistlib.dumps(configuration))
    return relaunch_run


def run_phase(test_run, destination, test):
    result = subprocess.run(
        [
            "xcodebuild", "test-without-building", "-xctestrun", str(test_run),
            "-destination", destination, "-parallel-testing-enabled", "NO",
            "-resultBundlePath", str(test_run.parent / f"{test}.xcresult"),
            f"-only-testing:VaultKeyTests/RecoverySenderSecurityTests/{test}()",
        ],
        cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    observations = set(PROCESS_MARKER.findall(result.stdout))
    if result.returncode or len(observations) != 1:
        print(result.stdout)
        raise SystemExit(f"{test} did not pass with one observed app process.")
    observed_test, pid = observations.pop()
    if observed_test != test:
        raise SystemExit(f"Expected {test} but ran {observed_test}.")
    print(f"{test} passed in app process {pid}.", flush=True)
    return pid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime", help="iOS runtime identifier from xcrun simctl list runtimes")
    parser.add_argument(
        "--restart-simulator", action="store_true",
        help="shut down the simulator and wait for it to boot before reading Keychain",
    )
    args = parser.parse_args()
    if not (REPO / "build/ios/AuthenticatorCore.xcframework").is_dir():
        parser.error("Build AuthenticatorCore first with scripts/build-rust-ios.sh.")

    device = subprocess.check_output(
        ["xcrun", "simctl", "create", "Sotto Revocation Relaunch Test", "iPhone 17", args.runtime],
        text=True,
    ).strip()
    destination = f"platform=iOS Simulator,id={device}"
    boot = ["xcrun", "simctl", "bootstatus", device, "-b"]
    try:
        with TemporaryDirectory(prefix="sotto-revocation-relaunch-") as work:
            subprocess.run(
                [
                    "xcodebuild", "build-for-testing", "-quiet",
                    "-project", "apps/ios/AuthenticatorSpike.xcodeproj", "-scheme", "AuthenticatorSpike",
                    "-destination", destination, "-derivedDataPath", work,
                    "-parallel-testing-enabled", "NO", "CODE_SIGN_IDENTITY=-",
                ],
                cwd=REPO, check=True,
            )
            test_run = configure_test_run(Path(work) / "Build/Products")
            if args.restart_simulator:
                # A simulator started by Xcode may shut down as soon as the writer test finishes.
                subprocess.run(boot, check=True)
            writer = run_phase(test_run, destination, "writesCheckpointBeforeAppRelaunch")
            if args.restart_simulator:
                subprocess.run(["xcrun", "simctl", "shutdown", device], check=True)
                subprocess.run(boot, check=True)
                print("The simulator restarted before checkpoint readback.", flush=True)
            reader = run_phase(test_run, destination, "readsCheckpointAfterAppRelaunch")
            if writer == reader:
                raise SystemExit("The checkpoint writer and reader ran in the same app process.")
    finally:
        subprocess.run(["xcrun", "simctl", "shutdown", device], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["xcrun", "simctl", "delete", device], check=True)


if __name__ == "__main__":
    main()
