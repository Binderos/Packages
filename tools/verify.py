"""Validate the public Dev archive and assemble a minimal Pages artifact."""
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from hashlib import sha256
from pathlib import Path
import io
import os
import re
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOTS = Path("dev/snapshots")
KEY = Path("keys/dev.gpg")
SUITE = Path("dists/binderos-dev")
INDEX = Path("main/binary-amd64/Packages")
PACKAGE = "binderos-channel-probe"
SYSTEM = Path("system-dev/dists/binderos-system-dev")
# Keep the earlier immutable Live payload separate from the current signed index.
OLD_DEB = Path("system-dev/pool/binderos-system_0.1.0~dev.16_amd64.deb")
OLD_SHA = "1f862fd98a70d1e8fb65617c94b188bf81432d4e29fa74d168cf5b45149edc12"
PREVIOUS_DEB = Path("system-dev/pool/binderos-system_0.1.0~dev.22_amd64.deb")
PREVIOUS_SHA = "69b176258f305f9ebeb33d411f7c93533b0b13a3ab81b8e66a213edf5cb412aa"
SYSTEM_DEB = Path("system-dev/pool/binderos-system_0.1.0~dev.23_amd64.deb")
SYSTEM_SHA = "0a4f680e7b239472b56ec2d71656b6d814af86dcbe699b4ae57ddd69f77406b6"
SYSTEM_INRELEASE = "db35ec621b333e53cd71259a3cdadbbb8d4cb87ebbf717c03f64d222ded7c7d9"
NUMBER = r"(?:0|[1-9][0-9]*)"
BASE = {"index.html", "README.md", ".gitignore", ".github/workflows/pages.yml", "tools/verify.py",
        "dev/snapshots/.gitkeep", "keys/.gitkeep", "stable/.gitkeep"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def read(path, limit=65536):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= limit,
            "Missing, linked or oversized file")
    return path.read_bytes()


def sequence(name):
    match = re.fullmatch(rf"({NUMBER})\.({NUMBER})\.({NUMBER})-dev\.([1-9][0-9]*)", name)
    require(match, "Expected a numbered Dev version")
    return tuple(map(int, match.groups()))


def files(version):
    deb = version.replace("-dev.", "~dev.")
    return [SUITE / "InRelease", SUITE / "Release", SUITE / INDEX,
            Path(f"pool/{PACKAGE}_{deb}_amd64.deb")]


def inventory():
    # An empty checkout can be checked locally before its first commit.
    actual = set()
    for folder, dirs, names in os.walk("."):
        if folder == "." and ".git" in dirs:
            dirs.remove(".git")
        for entry in [*dirs, *names]:
            p = Path(folder) / entry
            require(not p.is_symlink(), "Symlinks not allowed")
        actual.update(str(Path(folder) / f) for f in names)
    versions = sorted((p.name for p in SNAPSHOTS.iterdir() if p.is_dir()), key=sequence)
    allowed = BASE.copy()
    if versions:
        allowed.update((str(KEY), str(OLD_DEB), str(PREVIOUS_DEB), str(SYSTEM_DEB)))
        allowed.update(str(SYSTEM / file) for file in ("InRelease", "Release", INDEX))
    for version in versions:
        allowed.update(str(SNAPSHOTS / version / file) for file in files(version))
    require(actual == allowed, "Unexpected or missing repository files")
    for path in BASE:
        if path.endswith(".gitkeep"):
            require(Path(path).read_bytes() == b"", "Nonempty placeholder")
    return versions


def git(*args):
    return subprocess.check_output(["git", *args], text=True).splitlines()


def history(versions):
    # Compare complete trees along main, including merge and revert commits.
    if not git("rev-parse", "--revs-only", "HEAD"):
        require(not versions, "Uncommitted archive")
        return
    require(not git("diff", "--name-only", "HEAD", "--", "dev", "keys", "stable", "system-dev"),
            "Uncommitted archive changes")
    require(git("rev-parse", "--is-shallow-repository") == ["false"], "Full history required")
    before = {}
    seen = []
    for commit in git("rev-list", "--first-parent", "--reverse", "HEAD", "--", str(SNAPSHOTS)):
        tree = {}
        for line in git("ls-tree", "-r", commit, "--", str(SNAPSHOTS)):
            identity, path = line.split("\t", 1)
            require(identity.startswith("100644 blob "), "Invalid archive entry")
            if path != "dev/snapshots/.gitkeep":
                tree[path] = identity
        require(before.items() <= tree.items(), "Released file removed or overwritten")
        added = set(tree) - set(before)
        if added:
            version = Path(min(added)).parts[2]
            require(added == {str(SNAPSHOTS/version/file) for file in files(version)},
                    "Add one complete snapshot per commit")
            if seen:
                require(sequence(version) > sequence(seen[-1]) and
                        sequence(version)[-1] > sequence(seen[-1])[-1], "Non-increasing Dev version")
            seen.append(version)
        before = tree
    require(seen == versions, "Archive history does not match checkout")


def signature(signed, release, fingerprint, home):
    result = subprocess.run(["gpgv", "--homedir", home, "--keyring", KEY.resolve(),
                             "--status-fd", "2", "--output", "-", signed],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
    status = result.stderr.decode(errors="replace").splitlines()
    good = [line.split() for line in status if line.startswith("[GNUPG:] VALIDSIG ")]
    require(result.returncode == 0 and result.stdout == release and len(good) == 1 and
            good[0][2] == fingerprint and good[0][9] in ("8", "9", "10") and
            not any(line.startswith(("[GNUPG:] EXP", "[GNUPG:] REV")) for line in status),
            "Wrong Dev signature, weak hash or mismatched Release")


def member(deb, option, filename):
    # No maintainer scripts, hooks, additional data, devices or links.
    archive = subprocess.check_output(["dpkg-deb", option, deb], timeout=10)
    result = None
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
        for item in tar:
            require(item.uid == item.gid == 0 and not item.mode & 0o7002, "Unsafe payload mode")
            if item.isdir() and item.name in (".", "./usr", "./usr/share", "./usr/share/binderos"):
                continue
            require(item.isreg() and item.name == filename and result is None and
                    item.size < 4096 and not item.mode & 0o111, "Unexpected package content")
            result = tar.extractfile(item).read()
    require(result, "Missing package member")
    return result


def verify(version, current, fp, home):
    root = SNAPSHOTS / version
    signed, release, index, deb = [root / path for path in files(version)]
    read(signed)
    data = read(release)
    signature(signed, data, fp, home)
    packages = read(index)
    expected = (f"Origin: BinderOS\nLabel: BinderOS Dev\nSuite: binderos-dev\n"
                "Codename: binderos-dev\nArchitectures: amd64\nComponents: main\n")
    lines = data.decode("ascii").splitlines()
    require(len(lines) == 10 and data.startswith(expected.encode()) and
            lines[6].startswith("Date: ") and lines[7].startswith("Valid-Until: ") and
            lines[8:] == ["SHA256:", f" {digest(packages)} {len(packages)} {INDEX}"],
            "Unexpected suite, fields or index hash")
    start = parsedate_to_datetime(lines[6][6:])
    end = parsedate_to_datetime(lines[7][13:])
    now = datetime.now(timezone.utc)
    require(start <= now and start < end <= start + timedelta(days=7) and
            (not current or now < end), "Invalid or expired Dev release")
    payload = read(deb, 16384)
    marker = f"Filename: pool/{deb.name}\nSize: {len(payload)}\nSHA256: {digest(payload)}\n\n"
    require(packages.endswith(marker.encode()), "Package filename, size or digest mismatch")
    control = member(deb, "--ctrl-tarfile", "./control")
    require(packages == control.rstrip() + b"\n" + marker.encode(), "Package metadata mismatch")
    require(control.decode("ascii").splitlines()[:3] == [
        "Package: " + PACKAGE, "Architecture: amd64", "Version: " + version.replace("-dev.", "~dev.")
    ] and re.fullmatch(rb"Maintainer: [^\r\n]+\nDescription: [^\r\n]+\n",
                       control.split(b"\n", 3)[-1]), "Unapproved control fields")
    require(member(deb, "--fsys-tarfile", "./usr/share/binderos/channel-probe") ==
            (version + "\n").encode(), "Wrong probe data")
    return deb


def system_archive(fp, home):
    signed = SYSTEM / "InRelease"
    release = read(SYSTEM / "Release")
    require(digest(read(signed)) == SYSTEM_INRELEASE, "Unapproved system index")
    signature(signed, release, fp, home)
    index = SYSTEM / INDEX
    previous = read(OLD_DEB, 100000)
    require(digest(previous) == OLD_SHA, "Modified earlier Live package")
    prior = read(PREVIOUS_DEB, 100000)
    require(digest(prior) == PREVIOUS_SHA, "Modified Dev.22 package")
    payload = read(SYSTEM_DEB, 101820)
    require(digest(payload) == SYSTEM_SHA, "Unreviewed system binary")
    control = subprocess.check_output(["dpkg-deb", "-f", SYSTEM_DEB]).rstrip()
    packages = read(index)
    marker = (f"Filename: pool/{SYSTEM_DEB.name}\nSize: {len(payload)}\nSHA256: {SYSTEM_SHA}\n\n")
    require(packages == control + b"\n" + marker.encode() and control.startswith(
        b"Package: binderos-system\nVersion: 0.1.0~dev.23\nX-BinderOS-Apps: "),
        "System package does not match the reviewed release")
    lines = release.decode("ascii").splitlines()
    require(len(lines) == 10 and lines[:6] == [
        "Origin: BinderOS", "Label: BinderOS System Dev", "Suite: binderos-system-dev",
        "Codename: binderos-system-dev", "Architectures: amd64", "Components: main"
    ] and lines[8:] == ["SHA256:", f" {digest(packages)} {len(packages)} {INDEX}"], "Wrong Dev system release")
    start = parsedate_to_datetime(lines[6].removeprefix("Date: "))
    end = parsedate_to_datetime(lines[7].removeprefix("Valid-Until: "))
    require(start <= datetime.now(timezone.utc) < end <= start + timedelta(days=7),
            "System test index expired")
    return {signed: read(signed), SYSTEM / "Release": release, index: packages, SYSTEM_DEB: payload, OLD_DEB: previous, PREVIOUS_DEB: prior}


def build():
    os.chdir(ROOT)
    versions = inventory()
    history(versions)
    if not versions:
        print("No approved Dev snapshot. Archive deployment disabled.")
        return
    key = read(KEY)
    fp = os.environ.get("DEV_SIGNER_FINGERPRINT", "")
    require(digest(key) == os.environ.get("DEV_KEY_SHA256") and re.fullmatch("[A-F0-9]{40}", fp),
            "Missing or mismatched independent Dev trust settings")
    tree = {KEY: key}
    with tempfile.TemporaryDirectory() as home:
        exported = subprocess.check_output(["gpg", "--no-options", "--batch", "--homedir", home,
            "--no-autostart", "--no-default-keyring", "--keyring", KEY.resolve(),
            "--export-options", "export-minimal", "--export", fp], timeout=15)
        require(key == exported, "Expected only the approved minimal public key")
        tree.update(system_archive(fp, home))
        for version in versions:
            deb = verify(version, version == versions[-1], fp, home)
            tree[Path("dev/pool") / deb.name] = read(deb)
    latest = versions[-1]
    for path in files(latest)[:3]:
        tree[Path("dev") / path] = read(SNAPSHOTS / latest / path)
    page = Path("index.html").read_text()
    page = page.replace("No packages are available yet. No changes to your update settings are needed.",
                        "Temporary test for installed BinderOS Dev.20 and Dev.22. Dev.23 updates Files and adds "
                        "bubblewrap from Debian. Dev.20 also receives sudo. The separate VM probe is for QA only.")
    page = page.replace("<dt>Dev</dt><dd>Inactive</dd>", f"<dt>Dev</dt><dd>0.1.0-dev.23</dd><dt>VM probe</dt><dd>{latest}</dd>")
    require(latest in page and "Temporary test" in page, "Missing test-only label")
    tree[Path("index.html")] = page.encode()
    require(sum(map(len, tree.values())) < 900_000_000, "Pages size budget exceeded")
    manifest = "".join(f"{digest(tree[path])}  {path}\n" for path in sorted(tree))
    checksum = digest(manifest.encode())
    site = Path("_site")
    site.mkdir()
    for path, data in tree.items():
        (site / path).parent.mkdir(parents=True, exist_ok=True)
        (site / path).write_bytes(data)
    print(manifest, "Dev tree SHA-256", checksum)
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            print("digest=" + checksum, file=out)


if __name__ == "__main__":
    build()
