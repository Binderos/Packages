"""Public verification of the signed Dev release decision. Never sign here."""
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import json
import re
import subprocess

REVIEWER = 'EE1474459BA074ABDF2C085AB671822412CA6C9B'
KEY_SHA = '1a466358b42d562923dfd7adc39220bf59ecb648317c5e5a4e0d4ed0528ca8e5'
GUIDE = '0da21b6e050db03d774bf9bb798f06b140749f36a6718abbe57ef87b53f16120'
ROOT = 'system-dev/'
DISTS = 'dists/binderos-system-dev/'
META = [DISTS+p for p in ('InRelease', 'Release', 'main/binary-amd64/Packages')]
KEY = Path('keys/approval.gpg')
BASE = 'e1a721dd0b77f17e04f9a26e1939f700c8635be1'


def check(ok):
    if not ok:
        raise ValueError('Invalid Dev release decision or predecessor')


def digest(data):
    return sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()+b'\n'


def git(*args):
    return subprocess.check_output(['git', *args])


def key_expiry(key, fp, home):
    data = subprocess.check_output(['gpg','--no-options','--batch','--homedir',home,
        '--no-autostart','--with-colons','--show-keys',key])
    rows = [line.split(':') for line in data.decode().splitlines()]
    check([r[9] for r in rows if r[0]=='fpr']==[fp])
    public, = [r for r in rows if r[0]=='pub']
    check(public[1] not in ('e','r','d'))
    return datetime.fromtimestamp(int(public[6]), timezone.utc)


def state(read):
    index = read(ROOT+META[-1])
    v, = re.findall(rb'^Version: ([0-9]+\.[0-9]+\.[0-9]+~dev\.[1-9][0-9]*)$', index, re.M)
    version = v.decode('ascii')
    archive = f'pool/binderos-system_{version}_amd64.deb'
    hashes = {p:digest(read(ROOT+p)) for p in META+[archive]}
    return [version,digest(canonical(hashes))], hashes[archive], ROOT+archive


def approval(issuer, home):
    check(issuer != REVIEWER and digest(KEY.read_bytes())==KEY_SHA)
    expiry = min(key_expiry(KEY,REVIEWER,home),key_expiry('keys/dev.gpg',issuer,home))
    check(datetime.now(timezone.utc)<expiry)
    check(not git('status','--porcelain'))
    subprocess.run(['git','merge-base','--is-ancestor',BASE,'HEAD'],check=True)
    head, parent = git('rev-list','--parents','-1','HEAD').decode().split()
    before = state(lambda path:git('show',parent+':'+path))[0]
    after, package, target = state(lambda path:Path(path).read_bytes())
    subprocess.run(['dpkg','--compare-versions',after[0],'gt',before[0]],check=True)
    check(int(after[0].split('.')[-1]) > int(before[0].split('.')[-1]))
    changed = set(git('diff','--no-renames','--name-only',parent,head).decode().splitlines())
    check(changed == {ROOT+p for p in META} | {target,'approval.json','approval.sig'})
    check(not git('ls-tree',parent,'--',target))
    # No existing package may be rewritten or removed, even between releases.
    for line in git('log','--first-parent','--format=','--no-renames','--name-status',
                    BASE+'..HEAD','--',ROOT+'pool').splitlines():
        check(line.startswith(b'A\t'))
    data = Path('approval.json').read_bytes()
    check(len(data)<=4096 and 0<Path('approval.sig').stat().st_size<=2048)
    status = subprocess.check_output(['gpgv','--homedir',home,'--keyring',KEY.resolve(),
        '--status-fd','1','approval.sig','approval.json'])
    check([r.split()[2] for r in status.decode().splitlines() if r.startswith('[GNUPG:] VALIDSIG ')]==[REVIEWER])
    decision = json.loads(data)
    proof = decision['evidence']
    check(set(proof)=={'build','changes','package','sources','upgrade'})
    check(all(re.fullmatch('[a-f0-9]{64}',v) and v != '0'*64 for v in [*proof.values(),decision['pages']]))
    check(proof['package']==package and proof['sources']==GUIDE)
    check(data==canonical(dict(schema=2,channel='Dev',version=after[0].replace('~','-'),
        previous=before,archive=after[1],parent=parent,evidence=proof,pages=decision['pages'])))
    return after[0],Path(target),package,expiry,decision['pages']
